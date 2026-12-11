/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "human-user-test-support.h"
#include "test-exit-status.h"
#include <glib.h>
#include <glib/gstdio.h>
#include <sqlite3.h>
#include <string.h>

#include "fact-test-support.h"
#include "recursive-rule-test-support.h"
#include "wyrelog/fact/query-private.h"
#include "wyrelog/fact/store-open-private.h"
#include "wyrelog/fact/graph-program-private.h"
#include "wyrelog/daemon/fact-status.h"
#include "wyrelog/fact/compound-private.h"
#include "wyrelog/fact/replay-private.h"
#include "wyrelog/fact/replay-store-private.h"
#include "wyrelog/fact/runtime-private.h"
#include "wyrelog/fact/publication-lock-event-private.h"
#include "wyrelog/fact/store-private.h"
#include "wyrelog/fact/store-test-seams-private.h"
#include "wyrelog/policy/store-private.h"
#include "wyrelog/wyl-handle-private.h"
#include "wyrelog/wyl-engine-private.h"
#include "wyrelog/wyl-request-id-private.h"

#ifdef WYL_HAS_SECURE_DUCKDB_BRIDGE
#include "wyrelog/fact/provisioning-run-private.h"
#include "wyrelog/fact/secure-duckdb-bridge-private.h"
#include "wyrelog/wyl-id-private.h"
G_GNUC_INTERNAL wyrelog_error_t
wyl_fact_artifact_namespace_open_provisioned_pair_internal
  (WylFactGraphProvisionedPair *, WylFactArtifactNamespace **);
#endif

#define TEST(name) g_test_message ("%s", name)

typedef struct
{
  GMutex mutex;
  GArray *events;
} PublicationLockTrace;

static void
publication_lock_trace_event (const WylFactPublicationLockEvent *event,
    gpointer user_data)
{
  PublicationLockTrace *trace = user_data;
  g_mutex_lock (&trace->mutex);
  g_array_append_val (trace->events, *event);
  g_mutex_unlock (&trace->mutex);
}

wyrelog_error_t wyl_engine_open_source (const gchar * dl_src,
    guint32 num_workers, WylEngine ** out);

typedef struct
{
  const gchar *tenant_id;
  const gchar *graph_id;
  gchar *storage_path;
} GraphPathProbe;

typedef struct
{
  wyl_policy_store_t *policy;
  const gchar *root;
  const wyl_policy_fact_graph_info_t *info;
  WylFactGraphRuntimeManager *runtime;
  WylFactGraphRuntimeStatus status;
} BoundedRefreshCall;

static wyrelog_error_t
bounded_refresh_job (WylFactReplayJobContext *context, gpointer user_data)
{
  BoundedRefreshCall *call = user_data;
  return wyl_fact_replay_refresh_graph_bounded (call->policy, call->root,
             call->info, call->runtime, context, &call->status);
}

static wyrelog_error_t
bounded_validation_job (WylFactReplayJobContext *context, gpointer user_data)
{
  BoundedRefreshCall *call = user_data;
  return wyl_fact_replay_validate_graph_bounded (call->policy, call->root,
             call->info, context);
}

static wyrelog_error_t
delete_then_bounded_validation_job (WylFactReplayJobContext *context,
    gpointer user_data)
{
  BoundedRefreshCall *call = user_data;
  sqlite3 *db = wyl_policy_store_get_db (call->policy);
  if (sqlite3_exec (db,
      "PRAGMA foreign_keys=OFF;"
      "DELETE FROM fact_graphs WHERE tenant_id='tenant-a' "
      "AND graph_id='orders';"
      "PRAGMA foreign_keys=ON;", NULL, NULL, NULL) != SQLITE_OK)
    return WYRELOG_E_IO;
  return wyl_fact_replay_validate_graph_bounded (call->policy, call->root,
             call->info, context);
}

static void
cancel_connected_validation (WylFactReplayJobContext *context,
    gpointer user_data)
{
  (void) user_data;
  g_cancellable_cancel
    (wyl_fact_replay_job_context_get_cancellable (context));
}

static wyrelog_error_t
capture_graph_path_cb (const wyl_policy_fact_graph_info_t *info,
    gpointer user_data)
{
  GraphPathProbe *probe = user_data;
  if (g_strcmp0 (probe->tenant_id, info->tenant_id) == 0
      && g_strcmp0 (probe->graph_id, info->graph_id) == 0)
    probe->storage_path = g_strdup (info->storage_path);
  return WYRELOG_E_OK;
}

static gchar *
lookup_graph_storage_path (wyl_policy_store_t *store, const gchar *tenant_id,
    const gchar *graph_id)
{
  GraphPathProbe probe = { tenant_id, graph_id, NULL };
  if (wyl_policy_store_foreach_fact_graph (store, tenant_id,
      capture_graph_path_cb, &probe) != WYRELOG_E_OK)
    return NULL;
  return probe.storage_path;
}

static void
tamper_graph_storage_path (const gchar *policy_path, const gchar *tenant_id,
    const gchar *graph_id, const gchar *storage_path)
{
  sqlite3 *db = NULL;
  sqlite3_stmt *stmt = NULL;
  g_assert_cmpint (sqlite3_open (policy_path, &db), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_prepare_v2 (db,
      "UPDATE fact_graphs SET storage_path=? "
      "WHERE tenant_id=? AND graph_id=?;", -1, &stmt, NULL), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_bind_text (stmt, 1, storage_path, -1,
      SQLITE_TRANSIENT), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_bind_text (stmt, 2, tenant_id, -1,
      SQLITE_TRANSIENT), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_bind_text (stmt, 3, graph_id, -1,
      SQLITE_TRANSIENT), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_step (stmt), ==, SQLITE_DONE);
  sqlite3_finalize (stmt);
  sqlite3_close (db);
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

static wyl_policy_fact_relation_schema_options_t
make_schema (const gchar *tenant_id, const gchar *graph_id,
    const wyl_policy_fact_relation_schema_column_t *columns, gsize n_columns)
{
  wyl_policy_fact_relation_schema_options_t schema = {
    .tenant_id = tenant_id,
    .graph_id = graph_id,
    .namespace_id = "shop.ns",
    .relation_name = "orders-rel",
    .schema_version = 1,
    .relation_visible = TRUE,
    .columns = columns,
    .n_columns = n_columns,
  };
  return schema;
}

static void
create_graph_with_schema (wyl_policy_store_t *store, const gchar *root,
    const gchar *tenant_id, const gchar *graph_id)
{
  gboolean created = FALSE;
  register_test_human (store, "tenant-owner");
  g_assert_cmpint (wyl_policy_store_create_tenant (store, tenant_id,
      "tenant-owner", &created),
      ==, WYRELOG_E_OK);

  const wyl_policy_fact_graph_column_t graph_columns[] = {
    {"order_id", "symbol"},
    {"amount", "int64"},
    {"expedited", "bool"},
  };
  const wyl_policy_fact_graph_relation_t graph_relations[] = {
    {"orders-rel", graph_columns, G_N_ELEMENTS (graph_columns)},
  };
  const wyl_policy_fact_graph_create_options_t graph_opts = {
    .tenant_id = tenant_id,
    .graph_id = graph_id,
    .fact_root = root,
    .schema_version = 1,
    .owner_scope = tenant_id,
    .relations = graph_relations,
    .n_relations = G_N_ELEMENTS (graph_relations),
  };
  g_assert_cmpint (wyl_policy_store_create_fact_graph (store, &graph_opts,
      NULL), ==, WYRELOG_E_OK);

  const wyl_policy_fact_relation_schema_column_t columns[] = {
    {"order_id", "symbol", FALSE, TRUE},
    {"amount", "int64", FALSE, TRUE},
    {"expedited", "bool", FALSE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t schema = make_schema (tenant_id,
          graph_id, columns, G_N_ELEMENTS (columns));
  g_assert_cmpint (wyl_policy_store_register_fact_relation_schema (store,
      &schema), ==, WYRELOG_E_OK);
}

static wyl_policy_fact_relation_schema_options_t
make_route_schema (const gchar *tenant_id, const gchar *graph_id,
    const gchar *relation_name,
    const wyl_policy_fact_relation_schema_column_t *columns, gsize n_columns)
{
  wyl_policy_fact_relation_schema_options_t schema = {
    .tenant_id = tenant_id,
    .graph_id = graph_id,
    .namespace_id = "logistics",
    .relation_name = relation_name,
    .schema_version = 1,
    .relation_visible = TRUE,
    .columns = columns,
    .n_columns = n_columns,
  };
  return schema;
}

static void
create_compound_graph_with_schemas (wyl_policy_store_t *store,
    const gchar *root, const gchar *tenant_id, const gchar *graph_id)
{
  gboolean created = FALSE;
  register_test_human (store, "tenant-owner");
  g_assert_cmpint (wyl_policy_store_create_tenant (store, tenant_id,
      "tenant-owner", &created),
      ==, WYRELOG_E_OK);

  const wyl_policy_fact_graph_column_t graph_columns[] = {
    {"route", "compound_ref"},
  };
  const wyl_policy_fact_graph_relation_t graph_relations[] = {
    {"shipment-route", graph_columns, G_N_ELEMENTS (graph_columns)},
    {"shipment-audit", graph_columns, G_N_ELEMENTS (graph_columns)},
  };
  const wyl_policy_fact_graph_create_options_t graph_opts = {
    .tenant_id = tenant_id,
    .graph_id = graph_id,
    .fact_root = root,
    .schema_version = 1,
    .owner_scope = tenant_id,
    .relations = graph_relations,
    .n_relations = G_N_ELEMENTS (graph_relations),
  };
  g_assert_cmpint (wyl_policy_store_create_fact_graph (store, &graph_opts,
      NULL), ==, WYRELOG_E_OK);

  const wyl_policy_fact_relation_schema_column_t columns[] = {
    {"route", "compound_ref", FALSE, TRUE},
  };
  for (guint i = 0; i < G_N_ELEMENTS (graph_relations); i++) {
    wyl_policy_fact_relation_schema_options_t schema = make_route_schema
          (tenant_id, graph_id, graph_relations[i].relation_name, columns,
            G_N_ELEMENTS (columns));
    g_assert_cmpint (wyl_policy_store_register_fact_relation_schema (store,
        &schema), ==, WYRELOG_E_OK);
  }
}

static void
append_order_batches (wyl_policy_store_t *policy, const gchar *root,
    const gchar *tenant_id, const gchar *graph_id)
{
  (void) root;
  g_autofree gchar *storage_path = lookup_graph_storage_path (policy,
          tenant_id, graph_id);
  g_assert_nonnull (storage_path);
  g_autofree gchar *fact_path = g_build_filename (storage_path,
          "facts.duckdb", NULL);
  g_autoptr (wyl_fact_store_t) store = NULL;
  g_assert_cmpint (wyl_fact_store_open (fact_path, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_store_create_schema (store), ==, WYRELOG_E_OK);

  const wyl_policy_fact_relation_schema_column_t columns[] = {
    {"order_id", "symbol", FALSE, TRUE},
    {"amount", "int64", FALSE, TRUE},
    {"expedited", "bool", FALSE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t schema = make_schema (tenant_id,
          graph_id, columns, G_N_ELEMENTS (columns));

  wyl_fact_value_t values1[] = {
    {.type = WYL_FACT_VALUE_SYMBOL,.as.text = "order-a"},
    {.type = WYL_FACT_VALUE_INT64,.as.int64_value = 11},
    {.type = WYL_FACT_VALUE_BOOL,.as.bool_value = TRUE},
    {.type = WYL_FACT_VALUE_SYMBOL,.as.text = "order-b"},
    {.type = WYL_FACT_VALUE_INT64,.as.int64_value = 22},
    {.type = WYL_FACT_VALUE_BOOL,.as.bool_value = FALSE},
  };
  wyl_fact_row_t rows1[] = {
    {values1, 3},
    {values1 + 3, 3},
  };
  const wyl_fact_store_batch_t batch1 = {
    .batch_id = "batch-1",
    .tenant_id = tenant_id,
    .graph_id = graph_id,
    .namespace_id = "shop.ns",
    .relation_name = "orders-rel",
    .schema_version = 1,
    .source = "test",
    .idempotency_key = "key-1",
    .op = WYL_FACT_STORE_OP_ASSERT,
    .rows = rows1,
    .n_rows = G_N_ELEMENTS (rows1),
  };
  gboolean inserted = FALSE;
  g_assert_cmpint (wyl_fact_store_append_batch (store, &schema, &batch1,
      &inserted), ==, WYRELOG_E_OK);
  g_assert_true (inserted);

  wyl_fact_value_t values2[] = {
    {.type = WYL_FACT_VALUE_SYMBOL,.as.text = "order-a"},
    {.type = WYL_FACT_VALUE_INT64,.as.int64_value = 11},
    {.type = WYL_FACT_VALUE_BOOL,.as.bool_value = TRUE},
  };
  wyl_fact_row_t rows2[] = {
    {values2, 3},
  };
  const wyl_fact_store_batch_t batch2 = {
    .batch_id = "batch-2",
    .tenant_id = tenant_id,
    .graph_id = graph_id,
    .namespace_id = "shop.ns",
    .relation_name = "orders-rel",
    .schema_version = 1,
    .source = "test",
    .idempotency_key = "key-2",
    .op = WYL_FACT_STORE_OP_RETRACT,
    .rows = rows2,
    .n_rows = G_N_ELEMENTS (rows2),
  };
  g_assert_cmpint (wyl_fact_store_append_batch (store, &schema, &batch2,
      &inserted), ==, WYRELOG_E_OK);
  g_assert_true (inserted);
  g_clear_pointer (&store, wyl_fact_store_close);
  g_autoptr (GError) error = NULL;
  g_assert_true (wyl_test_secure_regular_file (fact_path, &error));
  g_assert_no_error (error);
}

typedef struct
{
  wyl_policy_store_t *policy;
  wyl_fact_store_t *store;
  WylFactReplayStore **replay_store;
  const wyl_policy_fact_graph_info_t *graph_info;
  const gchar *expected_schema_digest;
  gchar *observed_schema_digest;
} RestoreReplayCall;

static wyrelog_error_t
restore_replay_job (WylFactReplayJobContext *context, gpointer user_data)
{
  RestoreReplayCall *call = user_data;
  if (call->replay_store != NULL)
    return wyl_fact_replay_validate_replay_store_for_restore (call->policy,
               call->replay_store, call->graph_info,
               call->expected_schema_digest, context,
               &call->observed_schema_digest);
  return wyl_fact_replay_validate_store_for_restore (call->policy,
             call->store, call->graph_info, call->expected_schema_digest, context,
             &call->observed_schema_digest);
}

typedef struct
{
  guint operation_count[4];
  guint close_count;
  guint destroy_count;
  const gchar *expected_tenant_id;
  const gchar *expected_graph_id;
  gboolean scope_valid;
  gboolean operation_scope_valid[4];
  gboolean fail_projection;
  gboolean fail_close;
} RestoreReplayProviderProbe;

typedef struct
{
  WylFactReplayStore *inner;
  RestoreReplayProviderProbe *probe;
} RestoreReplayForwardProvider;

static wyrelog_error_t
restore_replay_forward_execute (gpointer user_data,
    WylFactReplayStoreOperation operation,
    const WylFactReplayStoreRequest *request,
    WylFactReplayJobContext *job_context,
    WylFactReplayStoreRowFunc row_func, gpointer row_data)
{
  RestoreReplayForwardProvider *provider = user_data;
  RestoreReplayProviderProbe *probe = provider->probe;
  if (operation < WYL_FACT_REPLAY_STORE_LIST_DURABLE_BATCH_KEYS
      || operation > WYL_FACT_REPLAY_STORE_READ_COMPOUND_ARGS
      || request == NULL)
    return WYRELOG_E_INVALID;
  probe->operation_count[operation]++;
  gboolean scope_valid =
      g_strcmp0 (request->tenant_id, probe->expected_tenant_id) == 0
      && g_strcmp0 (request->graph_id, probe->expected_graph_id) == 0;
  switch (operation) {
    case WYL_FACT_REPLAY_STORE_LIST_DURABLE_BATCH_KEYS:
      scope_valid = scope_valid && request->namespace_id == NULL
          && request->compound_ref == 0
          && request->projection_schema == NULL;
      break;
    case WYL_FACT_REPLAY_STORE_READ_PROJECTION_ROWS: {
      const wyl_policy_fact_relation_schema_options_t *schema =
          request->projection_schema;
      scope_valid = scope_valid && request->namespace_id == NULL
          && request->compound_ref == 0 && schema != NULL
          && g_strcmp0 (schema->tenant_id, probe->expected_tenant_id) == 0
          && g_strcmp0 (schema->graph_id, probe->expected_graph_id) == 0
          && g_strcmp0 (schema->namespace_id, "logistics") == 0
          && (g_strcmp0 (schema->relation_name, "shipment-route") == 0
          || g_strcmp0 (schema->relation_name, "shipment-audit") == 0)
          && schema->schema_version == 1 && schema->n_columns == 1
          && schema->columns != NULL
          && g_strcmp0 (schema->columns[0].column_name, "route") == 0
          && g_strcmp0 (schema->columns[0].column_type,
              "compound_ref") == 0;
      break;
    }
    case WYL_FACT_REPLAY_STORE_READ_COMPOUND_TERM:
    case WYL_FACT_REPLAY_STORE_READ_COMPOUND_ARGS:
      scope_valid = scope_valid
          && g_strcmp0 (request->namespace_id, "logistics") == 0
          && request->compound_ref > 0
          && request->projection_schema == NULL;
      break;
    default:
      scope_valid = FALSE;
      break;
  }
  probe->scope_valid = probe->scope_valid && scope_valid;
  probe->operation_scope_valid[operation] =
      probe->operation_scope_valid[operation] && scope_valid;
  if (!scope_valid)
    return WYRELOG_E_POLICY;
  if (operation == WYL_FACT_REPLAY_STORE_READ_PROJECTION_ROWS) {
    if (probe->fail_projection)
      return WYRELOG_E_POLICY;
  }
  return wyl_fact_replay_store_execute (provider->inner, operation, request,
             job_context, row_func, row_data);
}

static wyrelog_error_t
restore_replay_forward_close (gpointer user_data)
{
  RestoreReplayForwardProvider *provider = user_data;
  provider->probe->close_count++;
  const wyrelog_error_t rc =
      wyl_fact_replay_store_close_checked (provider->inner);
  return provider->probe->fail_close ? WYRELOG_E_IO : rc;
}

static void
restore_replay_forward_destroy (gpointer user_data)
{
  RestoreReplayForwardProvider *provider = user_data;
  provider->probe->destroy_count++;
  wyl_fact_replay_store_free (provider->inner);
  g_free (provider);
}

static const WylFactReplayStoreProvider restore_replay_forward_ops = {
  .execute = restore_replay_forward_execute,
  .close = restore_replay_forward_close,
  .destroy = restore_replay_forward_destroy,
};

static wyrelog_error_t
restore_replay_forward_store_new (wyl_fact_store_t *store,
    RestoreReplayProviderProbe *probe, const gchar *expected_tenant_id,
    const gchar *expected_graph_id, WylFactReplayStore **out_store)
{
  *out_store = NULL;
  probe->expected_tenant_id = expected_tenant_id;
  probe->expected_graph_id = expected_graph_id;
  probe->scope_valid = TRUE;
  for (guint i = 0; i < G_N_ELEMENTS (probe->operation_scope_valid); i++)
    probe->operation_scope_valid[i] = TRUE;
  g_autoptr (WylFactReplayStore) inner = NULL;
  wyrelog_error_t rc = wyl_fact_replay_store_new_c_store (store, NULL,
          &inner);
  if (rc != WYRELOG_E_OK)
    return rc;
  RestoreReplayForwardProvider *provider = g_new0
        (RestoreReplayForwardProvider, 1);
  if (provider == NULL)
    return WYRELOG_E_NOMEM;
  provider->inner = g_steal_pointer (&inner);
  provider->probe = probe;
  rc = wyl_fact_replay_store_new (&restore_replay_forward_ops, provider,
          out_store);
  if (rc != WYRELOG_E_OK)
    restore_replay_forward_destroy (provider);
  return rc;
}

static wyrelog_error_t
run_restore_replay_job (RestoreReplayCall *call)
{
  WylFactReplaySchedulerConfig config;
  wyl_fact_replay_scheduler_config_defaults (&config);
  g_autoptr (WylFactReplayScheduler) scheduler = NULL;
  wyrelog_error_t rc = wyl_fact_replay_scheduler_new (&config, NULL,
          &scheduler);
  if (rc != WYRELOG_E_OK)
    return rc;
  WylFactReplayFuture *future = NULL;
  rc = wyl_fact_replay_scheduler_submit (scheduler,
          call->graph_info->tenant_id, call->graph_info->graph_id, NULL,
          restore_replay_job, call, NULL, &future);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_replay_future_wait (future);
  g_clear_pointer (&future, wyl_fact_replay_future_unref);
  wyrelog_error_t shutdown_rc =
      wyl_fact_replay_scheduler_shutdown (scheduler);
  return rc == WYRELOG_E_OK ? shutdown_rc : rc;
}

static void append_compound_route_batches (wyl_policy_store_t *policy,
    const gchar *tenant_id, const gchar *graph_id);

static void
test_restore_replay_uses_one_sealed_policy_snapshot (void)
{
  const gchar *tenant_id = "tenant-restore-replay";
  const gchar *graph_id = "shipments";
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-restore-replay-XXXXXX", &error);
  g_assert_no_error (error);
  g_autoptr (wyl_policy_store_t) policy = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &policy), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
  create_compound_graph_with_schemas (policy, root, tenant_id, graph_id);

  /* Newly registered graphs have no fact store yet; live replay must continue
   * building the empty engine through the no-store core path. */
  wyl_policy_fact_graph_info_t unmaterialized_info = {
    .tenant_id = tenant_id,
    .graph_id = graph_id,
    .schema_version = 1,
  };
  WylEngine *empty_engine = NULL;
  g_assert_cmpint (wyl_fact_replay_open_graph_engine (policy, root,
      &unmaterialized_info, &empty_engine), ==, WYRELOG_E_OK);
  g_assert_nonnull (empty_engine);
  g_clear_pointer (&empty_engine, wyl_engine_close);

  const gchar *restore_rule = "shipment-audit(R):-shipment-route(R).\n"
      "shipment-audit(R):-shipment-audit(R).";
  wyl_policy_fact_rule_pack_info_t restore_pack = { 0 };
  wyl_fact_rule_pack_rejection_t restore_rejection = { 0 };
  g_assert_cmpint (wyl_fact_replay_register_rule_pack (policy,
      &unmaterialized_info, restore_rule, strlen (restore_rule),
      &restore_pack, &restore_rejection), ==, WYRELOG_E_OK);
  wyl_policy_fact_rule_pack_info_clear (&restore_pack);
  append_compound_route_batches (policy, tenant_id, graph_id);
  g_assert_cmpint (wyl_policy_store_seal_fact_graph (policy, tenant_id,
      graph_id), ==, WYRELOG_E_OK);

  WylPolicyFactBackupSnapshot *backup = NULL;
  g_assert_cmpint (wyl_policy_store_read_fact_backup_snapshot (policy,
      tenant_id, &backup), ==, WYRELOG_E_OK);
  g_assert_nonnull (backup);
  const WylPolicyFactBackupGraphSnapshot *backup_graph = NULL;
  for (guint i = 0; i < backup->graphs->len; i++) {
    const WylPolicyFactBackupGraphSnapshot *candidate = g_ptr_array_index
          (backup->graphs, i);
    if (g_strcmp0 (candidate->authority->graph_id, graph_id) == 0)
      backup_graph = candidate;
  }
  g_assert_nonnull (backup_graph);
  g_autofree gchar *expected_digest = g_strdup
        (backup_graph->active_schema_digest);
  wyl_policy_fact_backup_snapshot_free (backup);

  g_autofree gchar *storage_path = lookup_graph_storage_path (policy,
          tenant_id, graph_id);
  g_assert_nonnull (storage_path);
  g_autofree gchar *fact_path = g_build_filename (storage_path,
          "facts.duckdb", NULL);
  g_autoptr (wyl_fact_store_t) store = NULL;
  g_assert_cmpint (wyl_fact_store_open (fact_path, &store), ==, WYRELOG_E_OK);
  wyl_policy_fact_graph_info_t graph_info = {
    .tenant_id = tenant_id,
    .graph_id = graph_id,
    .schema_version = 1,
    .sealed = TRUE,
  };
  RestoreReplayCall call = {
    .policy = policy,
    .store = store,
    .graph_info = &graph_info,
    .expected_schema_digest = expected_digest,
  };
  g_assert_cmpint (run_restore_replay_job (&call), ==, WYRELOG_E_OK);
  g_assert_cmpstr (call.observed_schema_digest, ==, expected_digest);
  g_clear_pointer (&call.observed_schema_digest, g_free);
  guint admissions_before_fault =
      wyl_fact_store_test_session_admission_count (store);
  wyl_fact_replay_set_test_fault (WYL_FACT_REPLAY_TEST_FAULT_OPEN_GRAPH_ENGINE);
  g_assert_cmpint (run_restore_replay_job (&call), ==, WYRELOG_E_IO);
  g_assert_cmpuint (wyl_fact_store_test_session_admission_count (store), ==,
      admissions_before_fault);
  g_assert_null (call.observed_schema_digest);

  RestoreReplayProviderProbe provider_probe = { 0 };
  g_autoptr (WylFactReplayStore) replay_store = NULL;
  g_assert_cmpint (restore_replay_forward_store_new (store, &provider_probe,
      tenant_id, graph_id, &replay_store), ==, WYRELOG_E_OK);
  call.replay_store = &replay_store;
  g_assert_cmpint (run_restore_replay_job (&call), ==, WYRELOG_E_OK);
  g_assert_null (replay_store);
  g_assert_cmpstr (call.observed_schema_digest, ==, expected_digest);
  g_assert_cmpuint (provider_probe.operation_count
      [WYL_FACT_REPLAY_STORE_LIST_DURABLE_BATCH_KEYS], >, 0);
  g_assert_cmpuint (provider_probe.operation_count
      [WYL_FACT_REPLAY_STORE_READ_PROJECTION_ROWS], >, 0);
  g_assert_cmpuint (provider_probe.operation_count
      [WYL_FACT_REPLAY_STORE_READ_COMPOUND_TERM], >, 0);
  g_assert_cmpuint (provider_probe.operation_count
      [WYL_FACT_REPLAY_STORE_READ_COMPOUND_ARGS], >, 0);
  g_assert_true (provider_probe.scope_valid);
  for (guint i = 0; i < G_N_ELEMENTS (provider_probe.operation_scope_valid); i++)
    g_assert_true (provider_probe.operation_scope_valid[i]);
  g_assert_cmpuint (provider_probe.close_count, ==, 1);
  g_assert_cmpuint (provider_probe.destroy_count, ==, 1);
  g_clear_pointer (&call.observed_schema_digest, g_free);

  provider_probe = (RestoreReplayProviderProbe) { .fail_close = TRUE };
  g_assert_cmpint (restore_replay_forward_store_new (store, &provider_probe,
      tenant_id, graph_id, &replay_store), ==, WYRELOG_E_OK);
  g_assert_cmpint (run_restore_replay_job (&call), ==, WYRELOG_E_IO);
  g_assert_null (replay_store);
  g_assert_null (call.observed_schema_digest);
  g_assert_cmpuint (provider_probe.close_count, ==, 1);
  g_assert_cmpuint (provider_probe.destroy_count, ==, 1);

  provider_probe = (RestoreReplayProviderProbe) {
    .fail_projection = TRUE,
    .fail_close = TRUE,
  };
  g_assert_cmpint (restore_replay_forward_store_new (store, &provider_probe,
      tenant_id, graph_id, &replay_store), ==, WYRELOG_E_OK);
  g_assert_cmpint (run_restore_replay_job (&call), ==, WYRELOG_E_IO);
  g_assert_null (replay_store);
  g_assert_null (call.observed_schema_digest);
  g_assert_cmpuint (provider_probe.close_count, ==, 1);
  g_assert_cmpuint (provider_probe.destroy_count, ==, 1);

  provider_probe = (RestoreReplayProviderProbe) { 0 };
  g_assert_cmpint (restore_replay_forward_store_new (store, &provider_probe,
      tenant_id, graph_id, &replay_store), ==, WYRELOG_E_OK);
  guint admissions_before_cancel =
      wyl_fact_store_test_session_admission_count (store);
  wyl_fact_replay_set_validation_connected_test_hook
    (cancel_connected_validation, NULL);
  g_assert_cmpint (run_restore_replay_job (&call), ==, WYRELOG_E_CANCELLED);
  wyl_fact_replay_set_validation_connected_test_hook (NULL, NULL);
  g_assert_null (replay_store);
  g_assert_null (call.observed_schema_digest);
  g_assert_cmpuint (provider_probe.close_count, ==, 1);
  g_assert_cmpuint (provider_probe.destroy_count, ==, 1);
  g_assert_cmpuint (provider_probe.operation_count
      [WYL_FACT_REPLAY_STORE_LIST_DURABLE_BATCH_KEYS], ==, 1);
  g_assert_cmpuint (wyl_fact_store_test_session_admission_count (store), ==,
      admissions_before_cancel);

  provider_probe = (RestoreReplayProviderProbe) { 0 };
  g_assert_cmpint (restore_replay_forward_store_new (store, &provider_probe,
      tenant_id, graph_id, &replay_store), ==, WYRELOG_E_OK);
  wyl_fact_replay_set_test_fault (WYL_FACT_REPLAY_TEST_FAULT_OPEN_GRAPH_ENGINE);
  g_assert_cmpint (run_restore_replay_job (&call), ==, WYRELOG_E_IO);
  g_assert_null (replay_store);
  g_assert_null (call.observed_schema_digest);
  g_assert_cmpuint (provider_probe.close_count, ==, 1);
  g_assert_cmpuint (provider_probe.destroy_count, ==, 1);
  for (guint i = 0; i < G_N_ELEMENTS (provider_probe.operation_count); i++)
    g_assert_cmpuint (provider_probe.operation_count[i], ==, 0);

  provider_probe = (RestoreReplayProviderProbe) { 0 };
  g_assert_cmpint (restore_replay_forward_store_new (store, &provider_probe,
      tenant_id, graph_id, &replay_store), ==, WYRELOG_E_OK);
  call.expected_schema_digest = "not-a-digest";
  g_assert_cmpint (run_restore_replay_job (&call), ==, WYRELOG_E_INVALID);
  g_assert_null (replay_store);
  g_assert_null (call.observed_schema_digest);
  g_assert_cmpuint (provider_probe.close_count, ==, 1);
  g_assert_cmpuint (provider_probe.destroy_count, ==, 1);
  call.expected_schema_digest = expected_digest;

  provider_probe = (RestoreReplayProviderProbe) { .fail_close = TRUE };
  g_assert_cmpint (restore_replay_forward_store_new (store, &provider_probe,
      tenant_id, graph_id, &replay_store), ==, WYRELOG_E_OK);
  call.expected_schema_digest =
      "sha256:0000000000000000000000000000000000000000000000000000000000000000";
  g_assert_cmpint (run_restore_replay_job (&call), ==, WYRELOG_E_IO);
  g_assert_null (replay_store);
  g_assert_null (call.observed_schema_digest);
  g_assert_cmpuint (provider_probe.close_count, ==, 1);
  g_assert_cmpuint (provider_probe.destroy_count, ==, 1);
  g_assert_cmpuint (provider_probe.operation_count
      [WYL_FACT_REPLAY_STORE_LIST_DURABLE_BATCH_KEYS], ==, 0);
  call.expected_schema_digest = expected_digest;

  /* A valid sealed snapshot for another graph lets replay reach store-scope
   * validation, whose failure jumps to release_snapshot before store setup. */
  create_graph_with_schema (policy, root, "tenant-other", "other-graph");
  g_assert_cmpint (wyl_policy_store_seal_fact_graph (policy, "tenant-other",
      "other-graph"), ==, WYRELOG_E_OK);
  WylPolicyFactBackupSnapshot *other_backup = NULL;
  g_assert_cmpint (wyl_policy_store_read_fact_backup_snapshot (policy,
      "tenant-other", &other_backup), ==, WYRELOG_E_OK);
  g_assert_nonnull (other_backup);
  g_assert_cmpuint (other_backup->graphs->len, ==, 1);
  g_autofree gchar *other_digest = g_strdup (((WylPolicyFactBackupGraphSnapshot *)
          g_ptr_array_index (other_backup->graphs, 0))->active_schema_digest);
  wyl_policy_fact_backup_snapshot_free (other_backup);
  wyl_policy_fact_graph_info_t other_graph_info = {
    .tenant_id = "tenant-other",
    .graph_id = "other-graph",
    .schema_version = 1,
    .sealed = TRUE,
  };
  call.replay_store = NULL;
  call.store = store;
  call.graph_info = &other_graph_info;
  call.expected_schema_digest = other_digest;
  g_assert_cmpint (run_restore_replay_job (&call), ==, WYRELOG_E_POLICY);
  g_assert_null (call.observed_schema_digest);
  call.graph_info = &graph_info;

  call.expected_schema_digest =
      "sha256:0000000000000000000000000000000000000000000000000000000000000000";
  g_assert_cmpint (run_restore_replay_job (&call), ==, WYRELOG_E_POLICY);
  g_assert_null (call.observed_schema_digest);
  g_clear_pointer (&store, wyl_fact_store_close);
  remove_tree (root);
}

static void
put_route_compounds (wyl_fact_store_t *store, const gchar *tenant_id,
    const gchar *graph_id, gint64 *out_child_ref, gint64 *out_parent_ref)
{
  const wyl_fact_compound_arg_t args[] = {
    {.type = WYL_FACT_COMPOUND_ARG_SYMBOL,.as.text = "ICN"},
    {.type = WYL_FACT_COMPOUND_ARG_SYMBOL,.as.text = "LAX"},
  };
  const wyl_fact_compound_value_t value = {
    .tenant_id = tenant_id,
    .graph_id = graph_id,
    .namespace_id = "logistics",
    .functor = "path",
    .args = args,
    .n_args = G_N_ELEMENTS (args),
  };
  gint64 child_ref = 0;
  g_assert_cmpint (wyl_fact_compound_put (store, &value, &child_ref), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (child_ref, >, 0);

  const wyl_fact_compound_arg_t parent_args[] = {
    {.type = WYL_FACT_COMPOUND_ARG_COMPOUND_REF,.as.compound_ref = child_ref},
  };
  const wyl_fact_compound_value_t parent_value = {
    .tenant_id = tenant_id,
    .graph_id = graph_id,
    .namespace_id = "logistics",
    .functor = "wrap",
    .args = parent_args,
    .n_args = G_N_ELEMENTS (parent_args),
  };
  gint64 parent_ref = 0;
  g_assert_cmpint (wyl_fact_compound_put (store, &parent_value, &parent_ref),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (parent_ref, >, 0);
  *out_child_ref = child_ref;
  *out_parent_ref = parent_ref;
}

static void
append_compound_route_batches (wyl_policy_store_t *policy,
    const gchar *tenant_id, const gchar *graph_id)
{
  g_autofree gchar *storage_path = lookup_graph_storage_path (policy,
          tenant_id, graph_id);
  g_assert_nonnull (storage_path);
  g_autofree gchar *fact_path = g_build_filename (storage_path,
          "facts.duckdb", NULL);
  g_autoptr (wyl_fact_store_t) store = NULL;
  g_assert_cmpint (wyl_fact_store_open (fact_path, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_store_create_schema (store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_compound_create_schema (store), ==, WYRELOG_E_OK);
  gint64 child_ref = 0;
  gint64 parent_ref = 0;
  put_route_compounds (store, tenant_id, graph_id, &child_ref, &parent_ref);

  const wyl_policy_fact_relation_schema_column_t columns[] = {
    {"route", "compound_ref", FALSE, TRUE},
  };
  const gchar *relations[] = { "shipment-route", "shipment-audit" };
  const gint64 refs[] = { child_ref, parent_ref };
  for (guint i = 0; i < G_N_ELEMENTS (relations); i++) {
    wyl_policy_fact_relation_schema_options_t schema = make_route_schema
          (tenant_id, graph_id, relations[i], columns, G_N_ELEMENTS (columns));
    wyl_fact_value_t values[] = {
      {.type = WYL_FACT_VALUE_COMPOUND_REF,.as.compound_ref = refs[i]},
    };
    wyl_fact_row_t rows[] = {
      {values, G_N_ELEMENTS (values)},
    };
    g_autofree gchar *batch_id = g_strdup_printf ("route-batch-%u", i);
    g_autofree gchar *idempotency_key = g_strdup_printf ("route-key-%u", i);
    const wyl_fact_store_batch_t batch = {
      .batch_id = batch_id,
      .tenant_id = tenant_id,
      .graph_id = graph_id,
      .namespace_id = "logistics",
      .relation_name = relations[i],
      .schema_version = 1,
      .source = "test",
      .idempotency_key = idempotency_key,
      .op = WYL_FACT_STORE_OP_ASSERT,
      .rows = rows,
      .n_rows = G_N_ELEMENTS (rows),
    };
    gboolean inserted = FALSE;
    g_assert_cmpint (wyl_fact_store_append_batch (store, &schema, &batch,
        &inserted), ==, WYRELOG_E_OK);
    g_assert_true (inserted);
  }
  g_clear_pointer (&store, wyl_fact_store_close);
  g_autoptr (GError) error = NULL;
  g_assert_true (wyl_test_secure_regular_file (fact_path, &error));
  g_assert_no_error (error);
}

typedef struct
{
  const gchar *relation;
  guint count;
  gboolean saw_order_b;
} SnapshotProbe;

static void
snapshot_cb (const gchar *relation, const gint64 *row, guint ncols,
    gpointer user_data)
{
  SnapshotProbe *probe = user_data;
  if (g_strcmp0 (relation, probe->relation) != 0 || ncols != 3)
    return;
  probe->count++;
  if (row[1] == 22 && row[2] == 0)
    probe->saw_order_b = TRUE;
}

static void
assert_replayed_order_b_only (WylEngine *engine)
{
  g_autofree gchar *relation = wyl_fact_replay_wirelog_relation_name
        ("shop.ns", "orders-rel");
  g_autofree gchar *observed = g_strdup_printf ("%s_observed", relation);
  SnapshotProbe probe = { observed, 0, FALSE };
  g_assert_cmpint (wyl_engine_snapshot (engine, observed, snapshot_cb, &probe),
      ==, WYRELOG_E_OK);
  g_assert_cmpuint (probe.count, ==, 1);
  g_assert_true (probe.saw_order_b);
}

static void
handle_snapshot_cb (WylEngine *engine, const gchar *relation,
    const gint64 *row, guint ncols, gpointer user_data)
{
  (void) engine;
  snapshot_cb (relation, row, ncols, user_data);
}

static void
assert_handle_replayed_order_b_only (WylHandle *handle,
    const gchar *tenant_id, const gchar *graph_id)
{
  g_autofree gchar *relation = wyl_fact_replay_wirelog_relation_name
        ("shop.ns", "orders-rel");
  g_autofree gchar *observed = g_strdup_printf ("%s_observed", relation);
  SnapshotProbe probe = { observed, 0, FALSE };
  g_assert_cmpint (wyl_handle_snapshot_fact_graph_relation (handle, tenant_id,
      graph_id, observed, handle_snapshot_cb, &probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (probe.count, ==, 1);
  g_assert_true (probe.saw_order_b);
}

typedef struct
{
  guint total;
  guint ready;
  guint unavailable;
  guint empty;
  wyl_fact_graph_state_t last_state;
  gboolean saw_tenant_a_ready;
  gboolean saw_tenant_a_stale;
  gboolean saw_tenant_b_unavailable;
} FactStatusProbe;

static wyrelog_error_t
fact_status_cb (const wyl_fact_graph_status_t *status, gpointer user_data)
{
  FactStatusProbe *probe = user_data;
  probe->total++;
  probe->last_state = status->state;
  if (status->state == WYL_FACT_GRAPH_STATE_READY)
    probe->ready++;
  if (status->state == WYL_FACT_GRAPH_STATE_STORE_UNAVAILABLE)
    probe->unavailable++;
  if (status->state == WYL_FACT_GRAPH_STATE_EMPTY)
    probe->empty++;
  if (g_strcmp0 (status->tenant_id, "tenant-a") == 0
      && g_strcmp0 (status->graph_id, "orders") == 0
      && status->state == WYL_FACT_GRAPH_STATE_READY
      && status->queryable && status->last_error_class == NULL)
    probe->saw_tenant_a_ready = TRUE;
  if (g_strcmp0 (status->tenant_id, "tenant-a") == 0
      && g_strcmp0 (status->graph_id, "orders") == 0
      && status->state == WYL_FACT_GRAPH_STATE_STORE_UNAVAILABLE
      && status->queryable
      && g_strcmp0 (status->last_error_class, "store_unavailable") == 0)
    probe->saw_tenant_a_stale = TRUE;
  if (g_strcmp0 (status->tenant_id, "tenant-b") == 0
      && g_strcmp0 (status->graph_id, "orders") == 0
      && status->state == WYL_FACT_GRAPH_STATE_STORE_UNAVAILABLE
      && !status->queryable
      && g_strcmp0 (status->last_error_class, "store_unavailable") == 0)
    probe->saw_tenant_b_unavailable = TRUE;
  return WYRELOG_E_OK;
}

static void
assert_handle_stale_fact_status (WylHandle *handle)
{
  FactStatusProbe probe = { 0 };
  g_assert_cmpint (wyl_handle_foreach_fact_graph_status (handle,
      fact_status_cb, &probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (probe.total, ==, 2);
  g_assert_cmpuint (probe.ready, ==, 0);
  g_assert_cmpuint (probe.unavailable, ==, 2);
  g_assert_true (probe.saw_tenant_a_stale);
  g_assert_true (probe.saw_tenant_b_unavailable);
}

static void
assert_handle_fact_status (WylHandle *handle)
{
  FactStatusProbe probe = { 0 };
  g_assert_cmpint (wyl_handle_foreach_fact_graph_status (handle,
      fact_status_cb, &probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (probe.total, ==, 2);
  g_assert_cmpuint (probe.ready, ==, 1);
  g_assert_cmpuint (probe.unavailable, ==, 1);
  g_assert_true (probe.saw_tenant_a_ready);
  g_assert_true (probe.saw_tenant_b_unavailable);

  g_autofree gchar *json = wyl_daemon_fact_status_json (handle, TRUE, NULL);
  g_assert_nonnull (json);
  g_assert_nonnull (strstr (json, "\"status\":\"degraded\""));
  g_assert_nonnull (strstr (json, "\"tenant_id\":\"tenant-a\""));
  g_assert_nonnull (strstr (json, "\"tenant_id\":\"tenant-b\""));
  g_assert_nonnull (strstr (json, "\"graph_id\":\"orders\""));
  g_assert_nonnull (strstr (json,
      "\"last_error_class\":\"store_unavailable\""));
  g_assert_null (strstr (json, "facts.duckdb"));
  g_assert_null (strstr (json, "storage_path"));

  /*
   * #1031: a tenant filter renders one tenant's graphs and counts only.  The
   * unfiltered call above cannot tell "scoped to my tenant" from "not scoped
   * at all", so this is the assertion that dies if the filter is dropped.
   * tenant-b holds the unavailable graph, so the scoped aggregate must also
   * fall back to "ready" and a total of one -- pinning that the filter skips
   * before counting, not merely before rendering.
   */
  g_autofree gchar *scoped = wyl_daemon_fact_status_json (handle, TRUE,
          "tenant-a");
  g_assert_nonnull (scoped);
  g_assert_nonnull (strstr (scoped, "\"tenant_id\":\"tenant-a\""));
  g_assert_null (strstr (scoped, "\"tenant_id\":\"tenant-b\""));
  g_assert_nonnull (strstr (scoped, "\"graphs_total\":1"));
  g_assert_nonnull (strstr (scoped, "\"graphs_ready\":1"));
  g_assert_nonnull (strstr (scoped, "\"status\":\"ready\""));
  g_assert_null (strstr (scoped, "\"last_error_class\":\"store_unavailable\""));

  /* The anonymous shape keeps the deployment-wide counts and emits no rows,
   * so no identifier reaches a caller that presented no credential. */
  g_autofree gchar *aggregate = wyl_daemon_fact_status_json (handle, FALSE,
          NULL);
  g_assert_nonnull (aggregate);
  g_assert_nonnull (strstr (aggregate, "\"graphs_total\":2"));
  g_assert_null (strstr (aggregate, "\"graphs\""));
  g_assert_null (strstr (aggregate, "\"tenant_id\""));
  g_assert_null (strstr (aggregate, "\"graph_id\""));
}

typedef struct
{
  const gchar *relation;
  guint count;
  gint64 handle;
} CompoundSnapshotProbe;

static void
compound_snapshot_cb (const gchar *relation, const gint64 *row, guint ncols,
    gpointer user_data)
{
  CompoundSnapshotProbe *probe = user_data;
  if (g_strcmp0 (relation, probe->relation) != 0 || ncols != 1)
    return;
  probe->count++;
  if (probe->handle > 0)
    g_assert_cmpint (probe->handle, ==, row[0]);
  probe->handle = row[0];
}

static gint64
snapshot_single_compound_handle (WylEngine *engine, const gchar *relation_name)
{
  g_autofree gchar *relation = wyl_fact_replay_wirelog_relation_name
        ("logistics", relation_name);
  g_autofree gchar *observed = g_strdup_printf ("%s_observed", relation);
  CompoundSnapshotProbe probe = { observed, 0, 0 };
  g_assert_cmpint (wyl_engine_snapshot (engine, observed, compound_snapshot_cb,
      &probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (probe.count, >, 0);
  g_assert_cmpint (probe.handle, >, 0);
  return probe.handle;
}

/* Abort a forget at a named durable boundary, the way a crash would. */
static wyrelog_error_t
forget_crash_at (const gchar *point, gpointer user_data)
{
  return g_strcmp0 (point, (const gchar *) user_data) == 0
         ? WYRELOG_E_IO : WYRELOG_E_OK;
}

static gint64
count_in_graph_store (wyl_policy_store_t *policy, const gchar *tenant_id,
    const gchar *graph_id, const gchar *sql)
{
  g_autofree gchar *storage_path = lookup_graph_storage_path (policy,
          tenant_id, graph_id);
  g_assert_nonnull (storage_path);
  g_autofree gchar *fact_path = g_build_filename (storage_path,
          "facts.duckdb", NULL);
  g_autoptr (wyl_fact_store_t) store = NULL;
  g_assert_cmpint (wyl_fact_store_open (fact_path, &store), ==, WYRELOG_E_OK);
  gint64 value = 0;
  g_assert_cmpint (wyl_fact_store_test_query_int64 (store, sql, &value), ==,
      WYRELOG_E_OK);
  return value;
}

/* Issue #547: boot reconciliation must converge each graph's own pending work,
 * and a graph it cannot open must not stop the daemon from starting.
 *
 * The single-graph case cannot show either property: a driver that reconciled
 * one hard-coded graph would pass it, and a driver that propagated failure
 * would never be exercised. */
static void
test_boot_forget_is_per_graph_and_never_aborts (void)
{
  TEST ("boot converges each graph's own forget and survives one it cannot "
      "open");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-forget-multi-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);
  g_autofree gchar *broken_path = NULL;

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
    create_graph_with_schema (policy, root, "tenant-a", "orders");
    create_graph_with_schema (policy, root, "tenant-b", "orders");
    create_graph_with_schema (policy, root, "tenant-a", "broken");
    append_order_batches (policy, root, "tenant-a", "orders");
    append_order_batches (policy, root, "tenant-b", "orders");
    append_order_batches (policy, root, "tenant-a", "broken");

    const wyl_policy_fact_relation_schema_column_t columns[] = {
      {"order_id", "symbol", FALSE, TRUE},
      {"amount", "int64", FALSE, TRUE},
      {"expedited", "bool", FALSE, TRUE},
    };
    /* Crash a forget on BOTH healthy graphs, of different batches, so a
     * driver that reconciles one graph for another cannot pass. */
    const gchar *tenants[] = { "tenant-a", "tenant-b" };
    const gchar *batches[] = { "batch-1", "batch-2" };
    for (gsize i = 0; i < G_N_ELEMENTS (tenants); i++) {
      g_autofree gchar *storage_path = lookup_graph_storage_path (policy,
              tenants[i], "orders");
      g_assert_nonnull (storage_path);
      g_autofree gchar *fact_path = g_build_filename (storage_path,
              "facts.duckdb", NULL);
      g_autoptr (wyl_fact_store_t) store = NULL;
      g_assert_cmpint (wyl_fact_store_open (fact_path, &store), ==,
          WYRELOG_E_OK);
      wyl_policy_fact_relation_schema_options_t schema = make_schema
            (tenants[i], "orders", columns, G_N_ELEMENTS (columns));
      wyl_fact_store_forget_options_t opts = {
        .batch_id = batches[i],
        .operator_id = "admin",
        .reason = "gdpr-erasure",
        .checkpoint = forget_crash_at,
        .checkpoint_data = (gpointer) "before_completion",
      };
      g_assert_cmpint (wyl_fact_store_forget (store, &schema, &opts, NULL),
          !=, WYRELOG_E_OK);
    }

    /* And corrupt a third graph's store so its reconcile cannot succeed. */
    g_autofree gchar *broken_storage = lookup_graph_storage_path (policy,
            "tenant-a", "broken");
    g_assert_nonnull (broken_storage);
    broken_path = g_build_filename (broken_storage, "facts.duckdb", NULL);
    g_assert_true (g_file_set_contents (broken_path, "not a database", -1,
        NULL));
    g_assert_true (wyl_test_secure_regular_file (broken_path, &error));
    g_assert_no_error (error);
  }

  /* The daemon must still start. */
  {
    g_autoptr (WylHandle) handle = NULL;
    const WylHandleOpenOptions opts = {
      .policy_store_path = policy_path,
      .fact_root = root,
    };
    g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
        WYRELOG_E_OK);
  }

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    /* Each healthy graph converged its OWN batch. */
    g_assert_cmpint (count_in_graph_store (policy, "tenant-a", "orders",
        "SELECT COUNT(*) FROM fact_forget_intent WHERE state = 'PENDING';"),
        ==, 0);
    g_assert_cmpint (count_in_graph_store (policy, "tenant-b", "orders",
        "SELECT COUNT(*) FROM fact_forget_intent WHERE state = 'PENDING';"),
        ==, 0);
    g_assert_cmpint (count_in_graph_store (policy, "tenant-a", "orders",
        "SELECT COUNT(*) FROM fact_batches WHERE batch_id = 'batch-1';"),
        ==, 0);
    g_assert_cmpint (count_in_graph_store (policy, "tenant-b", "orders",
        "SELECT COUNT(*) FROM fact_batches WHERE batch_id = 'batch-2';"),
        ==, 0);
    /* Each converged only its own: the other graph's batch is untouched. */
    g_assert_cmpint (count_in_graph_store (policy, "tenant-a", "orders",
        "SELECT COUNT(*) FROM fact_batches WHERE batch_id = 'batch-2';"),
        ==, 1);
    g_assert_cmpint (count_in_graph_store (policy, "tenant-b", "orders",
        "SELECT COUNT(*) FROM fact_batches WHERE batch_id = 'batch-1';"),
        ==, 1);
  }

  remove_tree (root);
}

static void
assert_boot_forget_attribution (wyl_policy_store_t *policy,
    const gchar *state, gboolean completed)
{
  g_autofree gchar *intent_sql = g_strdup_printf (
    "SELECT COUNT(*) FROM fact_forget_intent WHERE batch_id = 'batch-1' "
    "AND state = '%s' AND actor_subject_id = 'authenticated-admin' "
    "AND request_id = 'original-forget-request' "
    "AND operator = 'claimed-operator' "
    "AND operator_annotation = 'erasure-ticket';", state);
  g_assert_cmpint (count_in_graph_store (policy, "tenant-a", "orders",
      intent_sql), ==, 1);
  g_assert_cmpint (count_in_graph_store (policy, "tenant-a", "orders",
      "SELECT COUNT(*) FROM fact_forget_audit WHERE batch_id = 'batch-1';"),
      ==, completed ? 1 : 0);
  if (completed)
    g_assert_cmpint (count_in_graph_store (policy, "tenant-a", "orders",
        "SELECT COUNT(*) FROM fact_forget_audit WHERE batch_id = 'batch-1' "
        "AND actor_subject_id = 'authenticated-admin' "
        "AND request_id = 'original-forget-request' "
        "AND operator = 'claimed-operator' "
        "AND operator_annotation = 'erasure-ticket';"), ==, 1);
}

/* Issue #547: a forget interrupted by a crash leaves a durable PENDING intent
 * that nothing in the request path resumes.  Starting the daemon must converge
 * it.  The proof is a fresh handle open and the durable state afterwards --
 * this test never calls the reconciler itself, because doing so would prove
 * only that the reconciler works, not that anything drives it. */
static void
test_boot_converges_interrupted_forget (void)
{
  TEST ("opening a handle converges a forget a crash left pending");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-forget-boot-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
    create_graph_with_schema (policy, root, "tenant-a", "orders");
    append_order_batches (policy, root, "tenant-a", "orders");

    /* Crash a forget of batch-1 just before it records completion. */
    g_autofree gchar *storage_path = lookup_graph_storage_path (policy,
            "tenant-a", "orders");
    g_assert_nonnull (storage_path);
    g_autofree gchar *fact_path = g_build_filename (storage_path,
            "facts.duckdb", NULL);
    g_autoptr (wyl_fact_store_t) store = NULL;
    g_assert_cmpint (wyl_fact_store_open (fact_path, &store), ==,
        WYRELOG_E_OK);
    const wyl_policy_fact_relation_schema_column_t columns[] = {
      {"order_id", "symbol", FALSE, TRUE},
      {"amount", "int64", FALSE, TRUE},
      {"expedited", "bool", FALSE, TRUE},
    };
    wyl_policy_fact_relation_schema_options_t schema = make_schema ("tenant-a",
            "orders", columns, G_N_ELEMENTS (columns));
    wyl_fact_store_forget_options_t opts = {
      .batch_id = "batch-1",
      .operator_id = "claimed-operator",
      .authenticated_actor_subject_id = "authenticated-admin",
      .request_id = "original-forget-request",
      .operator_annotation = "erasure-ticket",
      .reason = "gdpr-erasure",
      .checkpoint = forget_crash_at,
      .checkpoint_data = (gpointer) "before_completion",
    };
    g_assert_cmpint (wyl_fact_store_forget (store, &schema, &opts, NULL), !=,
        WYRELOG_E_OK);
  }

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    /* Durable evidence that the crash left work behind. */
    assert_boot_forget_attribution (policy, "PENDING", FALSE);
    g_assert_cmpint (count_in_graph_store (policy, "tenant-a", "orders",
        "SELECT COUNT(*) FROM fact_forget_intent WHERE state = 'PENDING';"),
        ==, 1);
  }

  /* The restart.  Nothing else in this test touches the reconciler. */
  {
    g_autoptr (WylHandle) handle = NULL;
    const WylHandleOpenOptions opts = {
      .policy_store_path = policy_path,
      .fact_root = root,
    };
    g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
        WYRELOG_E_OK);
    /* This graph is not sealed, so the very same snapshot call succeeds -- and
     * returns nothing, because batch-1 asserted both orders while batch-2 only
     * retracted one, so erasing batch-1 leaves no net fact.  The sealed twin
     * of this test asserts this call fails outright; the pairing is what makes
     * that failure attributable to the seal rather than to a mistyped relation
     * name. */
    g_autofree gchar *relation = wyl_fact_replay_wirelog_relation_name
          ("shop.ns", "orders-rel");
    g_autofree gchar *observed = g_strdup_printf ("%s_observed", relation);
    SnapshotProbe probe = { observed, 0, FALSE };
    g_assert_cmpint (wyl_handle_snapshot_fact_graph_relation (handle,
        "tenant-a", "orders", observed, handle_snapshot_cb, &probe), ==,
        WYRELOG_E_OK);
    g_assert_cmpuint (probe.count, ==, 0);
  }

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    /* Converged: no pending intent, and the batch really is gone. */
    assert_boot_forget_attribution (policy, "COMPLETED", TRUE);
    g_assert_cmpint (count_in_graph_store (policy, "tenant-a", "orders",
        "SELECT COUNT(*) FROM fact_forget_intent WHERE state = 'PENDING';"),
        ==, 0);
    g_assert_cmpint (count_in_graph_store (policy, "tenant-a", "orders",
        "SELECT COUNT(*) FROM fact_batches WHERE batch_id = 'batch-1';"),
        ==, 0);
    g_assert_cmpint (count_in_graph_store (policy, "tenant-a", "orders",
        "SELECT COUNT(*) FROM fact_forget_audit WHERE batch_id = 'batch-1';"),
        ==, 1);
  }

  remove_tree (root);
}

/* Issue #547: sealing blocks admission of new data, not erasure of data
 * already stored.  A sealed graph refuses forget at the request boundary, so
 * a forget a crash left pending on one has no in-product remedy at all except
 * this one.  That makes the sealed case the reason boot reconciliation exists,
 * not an edge of it.
 *
 * This is also the property #548 has to preserve when it turns sealing into a
 * runtime barrier: startup may publish no engine for a sealed graph, and this
 * test asserts it does not, but it must still open that graph's store to
 * finish an erasure already recorded against it. */
static void
test_boot_converges_forget_on_sealed_graph (void)
{
  TEST ("opening a handle converges a pending forget on a sealed graph");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-forget-sealed-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
    create_graph_with_schema (policy, root, "tenant-a", "orders");
    append_order_batches (policy, root, "tenant-a", "orders");

    g_autofree gchar *storage_path = lookup_graph_storage_path (policy,
            "tenant-a", "orders");
    g_assert_nonnull (storage_path);
    g_autofree gchar *fact_path = g_build_filename (storage_path,
            "facts.duckdb", NULL);
    g_autoptr (wyl_fact_store_t) store = NULL;
    g_assert_cmpint (wyl_fact_store_open (fact_path, &store), ==,
        WYRELOG_E_OK);
    const wyl_policy_fact_relation_schema_column_t columns[] = {
      {"order_id", "symbol", FALSE, TRUE},
      {"amount", "int64", FALSE, TRUE},
      {"expedited", "bool", FALSE, TRUE},
    };
    wyl_policy_fact_relation_schema_options_t schema = make_schema ("tenant-a",
            "orders", columns, G_N_ELEMENTS (columns));
    wyl_fact_store_forget_options_t opts = {
      .batch_id = "batch-1",
      .operator_id = "claimed-operator",
      .authenticated_actor_subject_id = "authenticated-admin",
      .request_id = "original-forget-request",
      .operator_annotation = "erasure-ticket",
      .reason = "gdpr-erasure",
      .checkpoint = forget_crash_at,
      .checkpoint_data = (gpointer) "before_completion",
    };
    g_assert_cmpint (wyl_fact_store_forget (store, &schema, &opts, NULL), !=,
        WYRELOG_E_OK);
    g_clear_pointer (&store, wyl_fact_store_close);

    /* Seal only after the crash, exactly as an operator sealing a graph with
     * unfinished erasure work would. */
    g_assert_cmpint (wyl_policy_store_seal_fact_graph (policy, "tenant-a",
        "orders"), ==, WYRELOG_E_OK);
  }

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    /* The seal really took: without this the test would prove nothing about
     * sealed graphs, because an unsealed one converges either way. */
    gboolean active = TRUE;
    g_assert_cmpint (wyl_policy_store_fact_graph_is_active (policy, "tenant-a",
        "orders", &active), ==, WYRELOG_E_OK);
    g_assert_false (active);
    assert_boot_forget_attribution (policy, "PENDING", FALSE);
    g_assert_cmpint (count_in_graph_store (policy, "tenant-a", "orders",
        "SELECT COUNT(*) FROM fact_forget_intent WHERE state = 'PENDING';"),
        ==, 1);
  }

  {
    g_autoptr (WylHandle) handle = NULL;
    const WylHandleOpenOptions opts = {
      .policy_store_path = policy_path,
      .fact_root = root,
    };
    g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
        WYRELOG_E_OK);
    /* A sealed graph gets no engine.  Convergence below is therefore not a
     * side effect of the graph having been replayed like any other. */
    g_autofree gchar *relation = wyl_fact_replay_wirelog_relation_name
          ("shop.ns", "orders-rel");
    g_autofree gchar *observed = g_strdup_printf ("%s_observed", relation);
    SnapshotProbe probe = { observed, 0, FALSE };
    g_assert_cmpint (wyl_handle_snapshot_fact_graph_relation (handle,
        "tenant-a", "orders", observed, handle_snapshot_cb, &probe), !=,
        WYRELOG_E_OK);
  }

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (count_in_graph_store (policy, "tenant-a", "orders",
        "SELECT COUNT(*) FROM fact_forget_intent WHERE state = 'PENDING';"),
        ==, 0);
    g_assert_cmpint (count_in_graph_store (policy, "tenant-a", "orders",
        "SELECT COUNT(*) FROM fact_batches WHERE batch_id = 'batch-1';"),
        ==, 0);
    g_assert_cmpint (count_in_graph_store (policy, "tenant-a", "orders",
        "SELECT COUNT(*) FROM fact_forget_audit WHERE batch_id = 'batch-1';"),
        ==, 1);
    /* The graph is still sealed: erasure converged without unsealing it. */
    assert_boot_forget_attribution (policy, "COMPLETED", TRUE);
    gboolean active = TRUE;
    g_assert_cmpint (wyl_policy_store_fact_graph_is_active (policy, "tenant-a",
        "orders", &active), ==, WYRELOG_E_OK);
    g_assert_false (active);
  }

  remove_tree (root);
}
#ifdef WYL_HAS_SECURE_DUCKDB_BRIDGE
static void
provisioned_871_create_graph (wyl_policy_store_t *policy, const gchar *root,
    const gchar *tenant_id, const gchar *graph_id)
{
  const wyl_policy_fact_graph_column_t graph_columns[] = {
    {"order_id", "symbol"},
    {"amount", "int64"},
    {"expedited", "bool"},
  };
  const wyl_policy_fact_graph_relation_t graph_relations[] = {
    {"orders-rel", graph_columns, G_N_ELEMENTS (graph_columns)},
  };
  const wyl_policy_fact_graph_create_options_t graph_opts = {
    .tenant_id = tenant_id,
    .graph_id = graph_id,
    .fact_root = root,
    .schema_version = 1,
    .owner_scope = tenant_id,
    .relations = graph_relations,
    .n_relations = G_N_ELEMENTS (graph_relations),
  };
  gchar op_uuid[WYL_ID_STRING_BUF] = { 0 };
  g_assert_cmpint (wyl_policy_store_create_fact_graph_provisioning (policy,
      &graph_opts, NULL, op_uuid), ==, WYRELOG_E_OK);
  g_assert_cmpstr (op_uuid, !=, "");
  g_assert_cmpint (wyl_fact_graph_provisioning_recover (policy, op_uuid, root,
      NULL), ==, WYRELOG_E_OK);

  const wyl_policy_fact_relation_schema_column_t columns[] = {
    {"order_id", "symbol", FALSE, TRUE},
    {"amount", "int64", FALSE, TRUE},
    {"expedited", "bool", FALSE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t schema = make_schema (tenant_id,
          graph_id, columns, G_N_ELEMENTS (columns));
  g_assert_cmpint (wyl_policy_store_register_fact_relation_schema (policy,
      &schema), ==, WYRELOG_E_OK);
}

static gchar *
provisioned_871_append_one (wyl_fact_store_t *store, const gchar *tenant_id,
    const gchar *graph_id, const gchar *batch_id,
    const gchar *idempotency_key, const gchar *order_id, gint64 amount,
    gboolean expedited)
{
  g_assert_cmpint (wyl_fact_store_create_schema (store), ==, WYRELOG_E_OK);
  const wyl_policy_fact_relation_schema_column_t columns[] = {
    {"order_id", "symbol", FALSE, TRUE},
    {"amount", "int64", FALSE, TRUE},
    {"expedited", "bool", FALSE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t schema = make_schema (tenant_id,
          graph_id, columns, G_N_ELEMENTS (columns));
  g_autofree gchar *table = wyl_fact_store_projection_table_name (&schema);
  g_assert_nonnull (table);
  wyl_fact_value_t values[] = {
    {.type = WYL_FACT_VALUE_SYMBOL,.as.text = order_id},
    {.type = WYL_FACT_VALUE_INT64,.as.int64_value = amount},
    {.type = WYL_FACT_VALUE_BOOL,.as.bool_value = expedited},
  };
  wyl_fact_row_t rows[] = {
    {values, G_N_ELEMENTS (values)},
  };
  const wyl_fact_store_batch_t batch = {
    .batch_id = batch_id,
    .tenant_id = tenant_id,
    .graph_id = graph_id,
    .namespace_id = "shop.ns",
    .relation_name = "orders-rel",
    .schema_version = 1,
    .source = "issue-871",
    .idempotency_key = idempotency_key,
    .op = WYL_FACT_STORE_OP_ASSERT,
    .rows = rows,
    .n_rows = G_N_ELEMENTS (rows),
  };
  gboolean inserted = FALSE;
  g_assert_cmpint (wyl_fact_store_append_batch (store, &schema, &batch,
      &inserted), ==, WYRELOG_E_OK);
  g_assert_true (inserted);
  return g_steal_pointer (&table);
}

static void
test_unleased_replay_rejects_metadata (void)
{
  const gchar *tenant = "tenant-1000";
  const gchar *graph = "orders";
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-replay-metadata-XXXXXX", &error);
  g_assert_no_error (error);
  g_autoptr (wyl_policy_store_t) policy = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &policy), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
  gboolean created = FALSE;
  register_test_human (policy, "tenant-owner");
  g_assert_cmpint (wyl_policy_store_create_tenant (policy, tenant,
      "tenant-owner", &created),
      ==, WYRELOG_E_OK);
  provisioned_871_create_graph (policy, root, tenant, graph);
  g_autoptr (wyl_fact_store_t) store = NULL;
  g_assert_cmpint (wyl_fact_store_open_provisioned_graph (policy, root,
      tenant, graph, TRUE, &store), ==, WYRELOG_E_OK);
  g_autofree gchar *table = provisioned_871_append_one (store, tenant, graph,
          "batch-1000", "key-1000", "order-b", 22, FALSE);
  g_clear_pointer (&store, wyl_fact_store_close);
  wyl_policy_fact_graph_info_t info = {
    .tenant_id = tenant, .graph_id = graph, .schema_version = 1,
  };
  g_autoptr (WylEngine) engine = NULL;
  g_assert_cmpint (wyl_fact_replay_open_graph_engine (policy, root, &info,
      &engine), ==, WYRELOG_E_OK);
  assert_replayed_order_b_only (engine);
  g_clear_pointer (&engine, wyl_engine_close);

  GPtrArray *records = NULL;
  g_assert_cmpint (wyl_policy_store_graph_provisioning_list (policy, tenant,
      &records), ==, WYRELOG_E_OK);
  g_assert_cmpuint (records->len, ==, 1);
  WylPolicyGraphProvisioningRecord *record = g_ptr_array_index (records, 0);
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  g_assert_cmpint (wyl_policy_store_open_fact_graph_directory (policy, root,
      tenant, graph, FALSE, &directory), ==, WYRELOG_E_OK);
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
  duckdb_disconnect (&conn);
  duckdb_close (&db);
  g_assert_cmpint (wyl_secure_duckdb_bridge_release_live (bridge), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_replay_open_graph_engine (policy, root, &info,
      &engine), ==, WYRELOG_E_POLICY);
  g_assert_null (engine);
  g_autoptr (WylFactGraphRuntimeManager) manager = NULL;
  g_assert_cmpint (wyl_fact_graph_runtime_manager_new (&manager), ==,
      WYRELOG_E_OK);
  wyl_fact_replay_summary_t summary = { 0 };
  (void) wyl_fact_replay_policy_graphs (policy, root, manager, &summary);
  g_assert_cmpuint (summary.graphs_loaded, ==, 0);
  g_assert_cmpuint (summary.graphs_degraded, ==, 1);
  WylFactGraphKey runtime_key = { 0 };
  g_assert_cmpint (wyl_fact_graph_key_init (&runtime_key, tenant, graph), ==,
      WYRELOG_E_OK);
  WylFactGraphSnapshot *snapshot = NULL;
  g_assert_cmpint (wyl_fact_graph_runtime_manager_acquire_snapshot (manager,
      &runtime_key, &snapshot), !=, WYRELOG_E_OK);
  g_assert_null (snapshot);

  g_assert_cmpint (wyl_secure_duckdb_bridge_open_live_pair (namespace_, TRUE,
      &bridge, &db, &conn), ==, WYRELOG_E_OK);
  g_autofree gchar *restore = g_strdup_printf
        ("UPDATE fact_store_metadata SET value='%s' WHERE key='store_uuid';",
          record->store_uuid);
  g_assert_cmpint (duckdb_query (conn, restore, &result), ==, DuckDBSuccess);
  duckdb_destroy_result (&result);
  duckdb_disconnect (&conn);
  duckdb_close (&db);
  g_assert_cmpint (wyl_secure_duckdb_bridge_release_live (bridge), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_replay_open_graph_engine (policy, root, &info,
      &engine), ==, WYRELOG_E_OK);
  assert_replayed_order_b_only (engine);
  g_clear_pointer (&engine, wyl_engine_close);
  wyl_fact_graph_key_clear (&runtime_key);
  g_clear_pointer (&manager, wyl_fact_graph_runtime_manager_unref);
  wyl_fact_artifact_namespace_free (namespace_);
  wyl_fact_graph_provisioned_pair_free (pair);
  wyl_fact_graph_directory_clear (&directory);
  g_ptr_array_unref (records);
  g_clear_pointer (&policy, wyl_policy_store_close);
  remove_tree (root);
}

static void
assert_provisioned_has_no_ledger (wyl_policy_store_t *policy,
    const gchar *root, const gchar *tenant, const gchar *graph)
{
  WylPolicyGraphMaterializationState state =
      WYL_POLICY_GRAPH_MATERIALIZATION_UNKNOWN;
  g_assert_cmpint (wyl_policy_store_read_fact_graph_materialization (policy,
      tenant, graph, &state), ==, WYRELOG_E_OK);
  g_assert_cmpint (state, ==, WYL_POLICY_GRAPH_MATERIALIZATION_NEVER);
  g_autoptr (wyl_fact_store_t) store = NULL;
  g_assert_cmpint (wyl_fact_store_open_provisioned_graph (policy, root,
      tenant, graph, FALSE, &store), ==, WYRELOG_E_OK);
  gboolean has_ledger = TRUE;
  g_assert_cmpint (wyl_fact_store_table_exists (store, "fact_batches",
      &has_ledger), ==, WYRELOG_E_OK);
  g_assert_false (has_ledger);
}

static wyrelog_error_t
provisioned_never_validate_bounded (wyl_policy_store_t *policy,
    const gchar *root, const wyl_policy_fact_graph_info_t *info)
{
  WylFactReplaySchedulerConfig config = {
    .global_concurrency = 2,
    .tenant_concurrency = 1,
    .global_queue_limit = 8,
    .tenant_queue_limit = 4,
    .row_limit = 100,
    .time_limit_us = 5 * G_TIME_SPAN_SECOND,
  };
  g_autoptr (WylFactReplayScheduler) scheduler = NULL;
  g_assert_cmpint (wyl_fact_replay_scheduler_new (&config, NULL, &scheduler),
      ==, WYRELOG_E_OK);
  BoundedRefreshCall call = {
    .policy = policy,
    .root = root,
    .info = info,
  };
  g_autoptr (WylFactReplayFuture) future = NULL;
  g_assert_cmpint (wyl_fact_replay_scheduler_submit (scheduler,
      info->tenant_id, info->graph_id, NULL, bounded_validation_job, &call,
      NULL, &future), ==, WYRELOG_E_OK);
  return wyl_fact_replay_future_wait (future);
}

/* #1524: provisioning writes a graph's store identity before its first batch
 * creates the ledger.  Validation must accept that store exactly while the
 * graph has never materialized, as replay does, instead of failing on the
 * missing ledger table. */
static void
test_provisioned_never_validation_matches_replay (void)
{
  const gchar *tenant = "tenant-1524";
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-replay-never-XXXXXX", &error);
  g_assert_no_error (error);
  g_autoptr (wyl_policy_store_t) policy = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &policy), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
  gboolean created = FALSE;
  register_test_human (policy, "tenant-owner");
  g_assert_cmpint (wyl_policy_store_create_tenant (policy, tenant,
      "tenant-owner", &created), ==, WYRELOG_E_OK);

  /* A graph created with no relation, as /graphs/create does, has nothing
   * to validate: not found, like a legacy graph with no store file. */
  const wyl_policy_fact_graph_create_options_t empty_opts = {
    .tenant_id = tenant,
    .graph_id = "empty",
    .fact_root = root,
    .schema_version = 1,
    .owner_scope = tenant,
  };
  gchar op_uuid[WYL_ID_STRING_BUF] = { 0 };
  g_assert_cmpint (wyl_policy_store_create_fact_graph_provisioning (policy,
      &empty_opts, NULL, op_uuid), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_provisioning_recover (policy, op_uuid, root,
      NULL), ==, WYRELOG_E_OK);
  assert_provisioned_has_no_ledger (policy, root, tenant, "empty");
  wyl_policy_fact_graph_info_t empty = {
    .tenant_id = tenant, .graph_id = "empty", .schema_version = 1,
  };
  g_assert_cmpint (wyl_fact_replay_validate_graph (policy, root, &empty), ==,
      WYRELOG_E_NOT_FOUND);
  guint64 batches = 1, rows = 1;
  g_assert_cmpint (wyl_fact_replay_validate_graph_with_orphan_candidates
        (policy, root, &empty, &batches, &rows), ==, WYRELOG_E_NOT_FOUND);
  g_assert_cmpuint (batches, ==, 0);
  g_assert_cmpuint (rows, ==, 0);
  g_assert_cmpint (provisioned_never_validate_bounded (policy, root, &empty),
      ==, WYRELOG_E_NOT_FOUND);
  /* Parity: the engine builder refuses the same graph the same way. */
  g_autoptr (WylEngine) engine = NULL;
  g_assert_cmpint (wyl_fact_replay_open_graph_engine (policy, root, &empty,
      &engine), ==, WYRELOG_E_NOT_FOUND);
  g_assert_null (engine);

  /* A declared relation with no batch validates, with no orphan candidate,
   * and the builder publishes it. */
  provisioned_871_create_graph (policy, root, tenant, "declared");
  assert_provisioned_has_no_ledger (policy, root, tenant, "declared");
  wyl_policy_fact_graph_info_t declared = {
    .tenant_id = tenant, .graph_id = "declared", .schema_version = 1,
  };
  g_assert_cmpint (wyl_fact_replay_validate_graph (policy, root, &declared),
      ==, WYRELOG_E_OK);
  batches = 1;
  rows = 1;
  g_assert_cmpint (wyl_fact_replay_validate_graph_with_orphan_candidates
        (policy, root, &declared, &batches, &rows), ==, WYRELOG_E_OK);
  g_assert_cmpuint (batches, ==, 0);
  g_assert_cmpuint (rows, ==, 0);
  g_assert_cmpint (provisioned_never_validate_bounded (policy, root,
      &declared), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_replay_open_graph_engine (policy, root, &declared,
      &engine), ==, WYRELOG_E_OK);
  g_clear_pointer (&engine, wyl_engine_close);

  /* Once the graph has materialized, a missing ledger means lost rows:
   * validation fails closed. */
  WylPolicyAuthorityMutationResult transition =
      WYL_POLICY_AUTHORITY_MUTATION_NOT_FOUND;
  g_assert_cmpint (wyl_policy_store_transition_fact_graph_materialization
        (policy, tenant, "declared", WYL_POLICY_GRAPH_MATERIALIZATION_NEVER,
      WYL_POLICY_GRAPH_MATERIALIZATION_MATERIALIZED, &transition), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (transition, ==, WYL_POLICY_AUTHORITY_MUTATION_APPLIED);
  g_assert_cmpint (wyl_fact_replay_validate_graph (policy, root, &declared),
      ==, WYRELOG_E_IO);
  g_assert_cmpint (wyl_fact_replay_validate_graph_with_orphan_candidates
        (policy, root, &declared, &batches, &rows), ==, WYRELOG_E_IO);
  g_assert_cmpint (provisioned_never_validate_bounded (policy, root,
      &declared), ==, WYRELOG_E_IO);
  g_assert_cmpint (wyl_fact_replay_open_graph_engine (policy, root, &declared,
      &engine), ==, WYRELOG_E_IO);
  g_assert_null (engine);

  g_clear_pointer (&policy, wyl_policy_store_close);
  remove_tree (root);
}

static gint64
provisioned_871_count (wyl_fact_store_t *store, const gchar *sql)
{
  gint64 value = 0;
  g_assert_cmpint (wyl_fact_store_test_query_int64 (store, sql, &value), ==,
      WYRELOG_E_OK);
  return value;
}

static gchar *
provisioned_871_text (wyl_fact_store_t *store, const gchar *sql)
{
  gchar *value = NULL;
  g_assert_cmpint (wyl_fact_store_test_query_text (store, sql, &value), ==,
      WYRELOG_E_OK);
  return value;
}

typedef struct
{
  guint seen;
  gboolean saw_active_ready;
  gboolean saw_sealed_without_engine;
} Provisioned871StatusProbe;

static wyrelog_error_t
provisioned_871_status_cb (const wyl_fact_graph_status_t *status,
    gpointer user_data)
{
  Provisioned871StatusProbe *probe = user_data;
  probe->seen++;
  if (g_strcmp0 (status->tenant_id, "tenant-871") == 0
      && g_strcmp0 (status->graph_id, "active-orders") == 0
      && status->state == WYL_FACT_GRAPH_STATE_READY && status->queryable
      && status->last_error_class == NULL)
    probe->saw_active_ready = TRUE;
  if (g_strcmp0 (status->tenant_id, "tenant-871") == 0
      && g_strcmp0 (status->graph_id, "sealed-orders") == 0
      && status->state != WYL_FACT_GRAPH_STATE_READY && !status->queryable)
    probe->saw_sealed_without_engine = TRUE;
  return WYRELOG_E_OK;
}
#endif

static void
test_replay_rejects_store_from_another_scope (void)
{
  TEST ("replay validates the store scope before publishing an engine");
  g_autoptr (wyl_policy_store_t) policy = NULL;
  g_autoptr (wyl_fact_store_t) store = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &policy), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_store_open (NULL, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_store_create_schema (store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_store_test_exec_sql (store,
      "INSERT INTO fact_store_metadata VALUES ('tenant_id','tenant-b');"
      "INSERT INTO fact_store_metadata VALUES ('graph_id','orders');"),
      ==, WYRELOG_E_OK);

  const wyl_policy_fact_graph_info_t graph_info = {
    .tenant_id = "tenant-a",
    .graph_id = "orders",
  };
  WylEngine *engine = GINT_TO_POINTER (1);
  g_assert_cmpint (wyl_fact_replay_open_graph_engine_with_store_for_test(
        policy, store, &graph_info, &engine), ==, WYRELOG_E_POLICY);
  g_assert_null (engine);
}

/* Issue #871: the legacy sealed-store path is covered above, but provisioned
 * stores cross a distinct authority gate.  This case proves startup may open
 * a retained SEALED pair to finish an already-recorded erasure without
 * publishing an engine or changing the graph's authority. */
static void
test_boot_converges_forget_on_sealed_provisioned_graph (void)
{
#ifndef WYL_HAS_SECURE_DUCKDB_BRIDGE
  g_test_skip ("requires the secure DuckDB provisioned-store bridge");
  return;
#else
  TEST ("opening a handle converges a provisioned sealed graph's pending "
      "forget");
  const gchar *tenant_id = "tenant-871";
  const gchar *target_graph = "sealed-orders";
  const gchar *control_graph = "active-orders";
  const gchar *batch_id = "sealed-batch-871";
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-provisioned-sealed-871-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);
  WylPolicyGraphAuthorityRecord *sealed_authority = NULL;
  g_autofree gchar *forget_op_uuid = NULL;

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==,
        WYRELOG_E_OK);
    gboolean created = FALSE;
    register_test_human (policy, "tenant-owner");
    g_assert_cmpint (wyl_policy_store_create_tenant (policy, tenant_id,
        "tenant-owner",
        &created), ==, WYRELOG_E_OK);
    g_assert_true (created);
    provisioned_871_create_graph (policy, root, tenant_id, target_graph);
    provisioned_871_create_graph (policy, root, tenant_id, control_graph);

    WylPolicyGraphAuthorityRecord *target_active = NULL;
    g_assert_cmpint (wyl_policy_store_read_graph_authority (policy, tenant_id,
        target_graph, &target_active), ==, WYRELOG_E_OK);
    g_assert_nonnull (target_active);
    g_assert_cmpint (target_active->lifecycle_state, ==,
        WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE);
    g_assert_cmpint (target_active->last_error_class, ==,
        WYL_POLICY_GRAPH_ERROR_NONE);
    g_assert_true (target_active->has_store_identity);
    g_assert_nonnull (target_active->store_uuid);
    g_assert_cmpstr (target_active->store_uuid, !=, "");

    g_autoptr (wyl_fact_store_t) control_store = NULL;
    g_assert_cmpint (wyl_fact_store_open_provisioned_graph (policy, root,
        tenant_id, control_graph, TRUE, &control_store), ==, WYRELOG_E_OK);
    g_autofree gchar *control_table = provisioned_871_append_one
          (control_store, tenant_id, control_graph, "control-batch-871",
            "control-key-871", "order-b", 22, FALSE);
    g_assert_cmpint (provisioned_871_count (control_store,
        "SELECT COUNT(*) FROM fact_batches "
        "WHERE batch_id = 'control-batch-871';"), ==, 1);
    g_clear_pointer (&control_store, wyl_fact_store_close);

    g_autoptr (wyl_fact_store_t) target_store = NULL;
    g_assert_cmpint (wyl_fact_store_open_provisioned_graph (policy, root,
        tenant_id, target_graph, TRUE, &target_store), ==, WYRELOG_E_OK);
    g_autofree gchar *target_table = provisioned_871_append_one
          (target_store, tenant_id, target_graph, batch_id, "sealed-key-871",
            "order-sealed", 71, TRUE);
    const wyl_policy_fact_relation_schema_column_t columns[] = {
      {"order_id", "symbol", FALSE, TRUE},
      {"amount", "int64", FALSE, TRUE},
      {"expedited", "bool", FALSE, TRUE},
    };
    wyl_policy_fact_relation_schema_options_t schema = make_schema (tenant_id,
            target_graph, columns, G_N_ELEMENTS (columns));
    const wyl_fact_store_forget_options_t forget_opts = {
      .batch_id = batch_id,
      .operator_id = "operator-871",
      .reason = "sealed-erasure-871",
      .checkpoint = forget_crash_at,
      .checkpoint_data = (gpointer) "after_intent",
    };
    g_assert_cmpint (wyl_fact_store_forget (target_store, &schema,
        &forget_opts, NULL), ==, WYRELOG_E_IO);
    g_assert_cmpint (provisioned_871_count (target_store,
        "SELECT COUNT(*) FROM fact_forget_intent "
        "WHERE batch_id = 'sealed-batch-871' AND state = 'PENDING' "
        "AND rows_purged = 1;"), ==, 1);
    g_assert_cmpint (provisioned_871_count (target_store,
        "SELECT COUNT(*) FROM fact_forget_intent "
        "WHERE batch_id = 'sealed-batch-871' AND state = 'COMPLETED';"), ==,
        0);
    g_assert_cmpint (provisioned_871_count (target_store,
        "SELECT COUNT(*) FROM fact_batches "
        "WHERE batch_id = 'sealed-batch-871';"), ==, 1);
    g_assert_cmpint (provisioned_871_count (target_store,
        "SELECT COUNT(*) FROM fact_event_log "
        "WHERE batch_id = 'sealed-batch-871';"), ==, 1);
    g_autofree gchar *projection_before_sql = g_strdup_printf
          ("SELECT COUNT(*) FROM %s WHERE __wyl_batch_id = "
            "'sealed-batch-871';", target_table);
    g_assert_cmpint (provisioned_871_count (target_store,
        projection_before_sql), ==, 1);
    g_assert_cmpint (provisioned_871_count (target_store,
        "SELECT COUNT(*) FROM fact_forget_audit "
        "WHERE batch_id = 'sealed-batch-871';"), ==, 0);
    forget_op_uuid = provisioned_871_text (target_store,
            "SELECT op_uuid FROM fact_forget_intent "
            "WHERE batch_id = 'sealed-batch-871' AND state = 'PENDING';");
    g_assert_nonnull (forget_op_uuid);
    g_clear_pointer (&target_store, wyl_fact_store_close);

    g_assert_cmpint (wyl_policy_store_seal_fact_graph (policy, tenant_id,
        target_graph), ==, WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_read_graph_authority (policy, tenant_id,
        target_graph, &sealed_authority), ==, WYRELOG_E_OK);
    g_assert_nonnull (sealed_authority);
    g_assert_cmpint (sealed_authority->lifecycle_state, ==,
        WYL_POLICY_GRAPH_LIFECYCLE_SEALED);
    g_assert_cmpint (sealed_authority->last_error_class, ==,
        WYL_POLICY_GRAPH_ERROR_NONE);
    g_assert_true (sealed_authority->has_store_identity);
    g_assert_cmpstr (sealed_authority->store_uuid, ==,
        target_active->store_uuid);
    g_assert_cmpuint (sealed_authority->format_version, ==,
        target_active->format_version);
    g_assert_cmpuint (sealed_authority->path_encoding_version, ==,
        target_active->path_encoding_version);
    g_assert_cmpuint (sealed_authority->lifecycle_generation, ==,
        target_active->lifecycle_generation + 1);
    g_assert_cmpuint (sealed_authority->reconciliation_generation, ==,
        target_active->reconciliation_generation);
    wyl_policy_graph_authority_record_free (target_active);
  }

  /* A genuinely fresh handle is the only thing allowed to drive reconcile. */
  {
    g_autoptr (WylHandle) handle = NULL;
    const WylHandleOpenOptions opts = {
      .policy_store_path = policy_path,
      .fact_root = root,
    };
    g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
        WYRELOG_E_OK);
    g_autofree gchar *relation = wyl_fact_replay_wirelog_relation_name
          ("shop.ns", "orders-rel");
    g_autofree gchar *observed = g_strdup_printf ("%s_observed", relation);
    SnapshotProbe control = { observed, 0, FALSE };
    g_assert_cmpint (wyl_handle_snapshot_fact_graph_relation (handle,
        tenant_id, control_graph, observed, handle_snapshot_cb, &control), ==,
        WYRELOG_E_OK);
    g_assert_cmpuint (control.count, ==, 1);
    g_assert_true (control.saw_order_b);
    SnapshotProbe sealed = { observed, 0, FALSE };
    g_assert_cmpint (wyl_handle_snapshot_fact_graph_relation (handle,
        tenant_id, target_graph, observed, handle_snapshot_cb, &sealed), ==,
        WYRELOG_E_POLICY);
    g_assert_cmpuint (sealed.count, ==, 0);
    Provisioned871StatusProbe statuses = { 0 };
    g_assert_cmpint (wyl_handle_foreach_fact_graph_status (handle,
        provisioned_871_status_cb, &statuses), ==, WYRELOG_E_OK);
    g_assert_cmpuint (statuses.seen, ==, 2);
    g_assert_true (statuses.saw_active_ready);
    g_assert_true (statuses.saw_sealed_without_engine);
  }

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    WylPolicyGraphAuthorityRecord *after = NULL;
    g_assert_cmpint (wyl_policy_store_read_graph_authority (policy, tenant_id,
        target_graph, &after), ==, WYRELOG_E_OK);
    g_assert_nonnull (after);
    g_assert_cmpint (after->lifecycle_state, ==,
        WYL_POLICY_GRAPH_LIFECYCLE_SEALED);
    g_assert_cmpint (after->last_error_class, ==,
        WYL_POLICY_GRAPH_ERROR_NONE);
    g_assert_true (after->has_store_identity);
    g_assert_cmpstr (after->store_uuid, ==, sealed_authority->store_uuid);
    g_assert_cmpuint (after->format_version, ==,
        sealed_authority->format_version);
    g_assert_cmpuint (after->path_encoding_version, ==,
        sealed_authority->path_encoding_version);
    g_assert_cmpuint (after->lifecycle_generation, ==,
        sealed_authority->lifecycle_generation);
    g_assert_cmpuint (after->reconciliation_generation, ==,
        sealed_authority->reconciliation_generation);
    wyl_policy_graph_authority_record_free (after);

    WylPolicyGraphAuthorityRecord *control_authority = NULL;
    g_assert_cmpint (wyl_policy_store_read_graph_authority (policy, tenant_id,
        control_graph, &control_authority), ==, WYRELOG_E_OK);
    g_assert_nonnull (control_authority);
    g_assert_cmpint (control_authority->lifecycle_state, ==,
        WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE);
    g_assert_cmpint (control_authority->last_error_class, ==,
        WYL_POLICY_GRAPH_ERROR_NONE);
    wyl_policy_graph_authority_record_free (control_authority);

    g_autoptr (wyl_fact_store_t) target_store = NULL;
    g_assert_cmpint (wyl_fact_store_open_provisioned_graph (policy, root,
        tenant_id, target_graph, FALSE, &target_store), ==, WYRELOG_E_OK);
    g_autofree gchar *pending_sql = g_strdup_printf
          ("SELECT COUNT(*) FROM fact_forget_intent WHERE op_uuid = '%s' "
            "AND state = 'PENDING';", forget_op_uuid);
    g_autofree gchar *completed_sql = g_strdup_printf
          ("SELECT COUNT(*) FROM fact_forget_intent WHERE op_uuid = '%s' "
            "AND state = 'COMPLETED' AND rows_purged = 1;", forget_op_uuid);
    g_assert_cmpint (provisioned_871_count (target_store, pending_sql), ==, 0);
    g_assert_cmpint (provisioned_871_count (target_store, completed_sql), ==,
        1);
    g_assert_cmpint (provisioned_871_count (target_store,
        "SELECT COUNT(*) FROM fact_batches "
        "WHERE batch_id = 'sealed-batch-871';"), ==, 0);
    g_assert_cmpint (provisioned_871_count (target_store,
        "SELECT COUNT(*) FROM fact_event_log "
        "WHERE batch_id = 'sealed-batch-871';"), ==, 0);
    const wyl_policy_fact_relation_schema_column_t columns[] = {
      {"order_id", "symbol", FALSE, TRUE},
      {"amount", "int64", FALSE, TRUE},
      {"expedited", "bool", FALSE, TRUE},
    };
    wyl_policy_fact_relation_schema_options_t schema = make_schema (tenant_id,
            target_graph, columns, G_N_ELEMENTS (columns));
    g_autofree gchar *target_table =
        wyl_fact_store_projection_table_name (&schema);
    g_autofree gchar *projection_after_sql = g_strdup_printf
          ("SELECT COUNT(*) FROM %s WHERE __wyl_batch_id = "
            "'sealed-batch-871';", target_table);
    g_assert_cmpint (provisioned_871_count (target_store,
        projection_after_sql), ==, 0);
    g_assert_cmpint (provisioned_871_count (target_store,
        "SELECT COUNT(*) FROM fact_forget_audit "
        "WHERE batch_id = 'sealed-batch-871';"), ==, 1);
    g_assert_cmpint (provisioned_871_count (target_store,
        "SELECT COUNT(*) FROM fact_forget_audit "
        "WHERE batch_id = 'sealed-batch-871' "
        "AND tenant_id = 'tenant-871' AND graph_id = 'sealed-orders' "
        "AND operator = 'operator-871' AND reason = 'sealed-erasure-871' "
        "AND rows_purged = 1;"), ==, 1);
  }

  wyl_policy_graph_authority_record_free (sealed_authority);
  remove_tree (root);
#endif
}


/* Leave a durable, unconverged erasure on a graph that is otherwise healthy.
 *
 * after_intent is the seam that matters: the intent is committed and no delete
 * has run, so the rows the intent names are still present and a reconcile that
 * executed would be visible as their absence.  Rewriting the intent's tenant
 * then makes the reconciler's per-intent scope check skip it -- POLICY, with
 * the store open, which is the ledger-was-read class rather than the
 * could-not-open class. */
/* Undo seed_unconverged_erasure's fault: strip the `missing__` prefix so the
 * intent names its real projection again and the next pass converges it.
 *
 * The strip happens in C rather than in SQL.  A `replace()` in the UPDATE
 * read more naturally, but it was the only DuckDB-side use of that function
 * in the tree -- every other one runs against SQLite -- and it failed on the
 * macOS row while passing everywhere else.  A bound parameter needs nothing
 * from the SQL dialect, so it cannot differ between rows.
 *
 * Every DuckDB failure here reports its own error text.  The previous form
 * asserted on the return code alone, so a failure showed up as `1 == 0` with
 * nothing saying why. */
static void
repair_forget_projection_table (wyl_fact_store_t *store)
{
  static const gchar prefix[] = "missing__";
  gchar *faulted = NULL;
  if (wyl_fact_store_test_query_text (store,
      "SELECT projection_table FROM fact_forget_intent "
      "WHERE state = 'PENDING';", &faulted) != WYRELOG_E_OK)
    g_error ("reading the faulted intent failed");
  g_assert_nonnull (faulted);
  g_assert_true (g_str_has_prefix (faulted, prefix));
  g_autofree gchar *real_name = g_strdup (faulted + sizeof (prefix) - 1);
  g_free (faulted);
  g_assert_true (real_name[strspn (real_name,
      "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")] ==
      '\0');
  g_autofree gchar *sql = g_strdup_printf
        ("UPDATE fact_forget_intent SET projection_table = '%s' "
          "WHERE state = 'PENDING';", real_name);
  if (wyl_fact_store_test_exec_sql (store, sql) != WYRELOG_E_OK)
    g_error ("the repair UPDATE failed");
}

static void
seed_unconverged_erasure (wyl_policy_store_t *policy, const gchar *tenant_id,
    const gchar *graph_id)
{
  g_autofree gchar *storage_path = lookup_graph_storage_path (policy,
          tenant_id, graph_id);
  g_assert_nonnull (storage_path);
  g_autofree gchar *fact_path = g_build_filename (storage_path,
          "facts.duckdb", NULL);
  g_autoptr (wyl_fact_store_t) store = NULL;
  g_assert_cmpint (wyl_fact_store_open (fact_path, &store), ==, WYRELOG_E_OK);
  const wyl_policy_fact_relation_schema_column_t columns[] = {
    {"order_id", "symbol", FALSE, TRUE},
    {"amount", "int64", FALSE, TRUE},
    {"expedited", "bool", FALSE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t schema = make_schema (tenant_id,
          graph_id, columns, G_N_ELEMENTS (columns));
  wyl_fact_store_forget_options_t opts = {
    .batch_id = "batch-1",
    .operator_id = "admin",
    .reason = "gdpr-erasure",
    .checkpoint = forget_crash_at,
    .checkpoint_data = (gpointer) "after_intent",
  };
  g_assert_cmpint (wyl_fact_store_forget (store, &schema, &opts, NULL), !=,
      WYRELOG_E_OK);

  /* Point the intent at a projection table that does not exist, so executing
   * it fails and it stays PENDING.  This used to rewrite the tenant to
   * `tenant-z` instead, which the reconciler refuses -- but since #941 an
   * identity mismatch is quarantined on the first pass that sees it, and
   * handle-open runs such a pass, so by replay time there would be no
   * outstanding erasure left to report.  A retryable failure is what an
   * unconverged erasure looks like now: quarantine is for the permanent
   * conditions, and this is not one of them. */
  g_assert_cmpint (wyl_fact_store_test_exec_sql (store,
      "UPDATE fact_forget_intent "
      "SET projection_table = 'missing__' || projection_table "
      "WHERE state = 'PENDING';"), ==, WYRELOG_E_OK);
}

/* No graph reports the forget axis.  Used where every graph is degraded for a
 * replay reason: the axis must not surface at all, rather than surfacing as
 * converged. */
static wyrelog_error_t
no_forget_state_cb (const wyl_fact_graph_status_t *status, gpointer user_data)
{
  (void) user_data;
  g_assert_cmpint (status->state, !=, WYL_FACT_GRAPH_STATE_FORGET_INCOMPLETE);
  return WYRELOG_E_OK;
}

static void
assert_no_graph_reports_forget_state (WylHandle *handle)
{
  g_assert_cmpint (wyl_handle_foreach_fact_graph_status (handle,
      no_forget_state_cb, NULL), ==, WYRELOG_E_OK);
  g_autofree gchar *json = wyl_daemon_fact_status_json (handle, TRUE, NULL);
  g_assert_nonnull (json);
  g_assert_null (strstr (json, "forget_incomplete"));
}

/* The state of the one graph a fixture holds, read through the same path the
 * daemon status surface uses. */
static wyl_fact_graph_state_t
assert_single_graph_state (WylHandle *handle)
{
  FactStatusProbe probe = { 0 };
  g_assert_cmpint (wyl_handle_foreach_fact_graph_status (handle,
      fact_status_cb, &probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (probe.total, ==, 1);
  return probe.last_state;
}

/* Issue #870: the verdict clears when the erasure converges, and a targeted
 * refresh must not clear it.
 *
 * These are the two halves of "the setter is total".  Boot writes CONVERGED on
 * success, so a graph that converges on a later replay heals itself -- without
 * that, the zero value is a lie and the graph stays incomplete for the life of
 * the process.  A targeted post-mutation refresh does not read the forget
 * ledger, so it learns nothing about any erasure and must leave the verdict
 * alone; clearing there would silently drop the signal on the next append. */
static void
test_forget_state_clears_on_convergence_but_not_on_refresh (void)
{
  TEST ("convergence clears the verdict; a targeted refresh does not");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-status-clear-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
    create_graph_with_schema (policy, root, "tenant-a", "orders");
    append_order_batches (policy, root, "tenant-a", "orders");
    seed_unconverged_erasure (policy, "tenant-a", "orders");
  }

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (assert_single_graph_state (handle), ==,
      WYL_FACT_GRAPH_STATE_FORGET_INCOMPLETE);

  /* A targeted refresh leaves it alone: it never read the ledger. */
  wyl_policy_store_t *policy = wyl_handle_get_policy_store (handle);
  wyl_policy_fact_graph_info_t info = { 0 };
  info.tenant_id = "tenant-a";
  info.graph_id = "orders";
  info.schema_version = 1;
  WylFactGraphRuntimeStatus rt = { 0 };
  g_assert_cmpint (wyl_handle_refresh_fact_graph (handle, &info, &rt), ==,
      WYRELOG_E_OK);
  wyl_fact_graph_runtime_status_clear (&rt);
  g_assert_cmpint (assert_single_graph_state (handle), ==,
      WYL_FACT_GRAPH_STATE_FORGET_INCOMPLETE);

  /* Repair the intent so the next full replay converges it -- the inverse of
   * the fixture's fault, so the two cannot drift apart. */
  {
    g_autofree gchar *sp = lookup_graph_storage_path (policy, "tenant-a",
            "orders");
    g_assert_nonnull (sp);
    g_autofree gchar *fp = g_build_filename (sp, "facts.duckdb", NULL);
    g_autoptr (wyl_fact_store_t) st = NULL;
    g_assert_cmpint (wyl_fact_store_open (fp, &st), ==, WYRELOG_E_OK);
    repair_forget_projection_table (st);
  }

  wyl_fact_replay_summary_t summary = { 0 };
  g_assert_cmpint (wyl_handle_replay_fact_graphs (handle, &summary), ==,
      WYRELOG_E_OK);
  g_assert_cmpuint (summary.graphs_forget_reconcile_failed, ==, 0);
  /* Converged, and the verdict cleared itself. */
  g_assert_cmpint (assert_single_graph_state (handle), ==,
      WYL_FACT_GRAPH_STATE_READY);
  g_autofree gchar *json = wyl_daemon_fact_status_json (handle, TRUE, NULL);
  g_assert_nonnull (json);
  g_assert_nonnull (strstr (json, "\"status\":\"ready\""));
  g_assert_null (strstr (json, "forget_incomplete"));

  remove_tree (root);
}

/* Issue #870 precedence, in the only state where it bites: a graph that is
 * BOTH incomplete and degraded for a replay reason.
 *
 * The rule is that the forget axis is consulted only where replay health would
 * report ready.  Every other test leaves the axis converged on a degraded
 * graph, so removing the rule changes nothing in them -- verified by mutation:
 * consulting the axis unconditionally survives the rest of the suite.  This
 * fixture is what makes the rule falsifiable, by composing an unconverged
 * erasure with the duplicate-schema-version collision that fails the engine
 * build.
 *
 * Masking is the intended behaviour, not a compromise: the engine class is the
 * more actionable of the two, an operator cannot act on the erasure until the
 * graph replays at all, and the aggregate is degraded either way.  What must
 * not happen is the reverse -- a replay failure reported as a compliance
 * state. */
static void
test_replay_failure_outranks_an_outstanding_erasure (void)
{
  TEST ("a graph both degraded and incomplete reports the replay reason");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-status-mask-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
    create_graph_with_schema (policy, root, "tenant-a", "orders");
    append_order_batches (policy, root, "tenant-a", "orders");
    seed_unconverged_erasure (policy, "tenant-a", "orders");

    /* A second schema version of the same relation collides on the
     * version-independent wirelog name, so the engine build fails.  Same
     * shape as /fact-replay/dup-version-degrades, which exists to pin that. */
    const wyl_policy_fact_relation_schema_column_t columns[] = {
      {"order_id", "symbol", FALSE, TRUE},
      {"amount", "int64", FALSE, TRUE},
    };
    wyl_policy_fact_relation_schema_options_t schema_v2 = make_schema
          ("tenant-a", "orders", columns, G_N_ELEMENTS (columns));
    schema_v2.schema_version = 2;
    schema_v2.relation_visible = FALSE;
    g_assert_cmpint (wyl_policy_store_register_fact_relation_schema (policy,
        &schema_v2), ==, WYRELOG_E_OK);

    g_autofree gchar *sp = lookup_graph_storage_path (policy, "tenant-a",
            "orders");
    g_assert_nonnull (sp);
    g_autofree gchar *fp = g_build_filename (sp, "facts.duckdb", NULL);
    g_autoptr (wyl_fact_store_t) st = NULL;
    g_assert_cmpint (wyl_fact_store_open (fp, &st), ==, WYRELOG_E_OK);
    wyl_fact_value_t v2[] = {
      {.type = WYL_FACT_VALUE_SYMBOL,.as.text = "order-c"},
      {.type = WYL_FACT_VALUE_INT64,.as.int64_value = 33},
    };
    wyl_fact_row_t r2[] = { {v2, 2} };
    const wyl_fact_store_batch_t b2 = {
      .batch_id = "batch-v2",
      .tenant_id = "tenant-a",
      .graph_id = "orders",
      .namespace_id = "shop.ns",
      .relation_name = "orders-rel",
      .schema_version = 2,
      .source = "test",
      .idempotency_key = "key-v2",
      .op = WYL_FACT_STORE_OP_ASSERT,
      .rows = r2,
      .n_rows = G_N_ELEMENTS (r2),
    };
    gboolean ins = FALSE;
    g_assert_cmpint (wyl_fact_store_append_batch (st, &schema_v2, &b2, &ins),
        ==, WYRELOG_E_OK);
  }

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);

  wyl_fact_replay_summary_t summary = { 0 };
  g_assert_cmpint (wyl_handle_replay_fact_graphs (handle, &summary), ==,
      WYRELOG_E_OK);
  /* Both conditions really are present: the erasure did not converge AND the
   * engine did not build.  Without these the test could pass by producing
   * neither. */
  g_assert_cmpuint (summary.graphs_forget_reconcile_failed, ==, 1);
  g_assert_cmpuint (summary.graphs_degraded, ==, 1);
  g_assert_cmpuint (summary.graphs_loaded, ==, 0);

  /* The replay reason wins, and the compliance state does not surface. */
  g_assert_cmpint (assert_single_graph_state (handle), !=,
      WYL_FACT_GRAPH_STATE_FORGET_INCOMPLETE);
  g_autofree gchar *json = wyl_daemon_fact_status_json (handle, TRUE, NULL);
  g_assert_nonnull (json);
  g_assert_null (strstr (json, "forget_incomplete"));
  g_assert_nonnull (strstr (json, "\"status\":\"degraded\""));

  remove_tree (root);
}

/* Issue #870: the setter must be called AFTER the graph's refresh, and this
 * is the test that fails if it moves.
 *
 * A plan sentence is not a guarantee.  Writing the verdict next to the
 * reconcile that produces it is the natural placement and is wrong: the setter
 * never creates an entry and refuses a tombstone, so an early write is dropped
 * and the refresh then publishes CONVERGED over it -- this issue's own defect,
 * reintroduced by call placement alone.
 *
 * The tombstone is reached without any fixture work, because retire_unseen
 * runs at the tail of every replay: a graph deleted from policy is retired,
 * and re-creating it under the same identity reuses the same on-disk store
 * with its pending intent intact, since deleting the policy row never touches
 * the DuckDB file. */
static void
test_forget_state_survives_retire_and_recreate (void)
{
  TEST ("an erasure outstanding across retire and recreate is still reported");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-status-recreate-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
    create_graph_with_schema (policy, root, "tenant-a", "orders");
    append_order_batches (policy, root, "tenant-a", "orders");
    seed_unconverged_erasure (policy, "tenant-a", "orders");
  }

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (assert_single_graph_state (handle), ==,
      WYL_FACT_GRAPH_STATE_FORGET_INCOMPLETE);

  wyl_policy_store_t *policy = wyl_handle_get_policy_store (handle);
  sqlite3 *db = wyl_policy_store_get_db (policy);
  g_assert_nonnull (db);

  /* Retire the graph: absent from policy, so the replay's tail sweep
   * tombstones its runtime entry. */
  g_assert_cmpint (sqlite3_exec (db,
      "DELETE FROM fact_relation_activation;"
      "DELETE FROM fact_relation_query_allowlist;"
      "DELETE FROM fact_relation_schema_columns;"
      "DELETE FROM fact_relation_schemas;"
      "DELETE FROM fact_namespaces;"
      "DELETE FROM fact_graph_query_allowlist;"
      "DELETE FROM fact_graph_relation_columns;"
      "DELETE FROM fact_graph_relations;"
      "DELETE FROM fact_graphs;", NULL, NULL, NULL), ==, SQLITE_OK);
  wyl_fact_replay_summary_t summary = { 0 };
  g_assert_cmpint (wyl_handle_replay_fact_graphs (handle, &summary), ==,
      WYRELOG_E_OK);
  g_assert_cmpuint (summary.graphs_seen, ==, 0);

  /* Re-create under the same identity.  The store, and its pending intent,
   * were never touched. */
  create_graph_with_schema (policy, root, "tenant-a", "orders");
  memset (&summary, 0, sizeof summary);
  g_assert_cmpint (wyl_handle_replay_fact_graphs (handle, &summary), ==,
      WYRELOG_E_OK);
  g_assert_cmpuint (summary.graphs_seen, ==, 1);
  g_assert_cmpuint (summary.graphs_forget_reconcile_failed, ==, 1);

  /* The verdict reached the surface across the tombstone.  Written before the
   * refresh it would have been refused, and the republish would report ready
   * on a graph still holding data it accepted an instruction to delete. */
  g_assert_cmpint (assert_single_graph_state (handle), ==,
      WYL_FACT_GRAPH_STATE_FORGET_INCOMPLETE);

  remove_tree (root);
}

/* Issue #870: a graph whose boot forget reconciliation did not converge must
 * not be reported ready.
 *
 * The fixture is a real unconverged erasure on an otherwise healthy ACTIVE
 * graph, not a synthesised runtime state: crash a forget at after_intent so
 * the intent is durable and no delete has run, then rewrite its tenant so the
 * reconciler's per-intent scope check skips it and returns POLICY with the
 * store open.  That is the ERROR class -- ledger read, intent not converged --
 * and it leaves the engine buildable, which is the combination the status
 * surface previously reported as ready.
 *
 * Every assertion about durable state comes first: if the seeding were wrong
 * and the reconcile actually converged, the still-PENDING and row-present
 * checks fail before any status assertion runs, so this cannot pass while
 * testing nothing. */
static void
test_status_is_not_ready_while_an_erasure_is_outstanding (void)
{
  TEST ("a graph with an unconverged erasure is not reported ready");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-status-erasure-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
    create_graph_with_schema (policy, root, "tenant-a", "orders");
    append_order_batches (policy, root, "tenant-a", "orders");
    seed_unconverged_erasure (policy, "tenant-a", "orders");
  }

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    /* Durable evidence the erasure really is outstanding, asserted before any
     * status claim depends on it. */
    g_assert_cmpint (count_in_graph_store (policy, "tenant-a", "orders",
        "SELECT COUNT(*) FROM fact_forget_intent WHERE state = 'PENDING';"),
        ==, 1);
    g_assert_cmpint (count_in_graph_store (policy, "tenant-a", "orders",
        "SELECT COUNT(*) FROM fact_batches WHERE batch_id = 'batch-1';"),
        ==, 1);
  }

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);

  FactStatusProbe probe = { 0 };
  g_assert_cmpint (wyl_handle_foreach_fact_graph_status (handle,
      fact_status_cb, &probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (probe.total, ==, 1);
  g_assert_cmpuint (probe.ready, ==, 0);

  g_autofree gchar *json = wyl_daemon_fact_status_json (handle, TRUE, NULL);
  g_assert_nonnull (json);
  /* The literal state name, not merely the tally: without its own case in
   * wyl_fact_graph_state_name an appended enum value renders as some other
   * string while every count assertion still passes. */
  g_assert_nonnull (strstr (json, "\"state\":\"forget_incomplete\""));
  g_assert_nonnull (strstr (json, "\"status\":\"degraded\""));
  g_assert_nonnull (strstr (json, "\"graphs_ready\":0"));
  g_assert_nonnull (strstr (json, "\"graphs_degraded\":1"));
  /* The graph still serves queries -- this is a health axis, not a barrier. */
  g_assert_nonnull (strstr (json, "\"queryable\":true"));
  /* Redaction is unchanged.  The last two are the ones a compliance state
   * would be tempted to carry -- the operator who requested the erasure and
   * the reason they gave -- and the fixture really does set both, so they can
   * fail.  `missing__` is the fixture's broken projection name; it has no
   * path to this JSON today, so treat it as a cheap tripwire rather than as
   * coverage. */
  g_assert_null (strstr (json, "facts.duckdb"));
  g_assert_null (strstr (json, "storage_path"));
  g_assert_null (strstr (json, root));
  g_assert_null (strstr (json, "admin"));
  g_assert_null (strstr (json, "gdpr-erasure"));
  g_assert_null (strstr (json, "batch-1"));
  g_assert_null (strstr (json, "missing__"));

  remove_tree (root);
}

static void
test_bounded_replay_preserves_published_generation (void)
{
  TEST ("bounded replay rejects cumulative rows before publication");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-replay-budget-XXXXXX", &error);
  g_assert_no_error (error);
  g_autoptr (wyl_policy_store_t) policy = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &policy), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
  create_compound_graph_with_schemas (policy, root, "tenant-a", "shipments");
  append_compound_route_batches (policy, "tenant-a", "shipments");
  g_autofree gchar *storage_path = lookup_graph_storage_path (policy,
          "tenant-a", "shipments");
  wyl_policy_fact_graph_info_t info = {
    .tenant_id = "tenant-a",
    .graph_id = "shipments",
    .storage_path = storage_path,
    .schema_version = 1,
  };
  g_autoptr (WylFactGraphRuntimeManager) runtime = NULL;
  g_assert_cmpint (wyl_fact_graph_runtime_manager_new (&runtime), ==,
      WYRELOG_E_OK);
  WylFactGraphRuntimeStatus seeded = { 0 };
  g_assert_cmpint (wyl_fact_replay_refresh_graph (policy, root, &info,
      runtime, &seeded), ==, WYRELOG_E_OK);
  g_assert_cmpuint (seeded.engine_generation, ==, 1);
  wyl_fact_graph_runtime_status_clear (&seeded);

  WylFactReplaySchedulerConfig config = {
    .global_concurrency = 2,
    .tenant_concurrency = 1,
    .global_queue_limit = 8,
    .tenant_queue_limit = 4,
    .row_limit = 1,
    .time_limit_us = 5 * G_TIME_SPAN_SECOND,
  };
  g_autoptr (WylFactReplayScheduler) scheduler = NULL;
  g_assert_cmpint (wyl_fact_replay_scheduler_new (&config, NULL, &scheduler),
      ==, WYRELOG_E_OK);
  BoundedRefreshCall call = {
    .policy = policy,
    .root = root,
    .info = &info,
    .runtime = runtime,
  };
  g_autoptr (WylFactReplayFuture) future = NULL;
  g_assert_cmpint (wyl_fact_replay_scheduler_submit (scheduler, "tenant-a",
      "shipments", NULL, bounded_refresh_job, &call, NULL, &future), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_replay_future_wait (future), ==,
      WYRELOG_E_RESOURCE_LIMIT);
  g_assert_cmpint (call.status.state, ==,
      WYL_FACT_GRAPH_RUNTIME_READY_STALE);
  g_assert_cmpint (call.status.last_replay_class, ==,
      WYL_FACT_GRAPH_REPLAY_RESOURCE_LIMIT);
  g_assert_cmpuint (call.status.engine_generation, ==, 1);
  g_assert_true (call.status.queryable);
  wyl_fact_graph_runtime_status_clear (&call.status);
  remove_tree (root);
}

static void
test_nonartifact_validation_cancels_before_query_teardown (void)
{
  TEST ("bounded non-artifact validation disconnects cancellation safely");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-replay-validation-cancel-XXXXXX", &error);
  g_assert_no_error (error);
  g_autoptr (wyl_policy_store_t) policy = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &policy), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
  create_compound_graph_with_schemas (policy, root, "tenant-a", "shipments");
  append_compound_route_batches (policy, "tenant-a", "shipments");
  g_autofree gchar *storage_path = lookup_graph_storage_path (policy,
          "tenant-a", "shipments");
  wyl_policy_fact_graph_info_t info = {
    .tenant_id = "tenant-a",
    .graph_id = "shipments",
    .storage_path = storage_path,
    .schema_version = 1,
  };
  WylFactReplaySchedulerConfig config = {
    .global_concurrency = 2,
    .tenant_concurrency = 1,
    .global_queue_limit = 8,
    .tenant_queue_limit = 4,
    .row_limit = 100,
    .time_limit_us = 5 * G_TIME_SPAN_SECOND,
  };
  g_autoptr (WylFactReplayScheduler) scheduler = NULL;
  g_assert_cmpint (wyl_fact_replay_scheduler_new (&config, NULL, &scheduler),
      ==, WYRELOG_E_OK);
  BoundedRefreshCall call = {
    .policy = policy,
    .root = root,
    .info = &info,
  };
  wyl_fact_replay_set_validation_connected_test_hook
    (cancel_connected_validation, NULL);
  g_autoptr (WylFactReplayFuture) future = NULL;
  g_assert_cmpint (wyl_fact_replay_scheduler_submit (scheduler, "tenant-a",
      "shipments", NULL, bounded_validation_job, &call, NULL, &future), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_replay_future_wait (future), ==,
      WYRELOG_E_CANCELLED);
  wyl_fact_replay_set_validation_connected_test_hook (NULL, NULL);
  remove_tree (root);
}

typedef struct
{
  GMutex mutex;
  GCond changed;
  gboolean release_first;
  gboolean later_tenant_started;
} StartupFairnessProbe;

typedef struct
{
  wyl_policy_store_t *policy;
  const gchar *root;
  WylFactGraphRuntimeManager *runtime;
  WylFactReplayScheduler *scheduler;
  WylFactReplaySchedulerConfig config;
  wyrelog_error_t rc;
} StartupFairnessRun;

static void
startup_fairness_hook (const gchar *tenant_id, const gchar *graph_id,
    gpointer user_data)
{
  (void) graph_id;
  StartupFairnessProbe *probe = user_data;
  g_mutex_lock (&probe->mutex);
  if (g_strcmp0 (tenant_id, "tenant-a") == 0) {
    while (!probe->release_first)
      g_cond_wait (&probe->changed, &probe->mutex);
  } else if (g_strcmp0 (tenant_id, "tenant-c") == 0
      && g_strcmp0 (graph_id, "graph-c-3") == 0) {
    probe->later_tenant_started = TRUE;
    g_cond_broadcast (&probe->changed);
  }
  g_mutex_unlock (&probe->mutex);
}

static gpointer
startup_fairness_run (gpointer user_data)
{
  StartupFairnessRun *run = user_data;
  wyl_fact_replay_summary_t summary = { 0 };
  run->rc = wyl_fact_replay_policy_graphs_scheduled (run->policy, run->root,
          run->runtime, run->scheduler, &run->config, &summary);
  return NULL;
}

static void
test_startup_rolls_past_one_producer_batch (void)
{
  TEST ("startup admits later tenants while an earlier tenant is stalled");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-replay-fair-startup-XXXXXX", &error);
  g_assert_no_error (error);
  g_autoptr (wyl_policy_store_t) policy = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &policy), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
  for (guint i = 1; i <= 3; i++) {
    g_autofree gchar *graph_a = g_strdup_printf ("graph-a-%u", i);
    g_autofree gchar *graph_c = g_strdup_printf ("graph-c-%u", i);
    create_compound_graph_with_schemas (policy, root, "tenant-a", graph_a);
    create_compound_graph_with_schemas (policy, root, "tenant-c", graph_c);
  }

  g_autoptr (WylFactGraphRuntimeManager) runtime = NULL;
  g_assert_cmpint (wyl_fact_graph_runtime_manager_new (&runtime), ==,
      WYRELOG_E_OK);
  WylFactReplaySchedulerConfig config = {
    .global_concurrency = 2,
    .tenant_concurrency = 1,
    .global_queue_limit = 2,
    .tenant_queue_limit = 1,
    .row_limit = 100,
    .time_limit_us = 30 * G_TIME_SPAN_SECOND,
  };
  g_autoptr (WylFactReplayScheduler) scheduler = NULL;
  g_assert_cmpint (wyl_fact_replay_scheduler_new (&config, NULL, &scheduler),
      ==, WYRELOG_E_OK);
  StartupFairnessProbe probe = { 0 };
  g_mutex_init (&probe.mutex);
  g_cond_init (&probe.changed);
  wyl_fact_replay_set_scheduled_start_test_hook (startup_fairness_hook,
      &probe);
  StartupFairnessRun run = {
    .policy = policy,
    .root = root,
    .runtime = runtime,
    .scheduler = scheduler,
    .config = config,
    .rc = WYRELOG_E_INTERNAL,
  };
  GThread *thread = g_thread_new ("startup-fairness", startup_fairness_run,
          &run);
  g_mutex_lock (&probe.mutex);
  gint64 deadline = g_get_monotonic_time () + 5 * G_TIME_SPAN_SECOND;
  while (!probe.later_tenant_started
      && g_cond_wait_until (&probe.changed, &probe.mutex, deadline))
    ;
  gboolean later_started = probe.later_tenant_started;
  probe.release_first = TRUE;
  g_cond_broadcast (&probe.changed);
  g_mutex_unlock (&probe.mutex);
  g_thread_join (thread);
  wyl_fact_replay_set_scheduled_start_test_hook (NULL, NULL);
  g_cond_clear (&probe.changed);
  g_mutex_clear (&probe.mutex);
  g_assert_true (later_started);
  g_assert_cmpint (run.rc, ==, WYRELOG_E_OK);
  remove_tree (root);
}

typedef struct
{
  wyl_policy_store_t *policy;
  gboolean mutated;
} StartupPolicySnapshotProbe;

static wyrelog_error_t
startup_policy_snapshot_pin (gpointer user_data,
    wyl_policy_store_t **out_policy)
{
  StartupPolicySnapshotProbe *probe = user_data;
  *out_policy = probe->policy;
  return WYRELOG_E_OK;
}

static void
startup_policy_snapshot_captured (WylFactReplayJobContext *job_context,
    gpointer user_data)
{
  (void) job_context;
  StartupPolicySnapshotProbe *probe = user_data;
  if (probe->mutated)
    return;
  sqlite3 *db = wyl_policy_store_get_db (probe->policy);
  probe->mutated = sqlite3_exec (db,
          "DELETE FROM fact_relation_schema_columns "
          "WHERE tenant_id='tenant-a' AND graph_id='orders';",
          NULL, NULL, NULL) == SQLITE_OK;
}

static void
test_startup_uses_per_job_immutable_policy_snapshot (void)
{
  TEST ("startup workers consume immutable post-admission policy snapshots");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-replay-policy-snapshot-XXXXXX", &error);
  g_assert_no_error (error);
  g_autoptr (wyl_policy_store_t) policy = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &policy), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
  create_graph_with_schema (policy, root, "tenant-a", "orders");
  append_order_batches (policy, root, "tenant-a", "orders");

  g_autoptr (WylFactGraphRuntimeManager) runtime = NULL;
  g_assert_cmpint (wyl_fact_graph_runtime_manager_new (&runtime), ==,
      WYRELOG_E_OK);
  WylFactReplaySchedulerConfig config;
  wyl_fact_replay_scheduler_config_defaults (&config);
  g_autoptr (WylFactReplayScheduler) scheduler = NULL;
  g_assert_cmpint (wyl_fact_replay_scheduler_new (&config, NULL, &scheduler),
      ==, WYRELOG_E_OK);
  StartupPolicySnapshotProbe probe = { policy, FALSE };
  const WylFactReplayPolicyProvider provider = {
    .pin = startup_policy_snapshot_pin,
    .user_data = &probe,
  };
  wyl_fact_replay_set_validation_connected_test_hook
    (startup_policy_snapshot_captured, &probe);
  wyl_fact_replay_summary_t summary = { 0 };
  g_assert_cmpint (wyl_fact_replay_policy_graphs_scheduled_with_provider
        (policy, root, runtime, scheduler, &config, &provider, &summary), ==,
      WYRELOG_E_OK);
  wyl_fact_replay_set_validation_connected_test_hook (NULL, NULL);
  g_assert_true (probe.mutated);
  g_assert_cmpuint (summary.graphs_seen, ==, 1);
  g_assert_cmpuint (summary.graphs_loaded, ==, 1);
  g_assert_cmpuint (summary.graphs_degraded, ==, 0);
  remove_tree (root);
}

static void
startup_policy_authority_changed (const gchar *tenant_id,
    const gchar *graph_id, gpointer user_data)
{
  StartupPolicySnapshotProbe *probe = user_data;
  if (probe->mutated || g_strcmp0 (tenant_id, "tenant-a") != 0
      || g_strcmp0 (graph_id, "orders") != 0)
    return;
  sqlite3 *db = wyl_policy_store_get_db (probe->policy);
  probe->mutated = sqlite3_exec (db,
          "UPDATE fact_graphs SET sealed=1 "
          "WHERE tenant_id='tenant-a' AND graph_id='orders';",
          NULL, NULL, NULL) == SQLITE_OK;
}

static void
test_startup_snapshot_includes_post_admission_graph_authority (void)
{
  TEST ("startup snapshot includes post-admission graph authority");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-replay-authority-snapshot-XXXXXX", &error);
  g_assert_no_error (error);
  g_autoptr (wyl_policy_store_t) policy = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &policy), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
  create_graph_with_schema (policy, root, "tenant-a", "orders");
  append_order_batches (policy, root, "tenant-a", "orders");
  g_autoptr (WylFactGraphRuntimeManager) runtime = NULL;
  g_assert_cmpint (wyl_fact_graph_runtime_manager_new (&runtime), ==,
      WYRELOG_E_OK);
  WylFactReplaySchedulerConfig config;
  wyl_fact_replay_scheduler_config_defaults (&config);
  g_autoptr (WylFactReplayScheduler) scheduler = NULL;
  g_assert_cmpint (wyl_fact_replay_scheduler_new (&config, NULL, &scheduler),
      ==, WYRELOG_E_OK);
  StartupPolicySnapshotProbe probe = { policy, FALSE };
  const WylFactReplayPolicyProvider provider = {
    .pin = startup_policy_snapshot_pin,
    .user_data = &probe,
  };
  wyl_fact_replay_set_scheduled_start_test_hook
    (startup_policy_authority_changed, &probe);
  wyl_fact_replay_summary_t summary = { 0 };
  g_assert_cmpint (wyl_fact_replay_policy_graphs_scheduled_with_provider
        (policy, root, runtime, scheduler, &config, &provider, &summary), ==,
      WYRELOG_E_OK);
  wyl_fact_replay_set_scheduled_start_test_hook (NULL, NULL);
  g_assert_true (probe.mutated);
  g_assert_cmpuint (summary.graphs_seen, ==, 1);
  g_assert_cmpuint (summary.graphs_loaded, ==, 0);
  g_assert_cmpuint (summary.graphs_sealed, ==, 1);
  remove_tree (root);
}

static void
test_targeted_refresh_uses_immutable_policy_snapshot (void)
{
  TEST ("targeted refresh retains one coherent post-admission policy view");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-replay-targeted-snapshot-XXXXXX", &error);
  g_assert_no_error (error);
  g_autoptr (wyl_policy_store_t) policy = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &policy), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
  create_graph_with_schema (policy, root, "tenant-a", "orders");
  append_order_batches (policy, root, "tenant-a", "orders");
  g_autofree gchar *storage_path = lookup_graph_storage_path (policy,
          "tenant-a", "orders");
  wyl_policy_fact_graph_info_t info = {
    .tenant_id = "tenant-a",
    .graph_id = "orders",
    .storage_path = storage_path,
    .schema_version = 1,
  };
  g_autoptr (WylFactGraphRuntimeManager) runtime = NULL;
  g_assert_cmpint (wyl_fact_graph_runtime_manager_new (&runtime), ==,
      WYRELOG_E_OK);
  WylFactReplaySchedulerConfig config;
  wyl_fact_replay_scheduler_config_defaults (&config);
  g_autoptr (WylFactReplayScheduler) scheduler = NULL;
  g_assert_cmpint (wyl_fact_replay_scheduler_new (&config, NULL, &scheduler),
      ==, WYRELOG_E_OK);
  StartupPolicySnapshotProbe probe = { policy, FALSE };
  wyl_fact_replay_set_validation_connected_test_hook
    (startup_policy_snapshot_captured, &probe);
  BoundedRefreshCall call = {
    .policy = policy,
    .root = root,
    .info = &info,
    .runtime = runtime,
  };
  g_autoptr (WylFactReplayFuture) future = NULL;
  g_assert_cmpint (wyl_fact_replay_scheduler_submit (scheduler, "tenant-a",
      "orders", NULL, bounded_refresh_job, &call, NULL, &future), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_replay_future_wait (future), ==, WYRELOG_E_OK);
  wyl_fact_replay_set_validation_connected_test_hook (NULL, NULL);
  g_assert_true (probe.mutated);
  g_assert_true (call.status.queryable);
  wyl_fact_graph_runtime_status_clear (&call.status);
  remove_tree (root);
}

static void
test_bounded_validation_owns_authority_and_preserves_graph_not_found (void)
{
  TEST ("bounded validation owns authority and preserves graph deletion");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-validation-authority-XXXXXX", &error);
  g_assert_no_error (error);
  g_autoptr (wyl_policy_store_t) policy = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &policy), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
  create_graph_with_schema (policy, root, "tenant-a", "orders");
  append_order_batches (policy, root, "tenant-a", "orders");
  wyl_policy_fact_graph_info_t stale = {
    .tenant_id = "tenant-a",
    .graph_id = "orders",
    .storage_path = "/caller/stale/authority",
    .schema_version = 999,
    .sealed = TRUE,
  };
  WylFactReplaySchedulerConfig config;
  wyl_fact_replay_scheduler_config_defaults (&config);
  g_autoptr (WylFactReplayScheduler) scheduler = NULL;
  g_assert_cmpint (wyl_fact_replay_scheduler_new (&config, NULL, &scheduler),
      ==, WYRELOG_E_OK);
  BoundedRefreshCall call = {
    .policy = policy,
    .root = root,
    .info = &stale,
  };
  g_autoptr (WylFactReplayFuture) future = NULL;
  g_assert_cmpint (wyl_fact_replay_scheduler_submit (scheduler, "tenant-a",
      "orders", NULL, bounded_validation_job, &call, NULL, &future), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_replay_future_wait (future), ==, WYRELOG_E_OK);
  g_clear_pointer (&future, wyl_fact_replay_future_unref);
  g_assert_cmpint (wyl_fact_replay_scheduler_submit (scheduler, "tenant-a",
      "orders", NULL, delete_then_bounded_validation_job, &call, NULL,
      &future), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_replay_future_wait (future), ==,
      WYRELOG_E_NOT_FOUND);
  remove_tree (root);
}

static void
test_direct_replay_retracts_and_mangles (void)
{
  TEST ("direct replay loads net facts with mangled relation names");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-replay-XXXXXX", &error);
  g_assert_no_error (error);
  g_assert_nonnull (root);
  g_autoptr (wyl_policy_store_t) policy = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &policy), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
  create_graph_with_schema (policy, root, "tenant-a", "orders");
  append_order_batches (policy, root, "tenant-a", "orders");

  GraphPathProbe info_probe = { "tenant-a", "orders", NULL };
  g_assert_cmpint (wyl_policy_store_foreach_fact_graph (policy, "tenant-a",
      capture_graph_path_cb, &info_probe), ==, WYRELOG_E_OK);
  g_assert_nonnull (info_probe.storage_path);
  wyl_policy_fact_graph_info_t info = {
    .tenant_id = "tenant-a",
    .graph_id = "orders",
    .storage_path = info_probe.storage_path,
    .schema_version = 1,
  };
  g_autoptr (WylEngine) engine = NULL;
  g_assert_cmpint (wyl_fact_replay_open_graph_engine (policy, root, &info,
      &engine), ==, WYRELOG_E_OK);
  assert_replayed_order_b_only (engine);
  g_free (info_probe.storage_path);
  g_clear_pointer (&engine, wyl_engine_close);
  g_clear_pointer (&policy, wyl_policy_store_close);
  remove_tree (root);
}

static void
test_replay_keeps_legacy_nullable_null_fail_closed (void)
{
  TEST ("legacy nullable NULL rows remain stored and fail replay closed");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-replay-legacy-null-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==,
        WYRELOG_E_OK);
    gboolean created = FALSE;
    register_test_human (policy, "tenant-owner");
    g_assert_cmpint (wyl_policy_store_create_tenant (policy, "tenant-a",
        "tenant-owner",
        &created), ==, WYRELOG_E_OK);

    const wyl_policy_fact_graph_column_t graph_columns[] = {
      {"key", "symbol"},
      {"value", "int64"},
    };
    const wyl_policy_fact_graph_relation_t graph_relations[] = {
      {"nullable-rel", graph_columns, G_N_ELEMENTS (graph_columns)},
    };
    const wyl_policy_fact_graph_create_options_t graph_opts = {
      .tenant_id = "tenant-a",
      .graph_id = "legacy-null",
      .fact_root = root,
      .schema_version = 1,
      .owner_scope = "tenant-a",
      .relations = graph_relations,
      .n_relations = G_N_ELEMENTS (graph_relations),
    };
    g_assert_cmpint (wyl_policy_store_create_fact_graph (policy, &graph_opts,
        NULL), ==, WYRELOG_E_OK);

    const wyl_policy_fact_relation_schema_column_t columns[] = {
      {"key", "symbol", FALSE, TRUE},
      {"value", "int64", TRUE, TRUE},
    };
    wyl_policy_fact_relation_schema_options_t schema = make_schema
          ("tenant-a", "legacy-null", columns, G_N_ELEMENTS (columns));
    schema.relation_name = "nullable-rel";
    g_assert_cmpint (wyl_policy_store_register_fact_relation_schema (policy,
        &schema), ==, WYRELOG_E_OK);

    g_autofree gchar *storage_path = lookup_graph_storage_path (policy,
            "tenant-a", "legacy-null");
    g_assert_nonnull (storage_path);
    g_autofree gchar *fact_path = g_build_filename (storage_path,
            "facts.duckdb", NULL);
    g_autoptr (wyl_fact_store_t) store = NULL;
    g_assert_cmpint (wyl_fact_store_open (fact_path, &store), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_fact_store_create_schema (store), ==, WYRELOG_E_OK);

    wyl_fact_value_t value[] = {
      {.type = WYL_FACT_VALUE_SYMBOL,.as.text = "legacy-key"},
      {.type = WYL_FACT_VALUE_INT64,.as.int64_value = 23},
    };
    const wyl_fact_row_t row[] = {
      {value, G_N_ELEMENTS (value)},
    };
    const wyl_fact_store_batch_t batch = {
      .batch_id = "legacy-null-batch",
      .tenant_id = "tenant-a",
      .graph_id = "legacy-null",
      .namespace_id = "shop.ns",
      .relation_name = "nullable-rel",
      .schema_version = 1,
      .idempotency_key = "legacy-null-key",
      .op = WYL_FACT_STORE_OP_ASSERT,
      .rows = row,
      .n_rows = G_N_ELEMENTS (row),
    };
    gboolean inserted = FALSE;
    g_assert_cmpint (wyl_fact_store_append_batch (store, &schema, &batch,
        &inserted), ==, WYRELOG_E_OK);
    g_assert_true (inserted);
    g_autofree gchar *table = wyl_fact_store_projection_table_name (&schema);
    g_autofree gchar *sql = g_strdup_printf
          ("UPDATE %s SET value = NULL WHERE __wyl_batch_id = "
            "'legacy-null-batch';", table);
    g_assert_cmpint (wyl_fact_store_test_exec_sql (store, sql), ==,
        WYRELOG_E_OK);
    gint64 legacy_batch_count = 0;
    g_assert_cmpint (wyl_fact_store_test_query_int64 (store,
        "SELECT COUNT(*) FROM fact_batches WHERE batch_id = "
        "'legacy-null-batch';", &legacy_batch_count), ==, WYRELOG_E_OK);
    g_assert_cmpint (legacy_batch_count, ==, 1);
  }

  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_autoptr (WylHandle) handle = NULL;
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);
  FactStatusProbe status = { 0 };
  g_assert_cmpint (wyl_handle_foreach_fact_graph_status (handle,
      fact_status_cb, &status), ==, WYRELOG_E_OK);
  g_assert_cmpuint (status.total, ==, 1);
  g_assert_cmpuint (status.ready, ==, 0);
  g_assert_cmpint (status.last_state, ==,
      WYL_FACT_GRAPH_STATE_SCHEMA_MISMATCH);
  g_autofree gchar *status_json = wyl_daemon_fact_status_json (handle, TRUE,
          NULL);
  g_assert_nonnull (status_json);
  g_assert_nonnull (strstr (status_json, "\"state\":\"schema_mismatch\""));
  g_assert_nonnull (strstr (status_json, "\"queryable\":false"));

  g_autofree gchar *storage_path = lookup_graph_storage_path
        (wyl_handle_get_policy_store (handle), "tenant-a", "legacy-null");
  g_assert_nonnull (storage_path);
  g_autofree gchar *fact_path = g_build_filename (storage_path,
          "facts.duckdb", NULL);
  g_autoptr (wyl_fact_store_t) store = NULL;
  g_assert_cmpint (wyl_fact_store_open (fact_path, &store), ==, WYRELOG_E_OK);
  const wyl_policy_fact_relation_schema_column_t columns[] = {
    {"key", "symbol", FALSE, TRUE},
    {"value", "int64", TRUE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t schema = make_schema
        ("tenant-a", "legacy-null", columns, G_N_ELEMENTS (columns));
  schema.relation_name = "nullable-rel";
  g_autofree gchar *table = wyl_fact_store_projection_table_name (&schema);
  g_autofree gchar *count_sql = g_strdup_printf
        ("SELECT COUNT(*) FROM %s WHERE value IS NULL AND "
          "__wyl_batch_id = 'legacy-null-batch';", table);
  gint64 count = 0;
  g_assert_cmpint (wyl_fact_store_test_query_int64 (store, count_sql, &count),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (count, ==, 1);
  g_clear_pointer (&store, wyl_fact_store_close);
  g_clear_object (&handle);
  remove_tree (root);
}

static void
test_direct_replay_shares_compounds_across_relations (void)
{
  TEST ("direct replay keeps compound handles graph scoped across relations");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-replay-compound-XXXXXX", &error);
  g_assert_no_error (error);
  g_assert_nonnull (root);
  g_autoptr (wyl_policy_store_t) policy = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &policy), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
  create_compound_graph_with_schemas (policy, root, "tenant-a", "shipments");
  append_compound_route_batches (policy, "tenant-a", "shipments");

  GraphPathProbe info_probe = { "tenant-a", "shipments", NULL };
  g_assert_cmpint (wyl_policy_store_foreach_fact_graph (policy, "tenant-a",
      capture_graph_path_cb, &info_probe), ==, WYRELOG_E_OK);
  g_assert_nonnull (info_probe.storage_path);
  wyl_policy_fact_graph_info_t info = {
    .tenant_id = "tenant-a",
    .graph_id = "shipments",
    .storage_path = info_probe.storage_path,
    .schema_version = 1,
  };
  g_autoptr (WylEngine) engine = NULL;
  g_assert_cmpint (wyl_fact_replay_open_graph_engine (policy, root, &info,
      &engine), ==, WYRELOG_E_OK);

  gint64 child_handle = snapshot_single_compound_handle (engine,
          "shipment-route");
  gint64 parent_handle = snapshot_single_compound_handle (engine,
          "shipment-audit");
  g_assert_cmpint (child_handle, >, 0);
  g_assert_cmpint (parent_handle, >, 0);
  g_free (info_probe.storage_path);
  g_clear_pointer (&engine, wyl_engine_close);
  g_clear_pointer (&policy, wyl_policy_store_close);
  remove_tree (root);
}

static gchar *
test_compound_cache_key (const gchar *namespace_id, gint64 compound_ref)
{
  return g_strdup_printf ("%s:%" G_GINT64_FORMAT, namespace_id, compound_ref);
}

static void
test_compound_replay_cache_reuses_nested_child (void)
{
  TEST ("compound replay cache reuses nested child handles");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-replay-cache-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *fact_path = g_build_filename (root, "facts.duckdb", NULL);
  g_autoptr (wyl_fact_store_t) store = NULL;
  g_assert_cmpint (wyl_fact_store_open (fact_path, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_store_create_schema (store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_compound_create_schema (store), ==, WYRELOG_E_OK);
  gint64 child_ref = 0;
  gint64 parent_ref = 0;
  put_route_compounds (store, "tenant-a", "shipments", &child_ref, &parent_ref);

  g_autoptr (WylEngine) engine = NULL;
  g_assert_cmpint (wyl_engine_open_source
        (".decl shipment(route: path/2 side)\n", 1, &engine), ==, WYRELOG_E_OK);
  g_autoptr (GHashTable) handles =
      g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_free);
  gint64 parent_handle = 0;
  g_assert_cmpint (wyl_fact_compound_replay_cached (store, engine, "tenant-a",
      "shipments", "logistics", parent_ref, handles, &parent_handle), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (parent_handle, >, 0);
  g_autofree gchar *child_key = test_compound_cache_key ("logistics",
          child_ref);
  gint64 *nested_child_handle = g_hash_table_lookup (handles, child_key);
  g_assert_nonnull (nested_child_handle);
  g_assert_cmpint (*nested_child_handle, >, 0);

  gint64 direct_child_handle = 0;
  g_assert_cmpint (wyl_fact_compound_replay_cached (store, engine, "tenant-a",
      "shipments", "logistics", child_ref, handles, &direct_child_handle),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (direct_child_handle, ==, *nested_child_handle);
  g_clear_pointer (&engine, wyl_engine_close);
  g_clear_pointer (&store, wyl_fact_store_close);
  remove_tree (root);
}

typedef struct
{
  guint rows;
  gsize expected_cells;
  gboolean fail;
  gboolean saw_bool;
  gboolean saw_int64;
  gboolean saw_text;
  gboolean saw_null;
} ReplayStoreOperationProbe;

static wyrelog_error_t
replay_store_operation_probe_row (const WylFactReplayCell *cells,
    gsize n_cells, gpointer user_data)
{
  ReplayStoreOperationProbe *probe = user_data;
  g_assert_nonnull (cells);
  if (probe->expected_cells != 0)
    g_assert_cmpuint (n_cells, ==, probe->expected_cells);
  for (gsize i = 0; i < n_cells; i++) {
    probe->saw_bool |= cells[i].type == WYL_FACT_REPLAY_CELL_BOOL;
    probe->saw_int64 |= cells[i].type == WYL_FACT_REPLAY_CELL_INT64;
    probe->saw_text |= cells[i].type == WYL_FACT_REPLAY_CELL_TEXT;
    probe->saw_null |= cells[i].type == WYL_FACT_REPLAY_CELL_NULL;
  }
  probe->rows++;
  return probe->fail ? WYRELOG_E_POLICY : WYRELOG_E_OK;
}

typedef struct
{
  GCancellable *cancellable;
  GThread *cancel_thread;
  gulong cancel_delay_us;
  gint execution_started;
  gint execution_finished;
  gint cancel_sent;
  gint query_execute_state;
} ReplayStoreCancellationProbe;

static gpointer
replay_store_cancel_during_execute (gpointer user_data)
{
  ReplayStoreCancellationProbe *probe = user_data;
  while (!g_atomic_int_get (&probe->execution_started)
      && !g_atomic_int_get (&probe->execution_finished))
    g_usleep (100);
  g_usleep (probe->cancel_delay_us);
  if (!g_atomic_int_get (&probe->execution_finished)) {
    g_atomic_int_set (&probe->cancel_sent, TRUE);
    g_cancellable_cancel (probe->cancellable);
  }
  return NULL;
}

static void
replay_store_cancellation_test_hook (duckdb_connection connection,
    WylFactReplayStoreOperation operation, WylFactReplayStoreTestPhase phase,
    duckdb_state execute_state, gpointer user_data)
{
  ReplayStoreCancellationProbe *probe = user_data;
  (void) connection;
  g_assert_cmpint (operation, ==,
      WYL_FACT_REPLAY_STORE_READ_PROJECTION_ROWS);
  if (phase == WYL_FACT_REPLAY_STORE_TEST_BEFORE_EXECUTE) {
    probe->cancel_thread = g_thread_new ("replay-query-cancel",
            replay_store_cancel_during_execute, probe);
  } else if (phase == WYL_FACT_REPLAY_STORE_TEST_QUERY_CALL_STARTED) {
    g_atomic_int_set (&probe->execution_started, TRUE);
  } else if (phase == WYL_FACT_REPLAY_STORE_TEST_AFTER_EXECUTE) {
    g_atomic_int_set (&probe->query_execute_state, execute_state);
    g_atomic_int_set (&probe->execution_finished, TRUE);
    g_thread_join (probe->cancel_thread);
    probe->cancel_thread = NULL;
    probe->cancellable = NULL;
  }
}

typedef struct
{
  WylFactReplayStore *replay_store;
  const wyl_policy_fact_relation_schema_options_t *schema;
  ReplayStoreCancellationProbe *probe;
} ReplayStoreCancellationCall;

static wyrelog_error_t
replay_store_cancellation_job (WylFactReplayJobContext *job_context,
    gpointer user_data)
{
  ReplayStoreCancellationCall *call = user_data;
  call->probe->cancellable = wyl_fact_replay_job_context_get_cancellable
        (job_context);
  WylFactReplayStoreRequest request = {
    .tenant_id = call->schema->tenant_id,
    .graph_id = call->schema->graph_id,
    .projection_schema = call->schema,
  };
  ReplayStoreOperationProbe rows = {
    .expected_cells = call->schema->n_columns + 1,
  };
  return wyl_fact_replay_store_execute (call->replay_store,
             WYL_FACT_REPLAY_STORE_READ_PROJECTION_ROWS, &request,
             job_context, replay_store_operation_probe_row, &rows);
}

typedef struct
{
  WylFactReplayStore *store;
  const WylFactReplayStoreRequest *request;
  GCancellable *cancellable;
  duckdb_connection connection;
  ReplayStoreOperationProbe rows;
  wyrelog_error_t direct_rc;
  guint completed_reads;
  guint seen_rows;
  guint commits;
  gboolean cancel_on_row;
} ReplayStoreLateCancelProbe;

static void
replay_store_late_cancel_hook (duckdb_connection connection,
    WylFactReplayStoreOperation operation, WylFactReplayStoreTestPhase phase,
    duckdb_state execute_state, gpointer user_data)
{
  ReplayStoreLateCancelProbe *probe = user_data;
  if (phase != WYL_FACT_REPLAY_STORE_TEST_AFTER_EXECUTE)
    return;
  g_assert_cmpint (operation, ==, WYL_FACT_REPLAY_STORE_READ_PROJECTION_ROWS);
  g_assert_cmpint (execute_state, ==, DuckDBSuccess);
  probe->completed_reads++;
  if (probe->connection == NULL) {
    probe->connection = connection;
    g_assert_nonnull (probe->cancellable);
    g_assert_false (g_cancellable_is_cancelled (probe->cancellable));
    if (!probe->cancel_on_row)
      g_cancellable_cancel (probe->cancellable);
  } else {
    /* Readback after the next writer still uses the original connection. */
    g_assert_true (connection == probe->connection);
  }
}

static wyrelog_error_t
replay_store_late_cancel_row (const WylFactReplayCell *cells, gsize n_cells,
    gpointer user_data)
{
  ReplayStoreLateCancelProbe *probe = user_data;
  wyrelog_error_t rc = replay_store_operation_probe_row (cells, n_cells,
          &probe->rows);
  if (probe->cancel_on_row) {
    g_assert_cmpuint (probe->rows.rows, ==, 1);
    g_cancellable_cancel (probe->cancellable);
  }
  return rc;
}

static wyrelog_error_t
replay_store_late_cancel_job (WylFactReplayJobContext *context,
    gpointer user_data)
{
  ReplayStoreLateCancelProbe *probe = user_data;
  probe->cancellable = wyl_fact_replay_job_context_get_cancellable (context);
  probe->direct_rc = wyl_fact_replay_store_execute (probe->store,
          WYL_FACT_REPLAY_STORE_READ_PROJECTION_ROWS, probe->request, context,
          replay_store_late_cancel_row, probe);
  probe->cancellable = NULL;
  return probe->direct_rc;
}

static wyrelog_error_t
replay_store_late_cancel_commit (WylFactStoreTransactionTestKind kind,
    WylFactStoreTransactionTestPhase phase, gpointer user_data)
{
  ReplayStoreLateCancelProbe *probe = user_data;
  g_assert_cmpint (kind, ==, WYL_FACT_STORE_TRANSACTION_TEST_APPEND_CORE);
  g_assert_cmpint (phase, ==, WYL_FACT_STORE_TRANSACTION_TEST_BEFORE_COMMIT);
  probe->commits++;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
replay_store_late_cancel_readback (const WylFactReplayCell *cells,
    gsize n_cells, gpointer user_data)
{
  ReplayStoreLateCancelProbe *probe = user_data;
  g_assert_cmpuint (n_cells, ==, 4);
  g_assert_cmpint (cells[0].type, ==, WYL_FACT_REPLAY_CELL_TEXT);
  g_assert_cmpint (cells[1].type, ==, WYL_FACT_REPLAY_CELL_INT64);
  g_assert_cmpint (cells[2].type, ==, WYL_FACT_REPLAY_CELL_BOOL);
  g_assert_cmpint (cells[3].type, ==, WYL_FACT_REPLAY_CELL_BOOL);
  g_assert_true (cells[3].value.bool_value);
  gboolean before = g_strcmp0 (cells[0].value.text, "before-cancel") == 0;
  if (!before)
    g_assert_cmpstr (cells[0].value.text, ==, "after-cancel");
  guint bit = before ? 1 : 2;
  g_assert_cmpuint (probe->seen_rows & bit, ==, 0);
  probe->seen_rows |= bit;
  g_assert_cmpint (cells[1].value.int64_value, ==, before ? 7 : 42);
  g_assert_cmpint (cells[2].value.bool_value, ==, !before);
  return WYRELOG_E_OK;
}

static void
test_replay_store_late_cancel (gconstpointer user_data)
{
  gboolean populated = GPOINTER_TO_INT (user_data) != 0;
  gboolean cancel_on_row = GPOINTER_TO_INT (user_data) == 2;
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-replay-late-cancel-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *path = g_build_filename (root, "facts.duckdb", NULL);
  g_autoptr (wyl_fact_store_t) store = NULL;
  g_assert_cmpint (wyl_fact_store_open (path, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_store_create_schema (store), ==, WYRELOG_E_OK);
  const wyl_policy_fact_relation_schema_column_t columns[] = {
    {"order_id", "symbol", FALSE, TRUE},
    {"amount", "int64", FALSE, TRUE},
    {"expedited", "bool", FALSE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t schema = make_schema ("tenant-a",
          "orders", columns, G_N_ELEMENTS (columns));
  g_autofree gchar *table = NULL;
  g_assert_cmpint (wyl_fact_store_ensure_projection (store, &schema, &table),
      ==, WYRELOG_E_OK);
  wyl_fact_value_t values[] = {
    {.type = WYL_FACT_VALUE_SYMBOL,.as.text = "before-cancel"},
    {.type = WYL_FACT_VALUE_INT64,.as.int64_value = 7},
    {.type = WYL_FACT_VALUE_BOOL,.as.bool_value = FALSE},
  };
  const wyl_fact_row_t row = { values, G_N_ELEMENTS (values) };
  wyl_fact_store_batch_t batch = {
    .batch_id = "late-cancel-before",
    .tenant_id = schema.tenant_id,
    .graph_id = schema.graph_id,
    .namespace_id = schema.namespace_id,
    .relation_name = schema.relation_name,
    .schema_version = schema.schema_version,
    .source = "issue-1500",
    .idempotency_key = "late-cancel-before",
    .op = WYL_FACT_STORE_OP_ASSERT,
    .rows = &row,
    .n_rows = 1,
  };
  gboolean inserted = FALSE;
  if (populated) {
    g_assert_cmpint (wyl_fact_store_append_batch (store, &schema, &batch,
        &inserted), ==, WYRELOG_E_OK);
    g_assert_true (inserted);
  }
  g_autoptr (WylFactReplayStore) replay = NULL;
  g_assert_cmpint (wyl_fact_replay_store_new_c_store (store, NULL, &replay),
      ==, WYRELOG_E_OK);
  WylFactReplayStoreRequest request = {
    .tenant_id = schema.tenant_id,
    .graph_id = schema.graph_id,
    .projection_schema = &schema,
  };
  ReplayStoreLateCancelProbe probe = {
    .store = replay,
    .request = &request,
    .rows.expected_cells = 4,
    .cancel_on_row = cancel_on_row,
  };
  WylFactReplaySchedulerConfig config;
  wyl_fact_replay_scheduler_config_defaults (&config);
  g_autoptr (WylFactReplayScheduler) scheduler = NULL;
  g_assert_cmpint (wyl_fact_replay_scheduler_new (&config, NULL, &scheduler),
      ==, WYRELOG_E_OK);
  wyl_fact_replay_store_set_before_execute_test_hook
    (replay_store_late_cancel_hook, &probe);
  g_autoptr (WylFactReplayFuture) future = NULL;
  g_assert_cmpint (wyl_fact_replay_scheduler_submit (scheduler,
      schema.tenant_id, schema.graph_id, NULL, replay_store_late_cancel_job,
      &probe, NULL, &future), ==, WYRELOG_E_OK);
  wyrelog_error_t future_rc = wyl_fact_replay_future_wait (future);
  g_assert_cmpuint (probe.completed_reads, ==, 1);
  g_assert_cmpuint (probe.rows.rows, ==, cancel_on_row ? 1 : 0);

  /* The next store operation is a real T1 transaction: no healing query,
   * reopen or retry between the cancelled replay and this writer. */
  values[0].as.text = "after-cancel";
  values[1].as.int64_value = 42;
  values[2].as.bool_value = TRUE;
  batch.batch_id = "late-cancel-after";
  batch.idempotency_key = "late-cancel-after";
  wyl_fact_store_test_set_transaction_hook (store,
      replay_store_late_cancel_commit, &probe);
  g_assert_cmpint (wyl_fact_store_append_batch (store, &schema, &batch,
      &inserted), ==, WYRELOG_E_OK);
  g_assert_true (inserted);
  g_assert_cmpuint (probe.commits, ==, 1);
  wyl_fact_store_test_set_transaction_hook (store, NULL, NULL);
  g_assert_cmpint (wyl_fact_replay_store_execute (replay,
      WYL_FACT_REPLAY_STORE_READ_PROJECTION_ROWS, &request, NULL,
      replay_store_late_cancel_readback, &probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (probe.completed_reads, ==, 2);
  g_assert_cmpuint (probe.seen_rows, ==, populated ? 3 : 2);
  wyl_fact_replay_store_set_before_execute_test_hook (NULL, NULL);
  g_clear_pointer (&future, wyl_fact_replay_future_unref);
  g_clear_pointer (&scheduler, wyl_fact_replay_scheduler_unref);
  g_clear_pointer (&replay, wyl_fact_replay_store_free);
  g_clear_pointer (&store, wyl_fact_store_close);
  remove_tree (root);

  /* The scheduler's terminal checkpoint must not hide adapter success. */
  g_test_message ("late cancellation: adapter=%d future=%d; next T1 committed",
      probe.direct_rc, future_rc);
  g_assert_cmpint (future_rc, ==, WYRELOG_E_CANCELLED);
  g_assert_cmpint (probe.direct_rc, ==, WYRELOG_E_CANCELLED);
}

static void
test_replay_store_c_adapter_fixed_operations (void)
{
  TEST ("C replay-store adapter scopes and cleans up each fixed operation");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-replay-store-ops-XXXXXX", &error);
  g_assert_no_error (error);
  g_autoptr (wyl_policy_store_t) policy = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &policy), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
  create_compound_graph_with_schemas (policy, root, "tenant-a", "shipments");
  append_compound_route_batches (policy, "tenant-a", "shipments");
  g_autofree gchar *storage_path = lookup_graph_storage_path (policy,
          "tenant-a", "shipments");
  g_assert_nonnull (storage_path);
  g_autofree gchar *fact_path = g_build_filename (storage_path,
          "facts.duckdb", NULL);
  g_autoptr (wyl_fact_store_t) fact_store = NULL;
  g_assert_cmpint (wyl_fact_store_open (fact_path, &fact_store), ==,
      WYRELOG_E_OK);
  gint64 child_ref = 0;
  gint64 parent_ref = 0;
  put_route_compounds (fact_store, "tenant-a", "shipments", &child_ref,
      &parent_ref);
  g_autoptr (WylFactReplayStore) replay_store = NULL;
  g_assert_cmpint (wyl_fact_replay_store_new_c_store (fact_store, NULL,
      &replay_store), ==, WYRELOG_E_OK);

  WylFactReplayStoreRequest request = {
    .tenant_id = "tenant-a",
    .graph_id = "shipments",
  };
  ReplayStoreOperationProbe probe = { .expected_cells = 3 };
  g_assert_cmpint (wyl_fact_replay_store_execute (replay_store,
      WYL_FACT_REPLAY_STORE_LIST_DURABLE_BATCH_KEYS, &request, NULL,
      replay_store_operation_probe_row, &probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (probe.rows, ==, 2);
  g_assert_true (probe.saw_text);
  g_assert_true (probe.saw_int64);

  const wyl_policy_fact_relation_schema_column_t columns[] = {
    {"route", "compound_ref", FALSE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t schema = make_route_schema
        ("tenant-a", "shipments", "shipment-route", columns,
          G_N_ELEMENTS (columns));
  request.projection_schema = &schema;
  probe = (ReplayStoreOperationProbe) { .expected_cells = 2 };
  g_assert_cmpint (wyl_fact_replay_store_execute (replay_store,
      WYL_FACT_REPLAY_STORE_READ_PROJECTION_ROWS, &request, NULL,
      replay_store_operation_probe_row, &probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (probe.rows, ==, 1);
  g_assert_true (probe.saw_int64);
  g_assert_true (probe.saw_bool);

  request.projection_schema = NULL;
  request.namespace_id = "logistics";
  request.compound_ref = parent_ref;
  probe = (ReplayStoreOperationProbe) { .expected_cells = 3 };
  g_assert_cmpint (wyl_fact_replay_store_execute (replay_store,
      WYL_FACT_REPLAY_STORE_READ_COMPOUND_TERM, &request, NULL,
      replay_store_operation_probe_row, &probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (probe.rows, ==, 1);
  g_assert_true (probe.saw_text);
  g_assert_true (probe.saw_int64);

  probe = (ReplayStoreOperationProbe) { .expected_cells = 7 };
  g_assert_cmpint (wyl_fact_replay_store_execute (replay_store,
      WYL_FACT_REPLAY_STORE_READ_COMPOUND_ARGS, &request, NULL,
      replay_store_operation_probe_row, &probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (probe.rows, ==, 1);
  g_assert_true (probe.saw_int64);
  g_assert_true (probe.saw_text);
  g_assert_true (probe.saw_null);

  const wyl_fact_compound_arg_t mixed_args[] = {
    {.type = WYL_FACT_COMPOUND_ARG_SYMBOL,.as.text = "symbol-value"},
    {.type = WYL_FACT_COMPOUND_ARG_STRING,.as.text = "string-value"},
    {.type = WYL_FACT_COMPOUND_ARG_INT64,.as.int64_value = 42},
    {.type = WYL_FACT_COMPOUND_ARG_BOOL,.as.bool_value = TRUE},
    {.type = WYL_FACT_COMPOUND_ARG_COMPOUND_REF,.as.compound_ref = child_ref},
  };
  const wyl_fact_compound_value_t mixed_value = {
    .tenant_id = "tenant-a",
    .graph_id = "shipments",
    .namespace_id = "logistics",
    .functor = "mixed",
    .args = mixed_args,
    .n_args = G_N_ELEMENTS (mixed_args),
  };
  gint64 mixed_ref = 0;
  g_assert_cmpint (wyl_fact_compound_put (fact_store, &mixed_value,
      &mixed_ref), ==, WYRELOG_E_OK);
  request.compound_ref = mixed_ref;
  probe = (ReplayStoreOperationProbe) { .expected_cells = 7 };
  g_assert_cmpint (wyl_fact_replay_store_execute (replay_store,
      WYL_FACT_REPLAY_STORE_READ_COMPOUND_ARGS, &request, NULL,
      replay_store_operation_probe_row, &probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (probe.rows, ==, G_N_ELEMENTS (mixed_args));
  g_assert_true (probe.saw_text);
  g_assert_true (probe.saw_int64);
  g_assert_true (probe.saw_bool);
  g_assert_true (probe.saw_null);
  request.compound_ref = parent_ref;

  request.tenant_id = "tenant-wrong";
  probe = (ReplayStoreOperationProbe) { .expected_cells = 7 };
  g_assert_cmpint (wyl_fact_replay_store_execute (replay_store,
      WYL_FACT_REPLAY_STORE_READ_COMPOUND_ARGS, &request, NULL,
      replay_store_operation_probe_row, &probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (probe.rows, ==, 0);

  request.tenant_id = "tenant-a";
  request.graph_id = "graph-wrong";
  probe = (ReplayStoreOperationProbe) { .expected_cells = 7 };
  g_assert_cmpint (wyl_fact_replay_store_execute (replay_store,
      WYL_FACT_REPLAY_STORE_READ_COMPOUND_ARGS, &request, NULL,
      replay_store_operation_probe_row, &probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (probe.rows, ==, 0);

  request.graph_id = "shipments";
  request.namespace_id = "namespace-wrong";
  probe = (ReplayStoreOperationProbe) { .expected_cells = 7 };
  g_assert_cmpint (wyl_fact_replay_store_execute (replay_store,
      WYL_FACT_REPLAY_STORE_READ_COMPOUND_ARGS, &request, NULL,
      replay_store_operation_probe_row, &probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (probe.rows, ==, 0);

  request.namespace_id = "logistics";
  request.tenant_id = "tenant-a";
  probe = (ReplayStoreOperationProbe) {
    .expected_cells = 3,
    .fail = TRUE,
  };
  g_assert_cmpint (wyl_fact_replay_store_execute (replay_store,
      WYL_FACT_REPLAY_STORE_LIST_DURABLE_BATCH_KEYS, &request, NULL,
      replay_store_operation_probe_row, &probe), ==, WYRELOG_E_POLICY);
  probe = (ReplayStoreOperationProbe) { .expected_cells = 3 };
  g_assert_cmpint (wyl_fact_replay_store_execute (replay_store,
      WYL_FACT_REPLAY_STORE_LIST_DURABLE_BATCH_KEYS, &request, NULL,
      replay_store_operation_probe_row, &probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (probe.rows, ==, 2);

  wyl_policy_fact_relation_schema_options_t missing_schema = schema;
  missing_schema.relation_name = "missing-relation";
  request.projection_schema = &missing_schema;
  probe = (ReplayStoreOperationProbe) { .expected_cells = 2 };
  g_assert_cmpint (wyl_fact_replay_store_execute (replay_store,
      WYL_FACT_REPLAY_STORE_READ_PROJECTION_ROWS, &request, NULL,
      replay_store_operation_probe_row, &probe), ==, WYRELOG_E_IO);
  request.projection_schema = NULL;
  probe = (ReplayStoreOperationProbe) { .expected_cells = 3 };
  g_assert_cmpint (wyl_fact_replay_store_execute (replay_store,
      WYL_FACT_REPLAY_STORE_LIST_DURABLE_BATCH_KEYS, &request, NULL,
      replay_store_operation_probe_row, &probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (probe.rows, ==, 2);

  g_autofree gchar *projection_table =
      wyl_fact_store_projection_table_name (&schema);
  g_autofree gchar *seed_long_query = g_strdup_printf (
    "INSERT INTO \"%s\" (route, __wyl_tenant_id, __wyl_graph_id, "
    "__wyl_seq, __wyl_batch_id, __wyl_row_index, __wyl_valid) "
    "SELECT 1, 'tenant-a', 'shipments', 3000000 - i, "
    "'replay-long-' || i, i, TRUE FROM range(3000000) AS rows(i);",
    projection_table);
  g_assert_cmpint (wyl_fact_store_test_exec_sql (fact_store, seed_long_query),
      ==, WYRELOG_E_OK);
  WylFactReplaySchedulerConfig scheduler_config;
  wyl_fact_replay_scheduler_config_defaults (&scheduler_config);
  g_autoptr (WylFactReplayScheduler) scheduler = NULL;
  g_assert_cmpint (wyl_fact_replay_scheduler_new (&scheduler_config, NULL,
      &scheduler), ==, WYRELOG_E_OK);
  /* Only an execute error proves interruption while SQL is running. A loaded
   * runner can cancel after execution finishes; the dedicated late-cancel
   * cases cover that handoff, so retry here until SQL itself is interrupted. */
  static const gulong cancel_delays_us[] = {
    10 * 1000, 5 * 1000, 2 * 1000, 1000, 1000, 1000, 1000, 1000,
  };
  gboolean query_interrupted = FALSE;
  for (gsize attempt = 0; attempt < G_N_ELEMENTS (cancel_delays_us)
      && !query_interrupted; attempt++) {
    ReplayStoreCancellationProbe cancellation_probe = {
      .cancel_delay_us = cancel_delays_us[attempt],
    };
    ReplayStoreCancellationCall cancellation_call = {
      .replay_store = replay_store,
      .schema = &schema,
      .probe = &cancellation_probe,
    };
    wyl_fact_replay_store_set_before_execute_test_hook
      (replay_store_cancellation_test_hook, &cancellation_probe);
    g_autoptr (WylFactReplayFuture) future = NULL;
    g_assert_cmpint (wyl_fact_replay_scheduler_submit (scheduler, "tenant-a",
        "shipments", NULL, replay_store_cancellation_job, &cancellation_call,
        NULL, &future), ==, WYRELOG_E_OK);
    wyrelog_error_t cancel_rc = wyl_fact_replay_future_wait (future);
    wyl_fact_replay_store_set_before_execute_test_hook (NULL, NULL);
    g_assert_null (cancellation_probe.cancel_thread);
    if (!g_atomic_int_get (&cancellation_probe.cancel_sent)) {
      g_assert_cmpint (cancel_rc, ==, WYRELOG_E_OK);
      continue;
    }
    g_assert_cmpint (cancel_rc, ==, WYRELOG_E_CANCELLED);
    query_interrupted = g_atomic_int_get
          (&cancellation_probe.query_execute_state) == DuckDBError;
  }
  g_assert_true (query_interrupted);
  probe = (ReplayStoreOperationProbe) { .expected_cells = 3 };
  request.projection_schema = NULL;
  g_assert_cmpint (wyl_fact_replay_store_execute (replay_store,
      WYL_FACT_REPLAY_STORE_LIST_DURABLE_BATCH_KEYS, &request, NULL,
      replay_store_operation_probe_row, &probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (probe.rows, ==, 2);

  create_graph_with_schema (policy, root, "tenant-b", "orders");
  append_order_batches (policy, root, "tenant-b", "orders");
  g_autofree gchar *text_storage_path = lookup_graph_storage_path (policy,
          "tenant-b", "orders");
  g_autofree gchar *text_fact_path = g_build_filename (text_storage_path,
          "facts.duckdb", NULL);
  g_autoptr (wyl_fact_store_t) text_store = NULL;
  g_assert_cmpint (wyl_fact_store_open (text_fact_path, &text_store), ==,
      WYRELOG_E_OK);
  g_autoptr (WylFactReplayStore) text_replay_store = NULL;
  g_assert_cmpint (wyl_fact_replay_store_new_c_store (text_store, NULL,
      &text_replay_store), ==, WYRELOG_E_OK);
  const wyl_policy_fact_relation_schema_column_t text_columns[] = {
    {"order_id", "symbol", FALSE, TRUE},
    {"amount", "int64", FALSE, TRUE},
    {"expedited", "bool", FALSE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t text_schema = make_schema
        ("tenant-b", "orders", text_columns, G_N_ELEMENTS (text_columns));
  WylFactReplayStoreRequest text_request = {
    .tenant_id = "tenant-b",
    .graph_id = "orders",
    .projection_schema = &text_schema,
  };
  probe = (ReplayStoreOperationProbe) { .expected_cells = 4 };
  g_assert_cmpint (wyl_fact_replay_store_execute (text_replay_store,
      WYL_FACT_REPLAY_STORE_READ_PROJECTION_ROWS, &text_request, NULL,
      replay_store_operation_probe_row, &probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (probe.rows, ==, 3);
  g_assert_true (probe.saw_text);
  g_assert_true (probe.saw_int64);
  g_assert_true (probe.saw_bool);
  wyl_fact_replay_store_set_projection_failure_column_for_test (1);
  probe = (ReplayStoreOperationProbe) { .expected_cells = 4 };
  g_assert_cmpint (wyl_fact_replay_store_execute (text_replay_store,
      WYL_FACT_REPLAY_STORE_READ_PROJECTION_ROWS, &text_request, NULL,
      replay_store_operation_probe_row, &probe), ==, WYRELOG_E_IO);
  g_assert_cmpuint (probe.rows, ==, 0);
  probe = (ReplayStoreOperationProbe) { .expected_cells = 3 };
  g_assert_cmpint (wyl_fact_replay_store_execute (text_replay_store,
      WYL_FACT_REPLAY_STORE_LIST_DURABLE_BATCH_KEYS, &text_request, NULL,
      replay_store_operation_probe_row, &probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (probe.rows, ==, 1);

  g_clear_pointer (&replay_store, wyl_fact_replay_store_free);
  g_clear_pointer (&fact_store, wyl_fact_store_close);
  remove_tree (root);
}

static void
test_handle_replay_is_idempotent_and_graph_local (void)
{
  TEST ("handle replay replaces graph engines and isolates corrupt graphs");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-replay-handle-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);
  g_autofree gchar *bad_path = NULL;
  g_autofree gchar *good_path = NULL;

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
    create_graph_with_schema (policy, root, "tenant-a", "orders");
    create_graph_with_schema (policy, root, "tenant-b", "orders");
    append_order_batches (policy, root, "tenant-a", "orders");

    good_path = lookup_graph_storage_path (policy, "tenant-a", "orders");
    g_assert_nonnull (good_path);

    bad_path = lookup_graph_storage_path (policy, "tenant-b", "orders");
    g_assert_nonnull (bad_path);
    sqlite3 *policy_db = wyl_policy_store_get_db (policy);
    g_assert_nonnull (policy_db);
    g_assert_cmpint (sqlite3_exec (policy_db,
        "INSERT INTO fact_graphs "
        "(tenant_id,graph_id,storage_uri,storage_path,schema_version,"
        "owner_scope,sealed,created_at,updated_at) "
        "SELECT tenant_id,'invalid graph','fact://invalid',storage_path,"
        "schema_version,owner_scope,0,unixepoch(),unixepoch() "
        "FROM fact_graphs WHERE tenant_id='tenant-a' AND "
        "graph_id='orders';", NULL, NULL, NULL), ==, SQLITE_OK);
    g_autofree gchar *bad_fact_path = g_build_filename (bad_path,
            "facts.duckdb", NULL);
    g_assert_true (g_file_set_contents (bad_fact_path, "not a database", -1,
        NULL));
    g_assert_true (wyl_test_secure_regular_file (bad_fact_path, &error));
    g_assert_no_error (error);
  }
  tamper_graph_storage_path (policy_path, "tenant-a", "orders", bad_path);

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);
  assert_handle_replayed_order_b_only (handle, "tenant-a", "orders");
  SnapshotProbe unavailable = { 0 };
  g_assert_cmpint (wyl_handle_snapshot_fact_graph_relation (handle,
      "tenant-b", "orders", "unused", handle_snapshot_cb,
      &unavailable), ==, WYRELOG_E_POLICY);
  assert_handle_fact_status (handle);

  g_autofree gchar *good_fact_path = g_build_filename (good_path,
          "facts.duckdb", NULL);
  g_assert_true (g_file_set_contents (good_fact_path, "not a database", -1,
      NULL));
  g_assert_true (wyl_test_secure_regular_file (good_fact_path, &error));
  g_assert_no_error (error);

  wyl_fact_replay_summary_t summary = { 0 };
  g_assert_cmpint (wyl_handle_replay_fact_graphs (handle, &summary), ==,
      WYRELOG_E_OK);
  g_assert_cmpuint (summary.graphs_seen, ==, 3);
  g_assert_cmpuint (summary.graphs_loaded, ==, 0);
  g_assert_cmpuint (summary.graphs_degraded, ==, 3);
  /* #547: every graph here either fails key validation or fails to open, so
   * none of them reached a forget ledger and none can have failed to converge.
   * Asserting both halves is what makes the open-versus-reconcile split
   * falsifiable: inverting the branch moves the count to the wrong field, and
   * merging the two counters back breaks the first line. */
  g_assert_cmpuint (summary.graphs_forget_reconcile_failed, ==, 0);
  g_assert_cmpuint (summary.graphs_forget_probe_unavailable, ==, 2);
  /* #870: no graph here reports a forget state, and this is a weak guard by
   * construction -- say so rather than let it read as coverage.  Nothing is
   * written for an unprobed graph, so the axis stays at its CONVERGED zero
   * and no forget state can surface whatever the mapping does.  It therefore
   * does NOT pin the precedence rule -- removing that rule leaves this
   * passing, and /fact-replay/replay-failure-outranks-erasure is what
   * falsifies it -- and it does not pin the decision to write nothing for an
   * unprobed graph either, which flipping to INCOMPLETE leaves passing too.
   * No mutation found so far reaches it at all: every graph here is degraded,
   * so the only change that would surface a forget state is writing a verdict
   * for an unprobed graph AND removing the precedence rule together -- and
   * that combination aborts this test earlier, in assert_handle_fact_status,
   * because a graph that should read store_unavailable reads
   * forget_incomplete instead.
   *
   * So this is a tripwire, not coverage.  It is kept because it is the one
   * place in the suite that records which properties here are unpinned, and
   * because the claim above has been wrong three times: state what a check
   * catches only after trying to make it fail. */
  assert_no_graph_reports_forget_state (handle);
  assert_handle_replayed_order_b_only (handle, "tenant-a", "orders");
  assert_handle_stale_fact_status (handle);

  sqlite3 *policy_db = wyl_policy_store_get_db
        (wyl_handle_get_policy_store (handle));
  g_assert_nonnull (policy_db);
  g_assert_cmpint (sqlite3_exec (policy_db,
      "DELETE FROM fact_relation_activation;"
      "DELETE FROM fact_relation_query_allowlist;"
      "DELETE FROM fact_relation_schema_columns;"
      "DELETE FROM fact_relation_schemas;"
      "DELETE FROM fact_namespaces;"
      "DELETE FROM fact_graph_query_allowlist;"
      "DELETE FROM fact_graph_relation_columns;"
      "DELETE FROM fact_graph_relations;"
      "DELETE FROM fact_graphs;", NULL, NULL, NULL), ==, SQLITE_OK);
  memset (&summary, 0, sizeof summary);
  g_assert_cmpint (wyl_handle_replay_fact_graphs (handle, &summary), ==,
      WYRELOG_E_OK);
  g_assert_cmpuint (summary.graphs_seen, ==, 0);
  g_assert_cmpint (wyl_handle_snapshot_fact_graph_relation (handle,
      "tenant-a", "orders", "unused", handle_snapshot_cb, &(SnapshotProbe) {
    0
  }
      ), ==, WYRELOG_E_NOT_FOUND);
  FactStatusProbe swept = { 0 };
  g_assert_cmpint (wyl_handle_foreach_fact_graph_status (handle,
      fact_status_cb, &swept), ==, WYRELOG_E_OK);
  g_assert_cmpuint (swept.total, ==, 0);
  g_clear_object (&handle);
  remove_tree (root);
}

static void
test_handle_replay_rejects_fact_root_replacement (void)
{
  TEST ("handle replay retains the startup fact-root identity");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *base = wyl_test_make_secure_fact_root
        ("wyl-fact-replay-pin-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *root = g_build_filename (base, "facts", NULL);
  g_autofree gchar *old_root = g_build_filename (base, "facts-old", NULL);
  g_autofree gchar *policy_path = g_build_filename (base, "policy.sqlite",
          NULL);
  g_assert_true (wyl_test_create_secure_directory (root, &error));
  g_assert_no_error (error);

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);
#ifdef G_OS_WIN32
  g_assert_cmpint (g_rename (root, old_root), ==, -1);
  g_assert_true (g_file_test (root, G_FILE_TEST_IS_DIR));
  g_assert_cmpint (wyl_handle_replay_fact_graphs (handle, NULL), ==,
      WYRELOG_E_OK);
#else
  g_assert_cmpint (g_rename (root, old_root), ==, 0);
  g_assert_true (wyl_test_create_secure_directory (root, &error));
  g_assert_no_error (error);

  g_assert_cmpint (wyl_handle_replay_fact_graphs (handle, NULL), ==,
      WYRELOG_E_POLICY);
  g_autoptr (GDir) replacement = g_dir_open (root, 0, &error);
  g_assert_no_error (error);
  g_assert_nonnull (replacement);
  g_assert_null (g_dir_read_name (replacement));
#endif

  g_clear_object (&handle);
  remove_tree (base);
}

static void
test_replay_dup_version_relation_degrades (void)
{
  TEST ("two schema versions of one relation collide to a duplicate .decl");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-replay-dupver-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
    create_graph_with_schema (policy, root, "tenant-a", "orders");
    append_order_batches (policy, root, "tenant-a", "orders");

    const wyl_policy_fact_relation_schema_column_t columns[] = {
      {"order_id", "symbol", FALSE, TRUE},
      {"amount", "int64", FALSE, TRUE},
    };
    wyl_policy_fact_relation_schema_options_t schema_v2 = make_schema (
      "tenant-a", "orders", columns, G_N_ELEMENTS (columns));
    schema_v2.schema_version = 2;
    schema_v2.relation_visible = FALSE;
    g_assert_cmpint (wyl_policy_store_register_fact_relation_schema (policy,
        &schema_v2), ==, WYRELOG_E_OK);

    g_autofree gchar *storage_path = lookup_graph_storage_path (policy,
            "tenant-a", "orders");
    g_assert_nonnull (storage_path);
    g_autofree gchar *fact_path = g_build_filename (storage_path,
            "facts.duckdb", NULL);
    g_autoptr (wyl_fact_store_t) store = NULL;
    g_assert_cmpint (wyl_fact_store_open (fact_path, &store), ==, WYRELOG_E_OK);
    g_assert_cmpint (wyl_fact_store_create_schema (store), ==, WYRELOG_E_OK);

    wyl_fact_value_t values[] = {
      {.type = WYL_FACT_VALUE_SYMBOL,.as.text = "order-c"},
      {.type = WYL_FACT_VALUE_INT64,.as.int64_value = 33},
    };
    wyl_fact_row_t rows[] = { {values, 2} };
    const wyl_fact_store_batch_t batch = {
      .batch_id = "batch-v2",
      .tenant_id = "tenant-a",
      .graph_id = "orders",
      .namespace_id = "shop.ns",
      .relation_name = "orders-rel",
      .schema_version = 2,
      .source = "test",
      .idempotency_key = "key-v2",
      .op = WYL_FACT_STORE_OP_ASSERT,
      .rows = rows,
      .n_rows = G_N_ELEMENTS (rows),
    };
    gboolean inserted = FALSE;
    g_assert_cmpint (wyl_fact_store_append_batch (store, &schema_v2, &batch,
        &inserted), ==, WYRELOG_E_OK);
    g_assert_true (inserted);
    g_clear_pointer (&store, wyl_fact_store_close);

    /* Pin exactly one active version (v1) in the activation registry, which is
     * the relation authority C2 enumerates from; without it C2 falls back to
     * the ambiguous fact_batches DISTINCT and the graph still degrades. */
    WylPolicyAuthorityMutationResult ar;
    g_assert_cmpint (wyl_policy_store_reserve_relation_activation (policy,
        "tenant-a", "orders", "shop.ns", "orders-rel", &ar), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_transition_relation_activation (policy,
        "tenant-a", "orders", "shop.ns", "orders-rel",
        WYL_POLICY_RELATION_ACTIVATION_UNBOUND, 0,
        WYL_POLICY_RELATION_ACTIVATION_ACTIVATING, FALSE, 0, TRUE, 1,
        "none", &ar), ==, WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_transition_relation_activation (policy,
        "tenant-a", "orders", "shop.ns", "orders-rel",
        WYL_POLICY_RELATION_ACTIVATION_ACTIVATING, 1,
        WYL_POLICY_RELATION_ACTIVATION_ACTIVE, TRUE, 1, FALSE, 0,
        "none", &ar), ==, WYRELOG_E_OK);
  }

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);
  wyl_fact_replay_summary_t summary = { 0 };
  g_assert_cmpint (wyl_handle_replay_fact_graphs (handle, &summary), ==,
      WYRELOG_E_OK);
  /* Pre-fix, two enumerated versions of orders-rel emit a duplicate .decl for
   * the version-independent wirelog name, so wirelog rejects the program and
   * the graph degrades.  #545 C2 enumerates from the activation registry (one
   * active version per relation), so replay declares exactly one .decl and the
   * graph converges. */
  g_assert_cmpuint (summary.graphs_seen, ==, 1);
  g_assert_cmpuint (summary.graphs_degraded, ==, 0);
  g_assert_cmpuint (summary.graphs_loaded, ==, 1);
  /* A graph that opens and converges touches neither forget counter. */
  g_assert_cmpuint (summary.graphs_forget_reconcile_failed, ==, 0);
  g_assert_cmpuint (summary.graphs_forget_probe_unavailable, ==, 0);

  g_clear_object (&handle);
  remove_tree (root);
}

typedef struct
{
  const gchar *tenant_id;
  const gchar *graph_id;
  wyl_policy_fact_graph_info_t info;
  gboolean found;
} FullGraphInfoProbe;

static wyrelog_error_t
capture_full_graph_info_cb (const wyl_policy_fact_graph_info_t *info,
    gpointer user_data)
{
  FullGraphInfoProbe *probe = user_data;
  if (probe->found
      || g_strcmp0 (probe->tenant_id, info->tenant_id) != 0
      || g_strcmp0 (probe->graph_id, info->graph_id) != 0)
    return WYRELOG_E_OK;
  probe->info.tenant_id = g_strdup (info->tenant_id);
  probe->info.graph_id = g_strdup (info->graph_id);
  probe->info.storage_uri = g_strdup (info->storage_uri);
  probe->info.storage_path = g_strdup (info->storage_path);
  probe->info.owner_scope = g_strdup (info->owner_scope);
  probe->info.schema_version = info->schema_version;
  probe->info.sealed = info->sealed;
  probe->found = TRUE;
  return WYRELOG_E_OK;
}

static void
clear_full_graph_info (wyl_policy_fact_graph_info_t *info)
{
  g_free ((gchar *) info->tenant_id);
  g_free ((gchar *) info->graph_id);
  g_free ((gchar *) info->storage_uri);
  g_free ((gchar *) info->storage_path);
  g_free ((gchar *) info->owner_scope);
  memset (info, 0, sizeof (*info));
}

/* Capture one graph's (operation_generation, engine_generation) pair.  These
 * two counters are what acceptance criterion 1 is actually about, and
 * wyl_fact_graph_status_t does not carry them. */
typedef struct
{
  guint64 operation_generation;
  guint64 engine_generation;
  WylFactGraphRuntimeState state;
  gboolean queryable;
} GraphGenerations;

static GraphGenerations
capture_generations (WylHandle *handle, const gchar *tenant_id,
    const gchar *graph_id)
{
  WylFactGraphRuntimeStatus status = { 0 };
  g_assert_cmpint (wyl_handle_get_fact_graph_runtime_status (handle, tenant_id,
      graph_id, &status), ==, WYRELOG_E_OK);
  GraphGenerations out = {
    .operation_generation = status.operation_generation,
    .engine_generation = status.engine_generation,
    .state = status.state,
    .queryable = status.queryable,
  };
  wyl_fact_graph_runtime_status_clear (&status);
  return out;
}

static void
assert_generations_unchanged (WylHandle *handle, const gchar *tenant_id,
    const gchar *graph_id, const GraphGenerations *before)
{
  GraphGenerations now = capture_generations (handle, tenant_id, graph_id);
  g_assert_cmpuint (now.operation_generation, ==, before->operation_generation);
  g_assert_cmpuint (now.engine_generation, ==, before->engine_generation);
  g_assert_cmpint (now.state, ==, before->state);
  g_assert_true (now.queryable);
}

/* Issue #546: a single-graph refresh converges only its own graph and never
 * disturbs a sibling -- neither a sibling in the SAME tenant nor one in a
 * different tenant.  Asserting READY counts alone is too weak: a sibling whose
 * engine was silently rebuilt would still report ready.  The acceptance
 * criterion is about generations, so this asserts the generations. */
static void
test_handle_refresh_fact_graph_is_isolated (void)
{
  TEST ("single-graph refresh leaves same-tenant and cross-tenant "
      "sibling generations untouched");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-refresh-iso-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
    create_graph_with_schema (policy, root, "tenant-a", "orders");
    create_graph_with_schema (policy, root, "tenant-a", "inventory");
    create_graph_with_schema (policy, root, "tenant-b", "orders");
    append_order_batches (policy, root, "tenant-a", "orders");
    append_order_batches (policy, root, "tenant-a", "inventory");
    append_order_batches (policy, root, "tenant-b", "orders");
  }

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);

  /* Startup replay makes all three graphs READY and queryable. */
  FactStatusProbe before = { 0 };
  g_assert_cmpint (wyl_handle_foreach_fact_graph_status (handle,
      fact_status_cb, &before), ==, WYRELOG_E_OK);
  g_assert_cmpuint (before.total, ==, 3);
  g_assert_cmpuint (before.ready, ==, 3);

  const GraphGenerations target_before = capture_generations (handle,
          "tenant-a", "orders");
  const GraphGenerations same_tenant_before = capture_generations (handle,
          "tenant-a", "inventory");
  const GraphGenerations other_tenant_before = capture_generations (handle,
          "tenant-b", "orders");

  /* Capture tenant-a/orders' full authority info, then refresh only it. */
  FullGraphInfoProbe target = { "tenant-a", "orders", { 0 }, FALSE };
  g_assert_cmpint (wyl_policy_store_foreach_fact_graph
        (wyl_handle_get_policy_store (handle), "tenant-a",
      capture_full_graph_info_cb, &target), ==, WYRELOG_E_OK);
  g_assert_true (target.found);

  WylFactGraphRuntimeStatus status;
  g_assert_cmpint (wyl_handle_refresh_fact_graph (handle, &target.info,
      &status), ==, WYRELOG_E_OK);
  g_assert_true (status.queryable);
  wyl_fact_graph_runtime_status_clear (&status);
  clear_full_graph_info (&target.info);

  /* The refreshed graph advanced exactly one operation and one engine
   * generation: the refresh was admitted once and published once. */
  const GraphGenerations target_after = capture_generations (handle,
          "tenant-a", "orders");
  g_assert_cmpuint (target_after.operation_generation, ==,
      target_before.operation_generation + 1);
  g_assert_cmpuint (target_after.engine_generation, ==,
      target_before.engine_generation + 1);
  g_assert_true (target_after.queryable);

  /* Neither sibling moved on either counter -- not the same-tenant one, and
   * not the cross-tenant one. */
  assert_generations_unchanged (handle, "tenant-a", "inventory",
      &same_tenant_before);
  assert_generations_unchanged (handle, "tenant-b", "orders",
      &other_tenant_before);

  /* A wrong retire_unseen on the one-element seen set would have swept the
   * siblings out of the runtime entirely. */
  FactStatusProbe after = { 0 };
  g_assert_cmpint (wyl_handle_foreach_fact_graph_status (handle,
      fact_status_cb, &after), ==, WYRELOG_E_OK);
  g_assert_cmpuint (after.total, ==, 3);
  g_assert_cmpuint (after.ready, ==, 3);

  g_clear_object (&handle);
  remove_tree (root);
}

/* Drive one mutation through the single internal entry point, exactly as the
 * daemon route does.  Returns the rc; |out_outcome| carries the class. */
static wyrelog_error_t
commit_one_mutation_op (WylHandle *handle, wyl_policy_store_t *policy,
    const gchar *tenant_id, const gchar *graph_id, const gchar *batch_id,
    const gchar *idempotency_key, wyl_fact_store_op_t op,
    const gchar *order_id, WylFactStoreBatchFault batch_fault,
    const wyl_policy_fact_relation_schema_options_t *schema_override,
    gboolean *out_inserted, wyl_fact_mutation_outcome_t *out_outcome)
{
  g_autofree gchar *storage_path = lookup_graph_storage_path (policy,
          tenant_id, graph_id);
  g_assert_nonnull (storage_path);
  g_autofree gchar *fact_path = g_build_filename (storage_path,
          "facts.duckdb", NULL);
  g_autoptr (wyl_fact_store_t) store = NULL;
  g_assert_cmpint (wyl_fact_store_open (fact_path, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_store_create_schema (store), ==, WYRELOG_E_OK);
  if (batch_fault != WYL_FACT_STORE_BATCH_FAULT_NONE)
    wyl_fact_store_set_batch_fault_once_for_test (store, batch_fault);

  const wyl_policy_fact_relation_schema_column_t columns[] = {
    {"order_id", "symbol", FALSE, TRUE},
    {"amount", "int64", FALSE, TRUE},
    {"expedited", "bool", FALSE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t schema = schema_override != NULL
      ? *schema_override
      : make_schema (tenant_id, graph_id, columns, G_N_ELEMENTS (columns));
  wyl_fact_value_t values[] = {
    {.type = WYL_FACT_VALUE_SYMBOL,.as.text = order_id},
    {.type = WYL_FACT_VALUE_INT64,.as.int64_value = 99},
    {.type = WYL_FACT_VALUE_BOOL,.as.bool_value = TRUE},
  };
  g_assert_cmpuint (schema.n_columns, <=, G_N_ELEMENTS (values));
  wyl_fact_row_t rows[] = { {values, schema.n_columns} };
  const wyl_fact_store_batch_t batch = {
    .batch_id = batch_id,
    .tenant_id = tenant_id,
    .graph_id = graph_id,
    .namespace_id = "shop.ns",
    .relation_name = "orders-rel",
    .schema_version = schema.schema_version,
    .source = "test",
    .idempotency_key = idempotency_key,
    .op = op,
    .rows = rows,
    .n_rows = G_N_ELEMENTS (rows),
  };

  FullGraphInfoProbe target = { tenant_id, graph_id, { 0 }, FALSE };
  g_assert_cmpint (wyl_policy_store_foreach_fact_graph (policy, tenant_id,
      capture_full_graph_info_cb, &target), ==, WYRELOG_E_OK);
  g_assert_true (target.found);

  wyrelog_error_t rc = wyl_handle_commit_fact_mutation (handle, &store,
          &schema, &batch, &target.info, NULL, out_inserted, out_outcome);
  /* The entry point consumes the store: it must be NULL now, and the
   * g_autoptr below must therefore be a no-op rather than a double close. */
  g_assert_null (store);
  clear_full_graph_info (&target.info);
  return rc;
}

static wyrelog_error_t
commit_one_mutation (WylHandle *handle, wyl_policy_store_t *policy,
    const gchar *tenant_id, const gchar *graph_id, const gchar *batch_id,
    const gchar *idempotency_key, gboolean *out_inserted,
    wyl_fact_mutation_outcome_t *out_outcome)
{
  return commit_one_mutation_op (handle, policy, tenant_id, graph_id, batch_id,
             idempotency_key, WYL_FACT_STORE_OP_ASSERT, "order-z",
             WYL_FACT_STORE_BATCH_FAULT_NONE, NULL, out_inserted,
             out_outcome);
}

static WylPolicyGraphMaterializationState
fact_graph_materialization_state (wyl_policy_store_t *policy,
    const gchar *tenant_id, const gchar *graph_id)
{
  WylPolicyGraphMaterializationState state =
      WYL_POLICY_GRAPH_MATERIALIZATION_UNKNOWN;
  g_assert_cmpint (wyl_policy_store_read_fact_graph_materialization (policy,
      tenant_id, graph_id, &state), ==, WYRELOG_E_OK);
  return state;
}

static void
test_commit_fact_mutation_materialization_markers (void)
{
  TEST ("fact mutation records pending then materialized evidence");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-materialization-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);
  g_autoptr (wyl_policy_store_t) policy = NULL;
  g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
  create_graph_with_schema (policy, root, "tenant-a", "orders");
  g_assert_cmpint (fact_graph_materialization_state (policy, "tenant-a",
      "orders"), ==, WYL_POLICY_GRAPH_MATERIALIZATION_NEVER);

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);
  gboolean inserted = FALSE;
  wyl_fact_mutation_outcome_t outcome;
  wyl_fact_mutation_outcome_init (&outcome);
  g_assert_cmpint (commit_one_mutation (handle, policy, "tenant-a", "orders",
      "materialization-1", "materialization-key-1", &inserted, &outcome), ==,
      WYRELOG_E_OK);
  g_assert_true (inserted);
  g_assert_cmpint (fact_graph_materialization_state (policy, "tenant-a",
      "orders"), ==, WYL_POLICY_GRAPH_MATERIALIZATION_MATERIALIZED);
  g_clear_object (&handle);
  g_clear_pointer (&policy, wyl_policy_store_close);
  remove_tree (root);
}

static void
test_failed_fact_mutation_does_not_materialize (void)
{
  TEST ("a failed fact mutation never records materialized evidence");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-materialization-failed-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);
  g_autoptr (wyl_policy_store_t) policy = NULL;
  g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
  create_graph_with_schema (policy, root, "tenant-a", "orders");

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);
  gboolean inserted = TRUE;
  wyl_fact_mutation_outcome_t outcome;
  wyl_fact_mutation_outcome_init (&outcome);
  g_assert_cmpint (commit_one_mutation_op (handle, policy, "tenant-a", "orders",
      "materialization-failed-1", "materialization-failed-key-1",
      WYL_FACT_STORE_OP_ASSERT, "order-failed",
      WYL_FACT_STORE_BATCH_FAULT_AT_COMMIT, NULL, &inserted, &outcome), !=,
      WYRELOG_E_OK);
  g_assert_false (inserted);
  g_assert_cmpint (fact_graph_materialization_state (policy, "tenant-a",
      "orders"), ==, WYL_POLICY_GRAPH_MATERIALIZATION_PENDING);
  g_assert_cmpint (fact_graph_materialization_state (policy, "tenant-a",
      "orders"), !=, WYL_POLICY_GRAPH_MATERIALIZATION_MATERIALIZED);
  g_clear_object (&handle);
  g_clear_pointer (&policy, wyl_policy_store_close);
  remove_tree (root);
}

static void
test_materialization_marker_failure_preserves_commit (void)
{
  TEST ("marker failure does not turn a durable fact commit into failure");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-materialization-marker-fault-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);
  g_autoptr (wyl_policy_store_t) policy = NULL;
  g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
  create_graph_with_schema (policy, root, "tenant-a", "orders");
  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);
  wyl_policy_store_t *handle_policy = wyl_handle_get_policy_store (handle);
  WylPolicyAuthorityMutationResult transition =
      WYL_POLICY_AUTHORITY_MUTATION_ILLEGAL_TRANSITION;
  g_assert_cmpint (wyl_policy_store_transition_fact_graph_materialization
        (handle_policy, "tenant-a", "orders",
      WYL_POLICY_GRAPH_MATERIALIZATION_NEVER,
      WYL_POLICY_GRAPH_MATERIALIZATION_PENDING, &transition), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (transition, ==, WYL_POLICY_AUTHORITY_MUTATION_APPLIED);
  wyl_policy_store_graph_authority_mutation_fail_once (handle_policy,
      WYL_POLICY_GRAPH_AUTHORITY_MUTATION_FAIL_AFTER_UPDATE);
  gboolean inserted = FALSE;
  wyl_fact_mutation_outcome_t outcome;
  wyl_fact_mutation_outcome_init (&outcome);
  g_assert_cmpint (commit_one_mutation (handle, handle_policy, "tenant-a", "orders",
      "materialization-marker-fault-1", "materialization-marker-fault-key-1",
      &inserted, &outcome), ==, WYRELOG_E_OK);
  g_assert_true (inserted);
  g_assert_cmpint (fact_graph_materialization_state (handle_policy, "tenant-a",
      "orders"), ==, WYL_POLICY_GRAPH_MATERIALIZATION_PENDING);
  g_clear_object (&handle);
  remove_tree (root);
}

/* Issue #546: the internal mutation entry point commits, then refreshes only
 * the graph it committed to.  This is the append/retract path the acceptance
 * criteria are actually written about -- the direct-refresh test above cannot
 * reach it. */
static void
test_handle_commit_fact_mutation_refreshes_only_its_graph (void)
{
  TEST ("committed mutation refreshes its own graph and no sibling");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-commit-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
    create_graph_with_schema (policy, root, "tenant-a", "orders");
    create_graph_with_schema (policy, root, "tenant-a", "inventory");
    create_graph_with_schema (policy, root, "tenant-b", "orders");
    append_order_batches (policy, root, "tenant-a", "orders");
    append_order_batches (policy, root, "tenant-a", "inventory");
    append_order_batches (policy, root, "tenant-b", "orders");
  }

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);

  const GraphGenerations target_before = capture_generations (handle,
          "tenant-a", "orders");
  const GraphGenerations same_tenant_before = capture_generations (handle,
          "tenant-a", "inventory");
  const GraphGenerations other_tenant_before = capture_generations (handle,
          "tenant-b", "orders");

  gboolean inserted = FALSE;
  wyl_fact_mutation_outcome_t outcome;
  wyl_fact_mutation_outcome_init (&outcome);
  g_assert_cmpint (commit_one_mutation (handle,
      wyl_handle_get_policy_store (handle), "tenant-a", "orders", "commit-1",
      "commit-key-1", &inserted, &outcome), ==, WYRELOG_E_OK);

  /* Committed AND refreshed. */
  g_assert_true (inserted);
  g_assert_cmpint (outcome.mutation_class, ==,
      WYL_FACT_MUTATION_COMMITTED_READY);
  g_assert_true (outcome.delta.inserted);
  g_assert_cmpint (outcome.delta.committed_row_delta, ==, 1);
  g_assert_true (outcome.engine_queryable);
  g_assert_false (outcome.needs_runtime_reconcile);

  const GraphGenerations target_after = capture_generations (handle,
          "tenant-a", "orders");
  g_assert_cmpuint (target_after.engine_generation, ==,
      target_before.engine_generation + 1);
  g_assert_cmpuint (target_after.operation_generation, ==,
      target_before.operation_generation + 1);
  /* The outcome reports the generation the refresh actually published. */
  g_assert_cmpuint (outcome.engine_generation, ==,
      target_after.engine_generation);

  /* Prove the ORDER, not merely that both steps happened: the published
   * engine must already contain the row this call committed.  Every
   * generation and outcome assertion above also passes against a
   * refresh-then-commit implementation; this one does not.  The fixture
   * leaves the observed relation with exactly order-b, so a correct
   * commit-then-refresh yields two rows and the wrong order yields one. */
  {
    g_autofree gchar *relation = wyl_fact_replay_wirelog_relation_name
          ("shop.ns", "orders-rel");
    g_autofree gchar *observed = g_strdup_printf ("%s_observed", relation);
    SnapshotProbe probe = { observed, 0, FALSE };
    g_assert_cmpint (wyl_handle_snapshot_fact_graph_relation (handle,
        "tenant-a", "orders", observed, handle_snapshot_cb, &probe), ==,
        WYRELOG_E_OK);
    g_assert_cmpuint (probe.count, ==, 2);
  }

  /* An append to one graph moves no other graph, in either tenant. */
  assert_generations_unchanged (handle, "tenant-a", "inventory",
      &same_tenant_before);
  assert_generations_unchanged (handle, "tenant-b", "orders",
      &other_tenant_before);

  g_clear_object (&handle);
  remove_tree (root);
}

/* Issue #546 concurrent isolation.
 *
 * What this proves and what it does NOT: the DuckDB commits genuinely run in
 * parallel -- each thread opens its own store on a different graph's file with
 * no shared lock -- and the status reads take no coordinator lock, holding the
 * per-entry state lock only for the copy and never across the engine build, so
 * a read completes while another graph is mid-refresh.  The REFRESHES,
 * however, serialize on the handle-global fact_replay_coordinator_lock, so
 * this is isolation under interleaving, not concurrent engine builds.  Do not
 * cite it as evidence of per-key refresh concurrency; that is what #548/#549
 * are meant to unlock.
 *
 * The invariant under test is an accounting property, and it holds under any
 * serialization: each graph's engine_generation advances by exactly its own
 * successful mutations and by no one else's. */
/* Deliberately ASYMMETRIC: with equal counts, a symmetric cross-attribution
 * (a's refresh bumping b's counter and vice versa) would produce exactly the
 * same totals and go undetected. */
#define MUTATION_ISOLATION_ROUNDS_A 8
#define MUTATION_ISOLATION_ROUNDS_B 6
/* Each assert is retracted by the following round, so an odd count would
 * leave one row behind and break the surviving-row assertion below. */
G_STATIC_ASSERT (MUTATION_ISOLATION_ROUNDS_A % 2 == 0);
G_STATIC_ASSERT (MUTATION_ISOLATION_ROUNDS_B % 2 == 0);

typedef struct
{
  WylHandle *handle;
  wyl_policy_store_t *policy;
  const gchar *tenant_id;
  const gchar *graph_id;
  guint rounds;
  guint successes;
  guint failures;
} MutationWorkerCtx;

static gpointer
mutation_isolation_worker (gpointer data)
{
  MutationWorkerCtx *ctx = data;
  for (guint i = 0; i < ctx->rounds; i++) {
    /* Alternate assert and retract so the retract arm of the entry point's
     * dispatch is exercised concurrently too, not just the assert arm. */
    gboolean retract = (i % 2) == 1;
    g_autofree gchar *order_id = g_strdup_printf ("order-%s-%s-%u",
            ctx->tenant_id, ctx->graph_id, retract ? i - 1 : i);
    g_autofree gchar *batch_id = g_strdup_printf ("iso-%s-%s-%u",
            ctx->tenant_id, ctx->graph_id, i);
    g_autofree gchar *key = g_strdup_printf ("iso-key-%s-%s-%u",
            ctx->tenant_id, ctx->graph_id, i);
    gboolean inserted = FALSE;
    wyl_fact_mutation_outcome_t outcome;
    wyl_fact_mutation_outcome_init (&outcome);
    wyrelog_error_t rc = commit_one_mutation_op (ctx->handle, ctx->policy,
            ctx->tenant_id, ctx->graph_id, batch_id, key,
            retract ? WYL_FACT_STORE_OP_RETRACT : WYL_FACT_STORE_OP_ASSERT,
            order_id, WYL_FACT_STORE_BATCH_FAULT_NONE, NULL, &inserted,
            &outcome);
    if (rc != WYRELOG_E_OK
        || outcome.mutation_class != WYL_FACT_MUTATION_COMMITTED_READY) {
      ctx->failures++;
      continue;
    }
    ctx->successes++;
  }
  return NULL;
}

typedef struct
{
  WylHandle *handle;
  GraphGenerations baseline;
  /* stop is cross-thread; failures and observations are written only here
   * and read only after the join, like the workers' counters. */
  gint stop;
  guint failures;
  guint observations;
} QuietObserverCtx;

/* Watch an UNMUTATED graph for the whole window.  A before/after snapshot
 * cannot tell a generation that never moved from one that moved and moved
 * back; this can, because wyl_handle_get_fact_graph_runtime_status takes no
 * coordinator lock and so can read while another graph refreshes. */
static gpointer
quiet_graph_observer (gpointer data)
{
  QuietObserverCtx *ctx = data;
  while (!g_atomic_int_get (&ctx->stop)) {
    WylFactGraphRuntimeStatus status = { 0 };
    if (wyl_handle_get_fact_graph_runtime_status (ctx->handle, "tenant-a",
        "inventory", &status) != WYRELOG_E_OK) {
      ctx->failures++;
      wyl_fact_graph_runtime_status_clear (&status);
      break;
    }
    if (status.engine_generation != ctx->baseline.engine_generation
        || status.operation_generation != ctx->baseline.operation_generation)
      ctx->failures++;
    wyl_fact_graph_runtime_status_clear (&status);
    ctx->observations++;
    g_usleep (200);
  }
  return NULL;
}

static void
test_mutation_isolation_is_concurrent (void)
{
  TEST ("concurrent mutations on two graphs never move a third graph's "
      "generations");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-iso-conc-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
    create_graph_with_schema (policy, root, "tenant-a", "orders");
    create_graph_with_schema (policy, root, "tenant-a", "inventory");
    create_graph_with_schema (policy, root, "tenant-b", "orders");
    append_order_batches (policy, root, "tenant-a", "orders");
    append_order_batches (policy, root, "tenant-a", "inventory");
    append_order_batches (policy, root, "tenant-b", "orders");
  }

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);
  wyl_policy_store_t *policy = wyl_handle_get_policy_store (handle);

  const GraphGenerations a_before = capture_generations (handle, "tenant-a",
          "orders");
  const GraphGenerations b_before = capture_generations (handle, "tenant-b",
          "orders");
  const GraphGenerations quiet_before = capture_generations (handle,
          "tenant-a", "inventory");

  MutationWorkerCtx a = {
    .handle = handle,.policy = policy,.tenant_id = "tenant-a",
    .graph_id = "orders",.rounds = MUTATION_ISOLATION_ROUNDS_A,
  };
  MutationWorkerCtx b = {
    .handle = handle,.policy = policy,.tenant_id = "tenant-b",
    .graph_id = "orders",.rounds = MUTATION_ISOLATION_ROUNDS_B,
  };
  QuietObserverCtx observer = {
    .handle = handle,.baseline = quiet_before,
  };

  GThread *watcher = g_thread_new ("iso-observer", quiet_graph_observer,
          &observer);
  GThread *worker_a = g_thread_new ("iso-a", mutation_isolation_worker, &a);
  GThread *worker_b = g_thread_new ("iso-b", mutation_isolation_worker, &b);
  g_thread_join (worker_a);
  g_thread_join (worker_b);
  g_atomic_int_set (&observer.stop, 1);
  g_thread_join (watcher);

  g_assert_cmpuint (a.failures, ==, 0);
  g_assert_cmpuint (b.failures, ==, 0);
  g_assert_cmpuint (a.successes, ==, MUTATION_ISOLATION_ROUNDS_A);
  g_assert_cmpuint (b.successes, ==, MUTATION_ISOLATION_ROUNDS_B);

  /* Failures first: if the very first poll failed, the observer breaks with
   * zero observations, and asserting the count first would report a
   * misleading "observer never ran". */
  g_assert_cmpuint (observer.failures, ==, 0);
  g_assert_cmpuint (observer.observations, >, 0);

  /* Each mutated graph advanced by exactly its OWN successful mutations --
   * neither graph's refreshes were attributed to the other. */
  const GraphGenerations a_after = capture_generations (handle, "tenant-a",
          "orders");
  const GraphGenerations b_after = capture_generations (handle, "tenant-b",
          "orders");
  g_assert_cmpuint (a_after.engine_generation, ==,
      a_before.engine_generation + a.successes);
  g_assert_cmpuint (b_after.engine_generation, ==,
      b_before.engine_generation + b.successes);

  /* And the untouched graph is where it started, on both counters. */
  assert_generations_unchanged (handle, "tenant-a", "inventory",
      &quiet_before);

  /* Prove the retracts actually matched the rows they name.  A retract is a
   * tombstone append that succeeds even against a row that never existed, so
   * the alternating assert/retract pairing above would be decorative without
   * this: every asserted order-* row is retracted again, leaving only the
   * fixture's order-b in the observed relation. */
  assert_handle_replayed_order_b_only (handle, "tenant-a", "orders");
  assert_handle_replayed_order_b_only (handle, "tenant-b", "orders");

  g_clear_object (&handle);
  remove_tree (root);
}

/* Issue #546: a mutation that fails at its DuckDB commit is PRECOMMIT_FAILED --
 * nothing durable, and no graph's generations move, not even the target's.  A
 * refresh must not run for a commit that did not happen. */
static void
test_commit_fact_mutation_precommit_failure_is_isolated (void)
{
  TEST ("a failed commit leaves every graph's generations untouched");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-precommit-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
    create_graph_with_schema (policy, root, "tenant-a", "orders");
    create_graph_with_schema (policy, root, "tenant-a", "inventory");
    append_order_batches (policy, root, "tenant-a", "orders");
    append_order_batches (policy, root, "tenant-a", "inventory");
  }

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);

  const GraphGenerations target_before = capture_generations (handle,
          "tenant-a", "orders");
  const GraphGenerations sibling_before = capture_generations (handle,
          "tenant-a", "inventory");

  /* Poison BOTH out-params.  wyl_fact_mutation_outcome_init leaves exactly
   * the PRECOMMIT_FAILED state, so asserting it straight after an init would
   * pass even against a callee that never wrote the struct. */
  gboolean inserted = TRUE;
  wyl_fact_mutation_outcome_t outcome = {
    .mutation_class = WYL_FACT_MUTATION_COMMITTED_READY,
    .delta = {.inserted = TRUE,.committed_row_delta = 99,
              .logical_byte_delta = 99},
    .degraded_class = WYL_FACT_GRAPH_REPLAY_FAILED,
    .engine_queryable = TRUE,
    .needs_runtime_reconcile = TRUE,
    .needs_durable_reconcile = TRUE,
    .engine_generation = 4242,
  };
  g_assert_cmpint (commit_one_mutation_op (handle,
      wyl_handle_get_policy_store (handle), "tenant-a", "orders",
      "precommit-1", "precommit-key-1", WYL_FACT_STORE_OP_ASSERT, "order-p",
      WYL_FACT_STORE_BATCH_FAULT_AT_COMMIT, NULL, &inserted, &outcome), !=,
      WYRELOG_E_OK);

  /* Every field of the documented PRECOMMIT_FAILED invariant. */
  g_assert_cmpint (outcome.mutation_class, ==,
      WYL_FACT_MUTATION_PRECOMMIT_FAILED);
  g_assert_false (inserted);
  g_assert_false (outcome.delta.inserted);
  g_assert_cmpint (outcome.delta.committed_row_delta, ==, 0);
  g_assert_cmpint (outcome.delta.logical_byte_delta, ==, 0);
  g_assert_cmpuint (outcome.engine_generation, ==, 0);
  g_assert_false (outcome.engine_queryable);
  g_assert_cmpint (outcome.degraded_class, ==, WYL_FACT_GRAPH_REPLAY_NONE);
  g_assert_false (outcome.needs_runtime_reconcile);
  g_assert_false (outcome.needs_durable_reconcile);

  /* No refresh ran: even the graph the mutation targeted is untouched on BOTH
   * counters, so a failed commit does not consume an operation. */
  assert_generations_unchanged (handle, "tenant-a", "orders", &target_before);
  assert_generations_unchanged (handle, "tenant-a", "inventory",
      &sibling_before);

  /* And the engine still shows only what was there before. */
  assert_handle_replayed_order_b_only (handle, "tenant-a", "orders");

  g_clear_object (&handle);
  remove_tree (root);
}

/* Count rows in a graph's observed relation. */
static guint
observed_row_count (WylHandle *handle, const gchar *tenant_id,
    const gchar *graph_id)
{
  g_autofree gchar *relation = wyl_fact_replay_wirelog_relation_name
        ("shop.ns", "orders-rel");
  g_autofree gchar *observed = g_strdup_printf ("%s_observed", relation);
  SnapshotProbe probe = { observed, 0, FALSE };
  g_assert_cmpint (wyl_handle_snapshot_fact_graph_relation (handle, tenant_id,
      graph_id, observed, handle_snapshot_cb, &probe), ==, WYRELOG_E_OK);
  return probe.count;
}

/* Issue #546, contract item 4: a retried idempotency key is a committed no-op
 * that STILL refreshes.  The engine_generation clause is the least intuitive
 * part of the contract and the easiest for a "skip the refresh on a no-op"
 * optimisation to break invisibly, so it is asserted explicitly. */
static void
test_commit_fact_mutation_idempotent_retry (void)
{
  TEST ("a retried idempotency key refreshes again without applying twice");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-retry-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
    create_graph_with_schema (policy, root, "tenant-a", "orders");
    append_order_batches (policy, root, "tenant-a", "orders");
  }

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);
  wyl_policy_store_t *policy = wyl_handle_get_policy_store (handle);

  const GraphGenerations before = capture_generations (handle, "tenant-a",
          "orders");

  gboolean inserted = FALSE;
  wyl_fact_mutation_outcome_t outcome;
  wyl_fact_mutation_outcome_init (&outcome);
  g_assert_cmpint (commit_one_mutation (handle, policy, "tenant-a", "orders",
      "retry-1", "retry-key-1", &inserted, &outcome), ==, WYRELOG_E_OK);
  g_assert_true (inserted);
  g_assert_cmpint (outcome.delta.committed_row_delta, ==, 1);
  const guint rows_after_first = observed_row_count (handle, "tenant-a",
          "orders");
  g_assert_cmpuint (rows_after_first, ==, 2);

  const GraphGenerations after_first = capture_generations (handle, "tenant-a",
          "orders");
  g_assert_cmpuint (after_first.engine_generation, ==,
      before.engine_generation + 1);

  /* Same batch_id and idempotency_key: a committed no-op. */
  gboolean retry_inserted = TRUE;
  wyl_fact_mutation_outcome_t retry;
  wyl_fact_mutation_outcome_init (&retry);
  g_assert_cmpint (commit_one_mutation (handle, policy, "tenant-a", "orders",
      "retry-1", "retry-key-1", &retry_inserted, &retry), ==, WYRELOG_E_OK);

  g_assert_false (retry_inserted);
  g_assert_false (retry.delta.inserted);
  /* The retry restates what the batch consumed rather than reporting zero,
   * so a caller that crashed after the first commit can still settle it
   * (#1013).  inserted = FALSE above is what says the write already
   * happened. */
  g_assert_cmpint (retry.delta.committed_row_delta, ==, 1);
  g_assert_cmpint (retry.delta.logical_byte_delta, ==, 16);
  g_assert_cmpint (retry.mutation_class, ==,
      WYL_FACT_MUTATION_COMMITTED_READY);

  /* Contract item 4: the refresh STILL ran. */
  const GraphGenerations after_retry = capture_generations (handle, "tenant-a",
          "orders");
  g_assert_cmpuint (after_retry.engine_generation, ==,
      after_first.engine_generation + 1);
  g_assert_cmpuint (retry.engine_generation, ==,
      after_retry.engine_generation);

  /* The refreshed engine still serves exactly the pre-retry content.  This is
   * NOT a no-double-apply check: the observed relation is derived and has set
   * semantics, so re-applying an identical tuple would be invisible here.
   * The no-double-apply evidence is the store-layer delta above (inserted
   * FALSE, zero row delta), and the durable row-count version lives in
   * tests/test-daemon-http-facts.c. */
  g_assert_cmpuint (observed_row_count (handle, "tenant-a", "orders"), ==,
      rows_after_first);

  g_clear_object (&handle);
  remove_tree (root);
}

/* Issue #546: the COMMITTED_DEGRADED arm of the mutation entry point.
 *
 * Reaching it needs a commit that SUCCEEDS and a rebuild that FAILS, and
 * nothing can run between those two steps.  Corrupting the store cannot do it
 * -- the commit would fail first.  The lever is that the two steps consult
 * different sources of truth: the append validates only against the schema it
 * is handed, while the rebuild re-enumerates the relation from the store.
 *
 * This graph's relation is NOT in the activation registry -- neither
 * create_graph_with_schema nor register_fact_relation_schema populates
 * fact_relation_activation -- so list_replay_relations falls back to the
 * DISTINCT enumeration over fact_batches, which has no intra-loop dedup.  The
 * committed v2 batch makes that yield both v1 and v2 of orders-rel, and
 * build_graph_program emits a duplicate .decl for the version-independent
 * wirelog name.  See test_replay_dup_version_relation_degrades for the same
 * collision and for the activation registry that removes it: if graph
 * creation ever starts populating that registry, this arrangement stops
 * degrading and this test will FAIL with COMMITTED_READY.  The fix is a new
 * lever, not a relaxed assertion. */
/* A graph closed to admission but still holding a published engine.  It is
 * the state a seal leaves behind when its drain expires against a graph that
 * was already durably sealed: the compensation rule declines to reopen a
 * durably sealed graph, and the eviction never runs because the drain did not
 * finish.  Nothing clears it short of a restart, so it is the state an
 * operator is most likely to poll -- and the one the status surface has
 * described incorrectly. */
typedef struct
{
  WylHandle *handle;
  GMutex mutex;
  GCond changed;
  gboolean inside;
  gboolean release;
  wyrelog_error_t result;
} SealBarrierHold;

static void
seal_barrier_hold_cb (WylEngine *engine, const gchar *relation,
    const gint64 *row, guint ncols, gpointer user_data)
{
  SealBarrierHold *hold = user_data;
  (void) engine;
  (void) relation;
  (void) row;
  (void) ncols;
  /* The engine call is counted while this callback runs, and the drain waits
   * on exactly that counter.  Holding here is what makes the timeout
   * deterministic instead of a race. */
  g_mutex_lock (&hold->mutex);
  hold->inside = TRUE;
  g_cond_broadcast (&hold->changed);
  while (!hold->release)
    g_cond_wait (&hold->changed, &hold->mutex);
  g_mutex_unlock (&hold->mutex);
}

static gpointer
seal_barrier_holder (gpointer user_data)
{
  SealBarrierHold *hold = user_data;
  g_autofree gchar *relation = wyl_fact_replay_wirelog_relation_name
        ("shop.ns", "orders-rel");
  g_autofree gchar *observed = g_strdup_printf ("%s_observed", relation);
  hold->result = wyl_handle_snapshot_fact_graph_relation (hold->handle,
          "tenant-a", "orders", observed, seal_barrier_hold_cb, hold);
  return NULL;
}

typedef struct
{
  guint total;
  guint sealed;
  guint ready;
  gboolean sealed_is_queryable;
  gboolean saw_sealed_error_class;
} SealedStatusProbe;

static wyrelog_error_t
sealed_status_cb (const wyl_fact_graph_status_t *status, gpointer user_data)
{
  SealedStatusProbe *probe = user_data;
  probe->total++;
  if (status->state == WYL_FACT_GRAPH_STATE_READY)
    probe->ready++;
  if (g_strcmp0 (status->graph_id, "orders") == 0
      && g_strcmp0 (status->tenant_id, "tenant-a") == 0
      && status->state == WYL_FACT_GRAPH_STATE_SEALED) {
    probe->sealed++;
    probe->sealed_is_queryable = status->queryable;
    probe->saw_sealed_error_class = status->last_error_class != NULL;
  }
  return WYRELOG_E_OK;
}

static void
test_provisioned_graph_reports_empty_not_degraded (void)
{
  TEST ("a registered empty relation is queryable before its first batch");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-empty-status-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==,
        WYRELOG_E_OK);
    create_graph_with_schema (policy, root, "tenant-a", "orders");
    create_graph_with_schema (policy, root, "tenant-a", "broken");
    g_autoptr (GPtrArray) active = NULL;
    g_assert_cmpint (wyl_policy_store_list_active_fact_relations (policy,
        "tenant-a", "orders", &active), ==, WYRELOG_E_OK);
    g_assert_cmpuint (active->len, ==, 0);
    g_autofree gchar *orders_dir = lookup_graph_storage_path (policy,
            "tenant-a", "orders");
    g_autofree gchar *orders_db = g_build_filename (orders_dir,
            "facts.duckdb", NULL);
    g_assert_false (g_file_test (orders_db, G_FILE_TEST_EXISTS));
    g_autofree gchar *broken_dir = lookup_graph_storage_path (policy,
            "tenant-a", "broken");
    /* A graph directory that disappears is an actual unavailable-store
     * condition, unlike the intentionally present empty directory above. */
    g_assert_cmpint (g_rmdir (broken_dir), ==, 0);
  }

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);

  FactStatusProbe probe = { 0 };
  g_assert_cmpint (wyl_handle_foreach_fact_graph_status (handle,
      fact_status_cb, &probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (probe.total, ==, 2);
  g_assert_cmpuint (probe.ready, ==, 1);
  g_assert_cmpuint (probe.unavailable, ==, 1);
  g_assert_cmpuint (probe.empty, ==, 0);
  g_autofree gchar *orders_dir = lookup_graph_storage_path
        (wyl_handle_get_policy_store (handle), "tenant-a", "orders");
  g_autofree gchar *orders_db = g_build_filename (orders_dir,
          "facts.duckdb", NULL);
  g_assert_false (g_file_test (orders_db, G_FILE_TEST_EXISTS));

  g_autofree gchar *base_relation = wyl_fact_replay_wirelog_relation_name
        ("shop.ns", "orders-rel");
  g_autofree gchar *observed_relation = g_strdup_printf ("%s_observed",
          base_relation);
  SnapshotProbe base_probe = { base_relation, 0, FALSE };
  SnapshotProbe observed_probe = { observed_relation, 0, FALSE };
  g_assert_cmpint (wyl_handle_snapshot_fact_graph_relation (handle,
      "tenant-a", "orders", base_relation, handle_snapshot_cb,
      &base_probe), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_handle_snapshot_fact_graph_relation (handle,
      "tenant-a", "orders", observed_relation, handle_snapshot_cb,
      &observed_probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (base_probe.count, ==, 0);
  g_assert_cmpuint (observed_probe.count, ==, 0);

  g_autofree gchar *json = wyl_daemon_fact_status_json (handle, TRUE, NULL);
  g_assert_nonnull (json);
  g_assert_nonnull (strstr (json, "\"status\":\"degraded\""));
  g_assert_nonnull (strstr (json,
      "\"state\":\"ready\",\"queryable\":true,"
      "\"last_error_class\":null"));
  g_assert_nonnull (strstr (json, "\"graphs_total\":2"));
  g_assert_nonnull (strstr (json, "\"graphs_ready\":1"));
  g_assert_nonnull (strstr (json, "\"graphs_degraded\":1"));
  g_assert_nonnull (strstr (json, "\"graphs_provisioned\":0"));
  g_assert_nonnull (strstr (json, "\"replay_resources\":{"));
  g_assert_nonnull (strstr (json, "\"completed_total\":2"));
  g_assert_nonnull (strstr (json, "\"active_opens\":0"));
  g_assert_null (strstr (json, root));

  /* Add a first durable batch while the declaration-only engine remains live,
   * then refresh that runtime and verify it incorporates the new rows. */
  append_order_batches (wyl_handle_get_policy_store (handle), root,
      "tenant-a", "orders");
  const wyl_policy_fact_graph_info_t replay_info = {
    .tenant_id = "tenant-a",
    .graph_id = "orders",
    .schema_version = 1,
  };
  WylFactGraphRuntimeStatus refresh_status = { 0 };
  g_assert_cmpint (wyl_handle_refresh_fact_graph (handle, &replay_info,
      &refresh_status), ==, WYRELOG_E_OK);
  g_assert_true (refresh_status.queryable);
  wyl_fact_graph_runtime_status_clear (&refresh_status);
  SnapshotProbe appended_probe = { observed_relation, 0, FALSE };
  g_assert_cmpint (wyl_handle_snapshot_fact_graph_relation (handle,
      "tenant-a", "orders", observed_relation, handle_snapshot_cb,
      &appended_probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (appended_probe.count, ==, 1);

  /* Restart from the populated store and verify the durable row. */
  g_clear_object (&handle);
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);
  FactStatusProbe after_append = { 0 };
  g_assert_cmpint (wyl_handle_foreach_fact_graph_status (handle,
      fact_status_cb, &after_append), ==, WYRELOG_E_OK);
  g_assert_cmpuint (after_append.ready, ==, 1);
  g_assert_cmpuint (after_append.empty, ==, 0);
  g_assert_cmpuint (after_append.unavailable, ==, 1);
  SnapshotProbe restarted_probe = { observed_relation, 0, FALSE };
  g_assert_cmpint (wyl_handle_snapshot_fact_graph_relation (handle,
      "tenant-a", "orders", observed_relation, handle_snapshot_cb,
      &restarted_probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (restarted_probe.count, ==, 1);
  g_autofree gchar *ready_json = wyl_daemon_fact_status_json (handle, TRUE,
          NULL);
  g_assert_nonnull (strstr (ready_json, "\"graphs_ready\":1"));
  g_assert_nonnull (strstr (ready_json, "\"graphs_provisioned\":0"));

  remove_tree (root);
}

static void
test_replay_keeps_registered_empty_sibling_with_existing_store (void)
{
  TEST ("a registered empty relation is declared beside stored batches");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-empty-sibling-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);
  g_autoptr (wyl_policy_store_t) policy = NULL;
  g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
  gboolean created = FALSE;
  register_test_human (policy, "tenant-owner");
  g_assert_cmpint (wyl_policy_store_create_tenant (policy, "tenant-a",
      "tenant-owner",
      &created), ==, WYRELOG_E_OK);

  const wyl_policy_fact_graph_column_t graph_columns[] = {
    {"order_id", "symbol"},
    {"amount", "int64"},
    {"expedited", "bool"},
  };
  const wyl_policy_fact_graph_relation_t graph_relations[] = {
    {"orders-rel", graph_columns, G_N_ELEMENTS (graph_columns)},
    {"empty-rel", graph_columns, G_N_ELEMENTS (graph_columns)},
  };
  const wyl_policy_fact_graph_create_options_t graph_opts = {
    .tenant_id = "tenant-a",
    .graph_id = "orders",
    .fact_root = root,
    .schema_version = 1,
    .owner_scope = "tenant-a",
    .relations = graph_relations,
    .n_relations = G_N_ELEMENTS (graph_relations),
  };
  g_assert_cmpint (wyl_policy_store_create_fact_graph (policy, &graph_opts,
      NULL), ==, WYRELOG_E_OK);
  const wyl_policy_fact_relation_schema_column_t columns[] = {
    {"order_id", "symbol", FALSE, TRUE},
    {"amount", "int64", FALSE, TRUE},
    {"expedited", "bool", FALSE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t order_schema = make_schema
        ("tenant-a", "orders", columns, G_N_ELEMENTS (columns));
  g_assert_cmpint (wyl_policy_store_register_fact_relation_schema (policy,
      &order_schema), ==, WYRELOG_E_OK);
  wyl_policy_fact_relation_schema_options_t empty_schema = order_schema;
  empty_schema.relation_name = "empty-rel";
  g_assert_cmpint (wyl_policy_store_register_fact_relation_schema (policy,
      &empty_schema), ==, WYRELOG_E_OK);
  append_order_batches (policy, root, "tenant-a", "orders");
  g_clear_pointer (&policy, wyl_policy_store_close);

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);
  g_autofree gchar *empty_base = wyl_fact_replay_wirelog_relation_name
        ("shop.ns", "empty-rel");
  g_autofree gchar *empty_observed = g_strdup_printf ("%s_observed",
          empty_base);
  SnapshotProbe base_probe = { empty_base, 0, FALSE };
  SnapshotProbe observed_probe = { empty_observed, 0, FALSE };
  g_assert_cmpint (wyl_handle_snapshot_fact_graph_relation (handle,
      "tenant-a", "orders", empty_base, handle_snapshot_cb,
      &base_probe), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_handle_snapshot_fact_graph_relation (handle,
      "tenant-a", "orders", empty_observed, handle_snapshot_cb,
      &observed_probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (base_probe.count, ==, 0);
  g_assert_cmpuint (observed_probe.count, ==, 0);
  assert_handle_replayed_order_b_only (handle, "tenant-a", "orders");

  g_clear_object (&handle);
  g_clear_pointer (&policy, wyl_policy_store_close);
  remove_tree (root);
}

static void
test_schema_only_multiple_versions_fail_closed (void)
{
  TEST ("multiple schema-only versions are rejected without an owner");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-schema-only-versions-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);
  g_autoptr (wyl_policy_store_t) policy = NULL;
  g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
  create_graph_with_schema (policy, root, "tenant-a", "orders");
  const wyl_policy_fact_relation_schema_column_t columns[] = {
    {"order_id", "symbol", FALSE, TRUE},
    {"amount", "int64", FALSE, TRUE},
    {"expedited", "bool", FALSE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t schema_v2 = make_schema
        ("tenant-a", "orders", columns, G_N_ELEMENTS (columns));
  schema_v2.schema_version = 2;
  schema_v2.relation_visible = FALSE;
  g_assert_cmpint (wyl_policy_store_register_fact_relation_schema (policy,
      &schema_v2), ==, WYRELOG_E_OK);
  /* Registration forbids two visible production versions for one logical
   * relation. Model corrupt/legacy metadata to prove replay fails closed. */
  sqlite3 *db = NULL;
  sqlite3_stmt *stmt = NULL;
  g_assert_cmpint (sqlite3_open (policy_path, &db), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_prepare_v2 (db,
      "UPDATE fact_relation_schemas SET relation_visible=1 "
      "WHERE tenant_id='tenant-a' AND graph_id='orders' "
      "AND namespace_id='shop.ns' AND relation_name='orders-rel' "
      "AND schema_version=2;", -1, &stmt, NULL), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_step (stmt), ==, SQLITE_DONE);
  g_assert_cmpint (sqlite3_changes (db), ==, 1);
  sqlite3_finalize (stmt);
  sqlite3_close (db);
  g_autofree gchar *graph_dir = lookup_graph_storage_path (policy, "tenant-a",
          "orders");
  g_autofree gchar *fact_db = g_build_filename (graph_dir, "facts.duckdb",
          NULL);
  g_assert_false (g_file_test (fact_db, G_FILE_TEST_EXISTS));

  const wyl_policy_fact_graph_info_t info = {
    .tenant_id = "tenant-a",
    .graph_id = "orders",
    .schema_version = 1,
  };
  g_autoptr (WylEngine) engine = NULL;
  g_assert_cmpint (wyl_fact_replay_open_graph_engine (policy, root, &info,
      &engine), ==, WYRELOG_E_POLICY);
  g_assert_null (engine);
  g_assert_false (g_file_test (fact_db, G_FILE_TEST_EXISTS));

  g_clear_pointer (&policy, wyl_policy_store_close);
  remove_tree (root);
}

static void
test_materialized_store_loss_reports_unavailable (void)
{
  TEST ("a materialized graph whose store is lost reports unavailable");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-materialized-store-loss-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);
  g_autoptr (wyl_policy_store_t) policy = NULL;
  g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
  create_graph_with_schema (policy, root, "tenant-a", "orders");
  append_order_batches (policy, root, "tenant-a", "orders");
  WylPolicyAuthorityMutationResult transition =
      WYL_POLICY_AUTHORITY_MUTATION_ILLEGAL_TRANSITION;
  g_assert_cmpint (wyl_policy_store_transition_fact_graph_materialization
        (policy, "tenant-a", "orders",
      WYL_POLICY_GRAPH_MATERIALIZATION_NEVER,
      WYL_POLICY_GRAPH_MATERIALIZATION_MATERIALIZED, &transition), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (transition, ==, WYL_POLICY_AUTHORITY_MUTATION_APPLIED);
  g_autofree gchar *graph_dir = lookup_graph_storage_path (policy, "tenant-a",
          "orders");
  g_autofree gchar *fact_db = g_build_filename (graph_dir, "facts.duckdb",
          NULL);
  g_assert_cmpint (g_remove (fact_db), ==, 0);
  g_clear_pointer (&policy, wyl_policy_store_close);

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);
  FactStatusProbe probe = { 0 };
  g_assert_cmpint (wyl_handle_foreach_fact_graph_status (handle,
      fact_status_cb, &probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (probe.total, ==, 1);
  g_assert_cmpuint (probe.unavailable, ==, 1);
  g_assert_cmpuint (probe.empty, ==, 0);
  remove_tree (root);
}

static void
test_closed_graph_reports_sealed_not_ready (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-sealed-status-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==,
        WYRELOG_E_OK);
    create_graph_with_schema (policy, root, "tenant-a", "orders");
    append_order_batches (policy, root, "tenant-a", "orders");
    /* Establish the durable sealed state before opening the runtime.  A
     * providerless policy store now retains shared runtime ownership, so the
     * public seal API must be called before a runtime is live. */
    g_assert_cmpint (wyl_policy_store_seal_fact_graph (policy, "tenant-a",
        "orders"), ==, WYRELOG_E_OK);
  }

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);

  /* A sealed graph is not opened for request processing, so a query is
   * refused without relying on a vacuous failed replay. */
  {
    g_autofree gchar *relation = wyl_fact_replay_wirelog_relation_name
          ("shop.ns", "orders-rel");
    g_autofree gchar *observed = g_strdup_printf ("%s_observed", relation);
    SnapshotProbe probe = { observed, 0, FALSE };
    g_assert_cmpint (wyl_handle_snapshot_fact_graph_relation (handle,
        "tenant-a", "orders", observed, handle_snapshot_cb, &probe), ==,
        WYRELOG_E_POLICY);
  }

  SealedStatusProbe probe = { 0 };
  g_assert_cmpint (wyl_handle_foreach_fact_graph_status (handle,
      sealed_status_cb, &probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (probe.total, ==, 1);
  g_assert_cmpuint (probe.sealed, ==, 1);
  g_assert_cmpuint (probe.ready, ==, 0);
  /* The lifecycle barrier is what the surface must describe.  Reporting
   * queryable here would contradict the refused query above. */
  g_assert_false (probe.sealed_is_queryable);
  /* Sealed is a lifecycle state, not a failure: it must not surface as an
   * error class. */
  g_assert_false (probe.saw_sealed_error_class);

  g_autofree gchar *json = wyl_daemon_fact_status_json (handle, TRUE, NULL);
  g_assert_nonnull (json);
  g_assert_nonnull (strstr (json, "\"state\":\"sealed\""));
  /* The negative is the load-bearing half: a body carrying both would satisfy
   * the positive alone. */
  g_assert_null (strstr (json, "\"state\":\"ready\""));
  g_assert_null (strstr (json, "\"queryable\":true"));

  /* A seal is an operator's own decision, so it is neither a health problem
   * nor evidence of health.  Counting it as degraded would raise an alert for
   * an intended state; counting it as ready would hide a graph that answers
   * nothing.  It gets its own bucket and leaves the aggregate alone. */
  g_assert_nonnull (strstr (json, "\"graphs_total\":1"));
  g_assert_nonnull (strstr (json, "\"graphs_sealed\":1"));
  g_assert_nonnull (strstr (json, "\"graphs_ready\":0"));
  g_assert_nonnull (strstr (json, "\"graphs_degraded\":0"));
  g_assert_nonnull (strstr (json, "\"status\":\"ready\""));

  g_clear_object (&handle);

  /* The same verdict on the path production actually takes.  Nothing calls
   * the runtime seal sequencer yet; what closes admission in a shipped daemon
   * is the boot pass, reading the durable bit.  That graph gets no engine, so
   * it arrives here from the other direction -- state DEGRADED with admission
   * closed rather than READY with an engine published -- and must still
   * report sealed rather than a replay reason it never earned. */
  {
    g_autoptr (WylHandle) rebooted = NULL;
    g_assert_cmpint (wyl_handle_open_with_options (&opts, &rebooted), ==,
        WYRELOG_E_OK);
    SealedStatusProbe booted = { 0 };
    g_assert_cmpint (wyl_handle_foreach_fact_graph_status (rebooted,
        sealed_status_cb, &booted), ==, WYRELOG_E_OK);
    g_assert_cmpuint (booted.sealed, ==, 1);
    g_assert_cmpuint (booted.ready, ==, 0);
    g_assert_false (booted.saw_sealed_error_class);

    g_autofree gchar *booted_json = wyl_daemon_fact_status_json (rebooted,
            TRUE, NULL);
    g_assert_nonnull (booted_json);
    g_assert_nonnull (strstr (booted_json, "\"state\":\"sealed\""));
    /* The reason the runbook currently names for this graph, and the one it
     * must stop naming. */
    g_assert_null (strstr (booted_json, "schema_mismatch"));
    /* The buckets on the reachable path too, not only on the drain-expiry
     * fixture above: this is the graph an operator's aggregate actually
     * counts. */
    g_assert_nonnull (strstr (booted_json, "\"graphs_sealed\":1"));
    g_assert_nonnull (strstr (booted_json, "\"graphs_degraded\":0"));
  }
}

/* A successful seal evicts, and evict_closed detaches the engine without
 * reopening admission -- so a sealed-and-evicted entry is EVICTED *and*
 * CLOSED at once.  That is the only state where the EVICTED/ABANDONED early
 * return and the SEALED branch disagree, which makes it the state that pins
 * their order.  The sequencer has no production caller yet, but it is
 * callable here, and the ordering it settles is what an operator sees the
 * moment the seal route is wired to it. */
static void
test_evicted_and_closed_reports_evicted_not_sealed (void)
{
  TEST ("a graph both evicted and closed keeps the evicted verdict");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-evicted-closed-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==,
        WYRELOG_E_OK);
    create_graph_with_schema (policy, root, "tenant-a", "orders");
    append_order_batches (policy, root, "tenant-a", "orders");
  }

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);

  /* Nothing holds an engine call open, so the drain completes and the seal
   * evicts.  That is the whole difference between this fixture and the
   * closed-and-published one above, and it is what makes the two orderings
   * distinguishable. */
  wyl_policy_fact_graph_info_t info = {
    .tenant_id = "tenant-a",
    .graph_id = "orders",
  };
  WylFactGraphSealOutcome outcome = { 0 };
  g_autoptr (WylServiceAuthWriteLease) lease = NULL;
  g_assert_cmpint (wyl_service_auth_authority_acquire_write
        (wyl_handle_get_service_auth_authority (handle), handle, NULL,
      &lease), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_handle_seal_fact_graph (handle, lease, &info, -1,
      &outcome), ==, WYRELOG_E_OK);
  /* The fixture really is both.  Without the eviction the assertion below
   * would hold for the ordinary sealed reason; without the closed admission
   * it would hold whatever the order is. */
  g_assert_true (outcome.engine_evicted);
  g_assert_cmpint (outcome.status.state, ==, WYL_FACT_GRAPH_RUNTIME_EVICTED);
  g_assert_cmpint (outcome.status.admission, ==,
      WYL_FACT_GRAPH_ADMISSION_CLOSED);
  wyl_fact_graph_seal_outcome_clear (&outcome);

  /* EVICTED outranks CLOSED: a tombstone stays off the surface rather than
   * being reported sealed.  Moving the SEALED branch ahead of the
   * EVICTED/ABANDONED early return reports it sealed and fails here. */
  SealedStatusProbe probe = { 0 };
  g_assert_cmpint (wyl_handle_foreach_fact_graph_status (handle,
      sealed_status_cb, &probe), ==, WYRELOG_E_OK);
  g_assert_cmpuint (probe.total, ==, 0);
  g_assert_cmpuint (probe.sealed, ==, 0);

  g_autofree gchar *json = wyl_daemon_fact_status_json (handle, TRUE, NULL);
  g_assert_nonnull (json);
  g_assert_nonnull (strstr (json, "\"graphs_total\":0"));
  g_assert_null (strstr (json, "\"state\":\"sealed\""));

  remove_tree (root);
}

/* The other half of the closed-graph surface: a mutation the barrier refuses.
 * The durable append lands, then the post-commit refresh is refused by
 * admission -- not by a replay failure -- and the two must not be rendered
 * alike.  Driven at the handle entry point, which is where the classification
 * lives; the HTTP route in front of it gates a durably sealed graph earlier,
 * so a test there would assert against a 409 and prove nothing about this. */
static void
test_mutation_refused_by_a_barrier_is_not_degraded (void)
{
  TEST ("a mutation the seal barrier refuses is not committed-degraded");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-barrier-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==,
        WYRELOG_E_OK);
    create_graph_with_schema (policy, root, "tenant-a", "orders");
    append_order_batches (policy, root, "tenant-a", "orders");
  }

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);

  wyl_policy_store_t *policy = wyl_handle_get_policy_store (handle);

  /* Exercise the runtime barrier independently of durable policy mutation.
   * This is the supported test seam for the post-commit refresh refusal and
   * avoids asking a live providerless policy store to perform an out-of-band
   * seal, which is now correctly rejected with WYRELOG_E_BUSY. */
  g_assert_cmpint (wyl_handle_set_fact_graph_admission_for_test (handle,
      "tenant-a", "orders", FALSE), ==, WYRELOG_E_OK);

  gboolean inserted = FALSE;
  wyl_fact_mutation_outcome_t outcome = { 0 };
  g_assert_cmpint (commit_one_mutation_op (handle, policy, "tenant-a",
      "orders", "batch-barrier", "key-barrier", WYL_FACT_STORE_OP_ASSERT,
      "order-c", WYL_FACT_STORE_BATCH_FAULT_NONE, NULL, &inserted, &outcome),
      ==, WYRELOG_E_OK);

  /* The append really committed.  Without this the assertions below cannot
   * tell a barrier refusal from a precommit failure, which also carries no
   * durable reconcile. */
  g_assert_true (inserted);
  g_assert_true (outcome.delta.inserted);
  g_assert_cmpint (outcome.delta.committed_row_delta, ==, 1);

  g_assert_cmpint (outcome.mutation_class, ==,
      WYL_FACT_MUTATION_COMMITTED_BARRIER);
  /* The engine lacks the batch, so a reconcile is genuinely owed -- but the
   * durable state is intact and asking an operator to repair it is wrong. */
  g_assert_true (outcome.needs_runtime_reconcile);
  g_assert_false (outcome.needs_durable_reconcile);
  /* No replay failed, so naming a degradation reason would invent one. */
  g_assert_cmpint (outcome.degraded_class, ==, WYL_FACT_GRAPH_REPLAY_NONE);

  g_assert_cmpint (wyl_handle_set_fact_graph_admission_for_test (handle,
      "tenant-a", "orders", TRUE), ==, WYRELOG_E_OK);
}

static void
test_commit_fact_mutation_reports_committed_degraded (void)
{
  TEST ("a commit whose rebuild fails is committed-but-degraded");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-degraded-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);

  const wyl_policy_fact_relation_schema_column_t v2_columns[] = {
    {"order_id", "symbol", FALSE, TRUE},
    {"amount", "int64", FALSE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t schema_v2 = make_schema ("tenant-a",
          "orders", v2_columns, G_N_ELEMENTS (v2_columns));
  schema_v2.schema_version = 2;
  schema_v2.relation_visible = FALSE;

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
    create_graph_with_schema (policy, root, "tenant-a", "orders");
    create_graph_with_schema (policy, root, "tenant-a", "inventory");
    append_order_batches (policy, root, "tenant-a", "orders");
    append_order_batches (policy, root, "tenant-a", "inventory");
  }

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);
  wyl_policy_store_t *policy = wyl_handle_get_policy_store (handle);

  const GraphGenerations before = capture_generations (handle, "tenant-a",
          "orders");
  const GraphGenerations sibling_before = capture_generations (handle,
          "tenant-a", "inventory");

  /* Poison the rebuild without touching the store file. */
  g_assert_cmpint (wyl_policy_store_register_fact_relation_schema (policy,
      &schema_v2), ==, WYRELOG_E_OK);

  gboolean inserted = FALSE;
  wyl_fact_mutation_outcome_t outcome;
  wyl_fact_mutation_outcome_init (&outcome);
  g_assert_cmpint (commit_one_mutation_op (handle, policy, "tenant-a",
      "orders", "degraded-1", "degraded-key-1", WYL_FACT_STORE_OP_ASSERT,
      "order-d", WYL_FACT_STORE_BATCH_FAULT_NONE, &schema_v2, &inserted,
      &outcome), ==, WYRELOG_E_OK);

  /* Durable, and reported as such -- never as a commit failure. */
  g_assert_true (inserted);
  g_assert_cmpint (outcome.mutation_class, ==,
      WYL_FACT_MUTATION_COMMITTED_DEGRADED);
  g_assert_true (outcome.delta.inserted);
  g_assert_cmpint (outcome.delta.committed_row_delta, ==, 1);
  g_assert_true (outcome.needs_runtime_reconcile);
  g_assert_true (outcome.needs_durable_reconcile);
  /* The EXACT class, not merely non-NONE.  Without the registered v2 schema
   * the rebuild still fails, but for a different reason: the fallback still
   * enumerates version 2 from fact_batches, finds no schema columns for it,
   * and that WYRELOG_E_NOT_FOUND classifies as store_unavailable.  Asserting
   * only non-NONE would pass on that accident and stop testing the lever.
   * SCHEMA_MISMATCH is the mapping of WYRELOG_E_POLICY, so it narrows the
   * failure to this class rather than uniquely pinning the duplicate .decl. */
  g_assert_cmpint (outcome.degraded_class, ==,
      WYL_FACT_GRAPH_REPLAY_SCHEMA_MISMATCH);

  /* The prior complete generation stays queryable and is NOT superseded: a
   * failed build consumes an operation but publishes no engine. */
  const GraphGenerations after = capture_generations (handle, "tenant-a",
          "orders");
  g_assert_cmpuint (after.engine_generation, ==, before.engine_generation);
  /* Exactly one operation: the entry point refreshes once.  A loose '>' here
   * would pass a regression that refreshed twice. */
  g_assert_cmpuint (after.operation_generation, ==,
      before.operation_generation + 1);
  g_assert_true (outcome.engine_queryable);

  /* A degraded mutation still moves no other graph. */
  assert_generations_unchanged (handle, "tenant-a", "inventory",
      &sibling_before);

  g_clear_object (&handle);
  remove_tree (root);
}

/* Issue #546 required test: committed-but-degraded RECOVERY.  The degraded
 * case above stops at READY_STALE; this drives the whole transition, degraded
 * back to READY, and pins which counter moves on each leg.  Recovery is a
 * refresh-layer property, so it is driven at that layer; the degraded OUTCOME
 * mapping is proven through the mutation entry point separately. */
static void
test_handle_refresh_fact_graph_recovers_from_degraded (void)
{
  TEST ("a degraded graph returns to READY once its store is sound again");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-recover-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);
  g_autofree gchar *storage_path = NULL;

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
    create_graph_with_schema (policy, root, "tenant-a", "orders");
    append_order_batches (policy, root, "tenant-a", "orders");
    storage_path = lookup_graph_storage_path (policy, "tenant-a", "orders");
    g_assert_nonnull (storage_path);
  }

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);

  const GraphGenerations sound = capture_generations (handle, "tenant-a",
          "orders");
  g_assert_cmpint (sound.state, ==, WYL_FACT_GRAPH_RUNTIME_READY);

  FullGraphInfoProbe target = { "tenant-a", "orders", { 0 }, FALSE };
  g_assert_cmpint (wyl_policy_store_foreach_fact_graph
        (wyl_handle_get_policy_store (handle), "tenant-a",
      capture_full_graph_info_cb, &target), ==, WYRELOG_E_OK);
  g_assert_true (target.found);

  /* Set the store aside, then break it. */
  g_autofree gchar *fact_path = g_build_filename (storage_path, "facts.duckdb",
          NULL);
  g_autofree gchar *saved = NULL;
  gsize saved_len = 0;
  g_assert_true (g_file_get_contents (fact_path, &saved, &saved_len, NULL));
  g_assert_true (g_file_set_contents (fact_path, "not a database", -1, NULL));
  g_assert_true (wyl_test_secure_regular_file (fact_path, &error));
  g_assert_no_error (error);

  WylFactGraphRuntimeStatus degraded = { 0 };
  g_assert_cmpint (wyl_handle_refresh_fact_graph (handle, &target.info,
      &degraded), !=, WYRELOG_E_OK);
  g_assert_cmpint (degraded.state, ==, WYL_FACT_GRAPH_RUNTIME_READY_STALE);
  g_assert_true (degraded.queryable);
  wyl_fact_graph_runtime_status_clear (&degraded);

  /* The failed build consumed an operation but published no engine, so the
   * prior generation is still the one being served. */
  const GraphGenerations stale = capture_generations (handle, "tenant-a",
          "orders");
  g_assert_cmpuint (stale.engine_generation, ==, sound.engine_generation);
  g_assert_cmpuint (stale.operation_generation, ==,
      sound.operation_generation + 1);
  g_assert_true (stale.queryable);
  assert_handle_replayed_order_b_only (handle, "tenant-a", "orders");

  /* Put the store back and reconcile. */
  g_assert_true (g_file_set_contents (fact_path, saved, (gssize) saved_len,
      NULL));
  g_assert_true (wyl_test_secure_regular_file (fact_path, &error));
  g_assert_no_error (error);

  WylFactGraphRuntimeStatus recovered = { 0 };
  g_assert_cmpint (wyl_handle_refresh_fact_graph (handle, &target.info,
      &recovered), ==, WYRELOG_E_OK);
  g_assert_cmpint (recovered.state, ==, WYL_FACT_GRAPH_RUNTIME_READY);
  g_assert_true (recovered.queryable);
  g_assert_cmpint (recovered.last_replay_class, ==,
      WYL_FACT_GRAPH_REPLAY_NONE);
  wyl_fact_graph_runtime_status_clear (&recovered);
  clear_full_graph_info (&target.info);

  /* Only the successful build published: exactly one engine generation over
   * the pre-corruption value, despite two refresh attempts. */
  const GraphGenerations back = capture_generations (handle, "tenant-a",
          "orders");
  g_assert_cmpint (back.state, ==, WYL_FACT_GRAPH_RUNTIME_READY);
  g_assert_cmpuint (back.engine_generation, ==, sound.engine_generation + 1);
  assert_handle_replayed_order_b_only (handle, "tenant-a", "orders");

  g_clear_object (&handle);
  remove_tree (root);
}

/* Issue #546: when the post-commit engine rebuild fails, the single-graph
 * refresh reports failure while the prior complete generation stays queryable
 * (READY_STALE) -- the daemon maps this to a committed-but-degraded 200. */
static void
test_handle_refresh_fact_graph_reports_degraded (void)
{
  TEST ("single-graph refresh degrades to READY_STALE on a failed rebuild");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-refresh-deg-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);
  g_autofree gchar *storage_path = NULL;

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
    create_graph_with_schema (policy, root, "tenant-a", "orders");
    append_order_batches (policy, root, "tenant-a", "orders");
    storage_path = lookup_graph_storage_path (policy, "tenant-a", "orders");
    g_assert_nonnull (storage_path);
  }

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);

  /* Startup replay makes the graph READY with a complete engine. */
  FactStatusProbe before = { 0 };
  g_assert_cmpint (wyl_handle_foreach_fact_graph_status (handle,
      fact_status_cb, &before), ==, WYRELOG_E_OK);
  g_assert_cmpuint (before.ready, ==, 1);

  /* Capture the graph's authority info, then corrupt its fact store so the
   * next engine rebuild fails after the already-committed data. */
  FullGraphInfoProbe target = { "tenant-a", "orders", { 0 }, FALSE };
  g_assert_cmpint (wyl_policy_store_foreach_fact_graph
        (wyl_handle_get_policy_store (handle), "tenant-a",
      capture_full_graph_info_cb, &target), ==, WYRELOG_E_OK);
  g_assert_true (target.found);

  g_autofree gchar *fact_path = g_build_filename (storage_path, "facts.duckdb",
          NULL);
  g_assert_true (g_file_set_contents (fact_path, "not a database", -1, NULL));
  g_assert_true (wyl_test_secure_regular_file (fact_path, &error));
  g_assert_no_error (error);

  WylFactGraphRuntimeStatus status;
  wyrelog_error_t rc = wyl_handle_refresh_fact_graph (handle, &target.info,
          &status);
  g_assert_cmpint (rc, !=, WYRELOG_E_OK);
  g_assert_cmpint (status.state, ==, WYL_FACT_GRAPH_RUNTIME_READY_STALE);
  g_assert_true (status.queryable);
  wyl_fact_graph_runtime_status_clear (&status);
  clear_full_graph_info (&target.info);

  g_clear_object (&handle);
  remove_tree (root);
}

typedef struct
{
  WylHandle *handle;
  const wyl_policy_fact_graph_info_t *info;
  const gchar *observed;
  guint iterations;
  volatile gint failures;
} RefreshRaceCtx;

static gpointer
refresh_race_writer (gpointer data)
{
  RefreshRaceCtx *ctx = data;
  for (guint i = 0; i < ctx->iterations; i++) {
    WylFactGraphRuntimeStatus status;
    wyrelog_error_t rc = wyl_handle_refresh_fact_graph (ctx->handle, ctx->info,
            &status);
    if (rc != WYRELOG_E_OK)
      g_atomic_int_inc (&ctx->failures);
    wyl_fact_graph_runtime_status_clear (&status);
  }
  return NULL;
}

static gpointer
refresh_race_reader (gpointer data)
{
  RefreshRaceCtx *ctx = data;
  for (guint i = 0; i < ctx->iterations; i++) {
    SnapshotProbe probe = { ctx->observed, 0, FALSE };
    wyrelog_error_t rc = wyl_handle_snapshot_fact_graph_relation (ctx->handle,
            "tenant-a", "orders", ctx->observed, handle_snapshot_cb, &probe);
    /* A concurrent reader must always observe a COMPLETE generation: the row
     * is already durable and every refresh rebuilds the same single row, so a
     * failed snapshot or a torn read (count != 1) would be a race. */
    if (rc != WYRELOG_E_OK || probe.count != 1)
      g_atomic_int_inc (&ctx->failures);
  }
  return NULL;
}

typedef struct
{
  WylHandle *handle;
  const gchar *relation;
  GMutex mutex;
  GCond changed;
  gboolean started;
  gboolean callback_entered;
  gboolean release_callback;
  gboolean block_callback;
  guint callback_count;
  SnapshotProbe probe;
  const gchar *nested_graph_id;
  SnapshotProbe nested_probe;
  wyrelog_error_t nested_result;
  wyrelog_error_t result;
} TenantSnapshotRequest;

static void
tenant_nested_snapshot_cb (WylEngine *engine, const gchar *relation,
    const gint64 *row, guint ncols, gpointer user_data)
{
  (void) engine;
  snapshot_cb (relation, row, ncols, user_data);
}

static void
tenant_snapshot_request_cb (WylEngine *engine, const gchar *relation,
    const gint64 *row, guint ncols, gpointer user_data)
{
  TenantSnapshotRequest *request = user_data;
  (void) engine;
  request->callback_count++;
  if (request->block_callback) {
    g_mutex_lock (&request->mutex);
    request->callback_entered = TRUE;
    g_cond_broadcast (&request->changed);
    while (!request->release_callback)
      g_cond_wait (&request->changed, &request->mutex);
    g_mutex_unlock (&request->mutex);
  }
  if (request->nested_graph_id != NULL)
    request->nested_result = wyl_handle_snapshot_fact_graph_relation
          (request->handle, "tenant-a", request->nested_graph_id,
            request->relation, tenant_nested_snapshot_cb,
            &request->nested_probe);
  snapshot_cb (relation, row, ncols, &request->probe);
}

static gpointer
tenant_snapshot_request_run (gpointer data)
{
  TenantSnapshotRequest *request = data;
  g_mutex_lock (&request->mutex);
  request->started = TRUE;
  g_cond_broadcast (&request->changed);
  g_mutex_unlock (&request->mutex);
  request->result = wyl_handle_snapshot_fact_graph_relation (request->handle,
          "tenant-a", "orders", request->relation, tenant_snapshot_request_cb,
          request);
  return NULL;
}

static gpointer
tenant_admission_writer_run (gpointer data)
{
  TenantSnapshotRequest *request = data;
  request->result = wyl_handle_close_fact_tenant_admission_for_test
        (request->handle, "tenant-a");
  return NULL;
}

static void
wait_for_tenant_snapshot_flag (TenantSnapshotRequest *request,
    gboolean callback_entered)
{
  gint64 deadline = g_get_monotonic_time () + 5 * G_TIME_SPAN_SECOND;
  g_mutex_lock (&request->mutex);
  while (!(callback_entered ? request->callback_entered : request->started)) {
    if (!g_cond_wait_until (&request->changed, &request->mutex, deadline))
      break;
  }
  g_assert_true (callback_entered ? request->callback_entered : request->started);
  g_mutex_unlock (&request->mutex);
}

static void
wait_for_tenant_admission_waiters (WylHandle *handle, guint minimum_waiters)
{
  gint64 deadline = g_get_monotonic_time () + 5 * G_TIME_SPAN_SECOND;
  for (;;) {
    WylFactTenantAdmissionState state = WYL_FACT_TENANT_ADMISSION_OPEN;
    guint readers = 0;
    guint waiters = 0;
    g_assert_cmpint (wyl_handle_get_fact_tenant_admission_for_test (handle,
        "tenant-a", &state, &readers, &waiters), ==, WYRELOG_E_OK);
    if (waiters >= minimum_waiters)
      return;
    g_assert_cmpint (g_get_monotonic_time (), <, deadline);
    g_usleep (1000);
  }
}

static void
test_tenant_admission_holds_query_snapshot_until_callback_returns (void)
{
  TEST ("tenant admission drains a complete graph snapshot callback");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-tenant-query-lease-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
    create_graph_with_schema (policy, root, "tenant-a", "orders");
    append_order_batches (policy, root, "tenant-a", "orders");
    create_graph_with_schema (policy, root, "tenant-a", "inventory");
    append_order_batches (policy, root, "tenant-a", "inventory");
  }

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);
  g_autofree gchar *relation = wyl_fact_replay_wirelog_relation_name
        ("shop.ns", "orders-rel");
  g_autofree gchar *observed = g_strdup_printf ("%s_observed", relation);

  TenantSnapshotRequest admitted = {
    .handle = handle,
    .relation = observed,
    .block_callback = TRUE,
    .probe = { observed, 0, FALSE },
    .nested_graph_id = "inventory",
    .nested_probe = { observed, 0, FALSE },
  };
  g_mutex_init (&admitted.mutex);
  g_cond_init (&admitted.changed);
  GThread *query = g_thread_new ("tenant-query", tenant_snapshot_request_run,
          &admitted);
  wait_for_tenant_snapshot_flag (&admitted, TRUE);

  /* Keep the graph runtime OPEN and queryable so the tenant lease is the only
   * thing this lifecycle writer can be waiting on. */
  WylFactGraphRuntimeStatus graph_status = { 0 };
  g_assert_cmpint (wyl_handle_get_fact_graph_runtime_status (handle,
      "tenant-a", "orders", &graph_status), ==, WYRELOG_E_OK);
  g_assert_true (graph_status.queryable);
  g_assert_cmpint (graph_status.admission, ==, WYL_FACT_GRAPH_ADMISSION_OPEN);
  wyl_fact_graph_runtime_status_clear (&graph_status);

  TenantSnapshotRequest writer = { .handle = handle };
  g_mutex_init (&writer.mutex);
  g_cond_init (&writer.changed);
  GThread *seal = g_thread_new ("tenant-writer", tenant_admission_writer_run,
          &writer);
  wait_for_tenant_admission_waiters (handle, 1);
  WylFactTenantAdmissionState tenant_state = WYL_FACT_TENANT_ADMISSION_OPEN;
  guint readers = 0;
  guint waiters = 0;
  g_assert_cmpint (wyl_handle_get_fact_tenant_admission_for_test (handle,
      "tenant-a", &tenant_state, &readers, &waiters), ==, WYRELOG_E_OK);
  g_assert_cmpint (tenant_state, ==, WYL_FACT_TENANT_ADMISSION_OPEN);
  g_assert_cmpuint (readers, ==, 1);

  /* Writer preference queues this later query behind the lifecycle writer. */
  TenantSnapshotRequest queued = {
    .handle = handle,
    .relation = observed,
    .probe = { observed, 0, FALSE },
  };
  g_mutex_init (&queued.mutex);
  g_cond_init (&queued.changed);
  GThread *later_query = g_thread_new ("tenant-query-later",
          tenant_snapshot_request_run, &queued);
  wait_for_tenant_snapshot_flag (&queued, FALSE);
  wait_for_tenant_admission_waiters (handle, 2);

  g_mutex_lock (&admitted.mutex);
  admitted.release_callback = TRUE;
  g_cond_broadcast (&admitted.changed);
  g_mutex_unlock (&admitted.mutex);

  g_thread_join (query);
  g_thread_join (seal);
  g_thread_join (later_query);
  g_assert_cmpint (admitted.result, ==, WYRELOG_E_OK);
  g_assert_cmpuint (admitted.callback_count, ==, 1);
  g_assert_cmpuint (admitted.probe.count, ==, 1);
  g_assert_cmpint (admitted.nested_result, ==, WYRELOG_E_OK);
  g_assert_cmpuint (admitted.nested_probe.count, ==, 1);
  g_assert_cmpint (writer.result, ==, WYRELOG_E_OK);
  g_assert_cmpint (queued.result, ==, WYRELOG_E_BUSY);
  g_assert_cmpuint (queued.callback_count, ==, 0);

  tenant_state = WYL_FACT_TENANT_ADMISSION_OPEN;
  readers = 0;
  waiters = 0;
  g_assert_cmpint (wyl_handle_get_fact_tenant_admission_for_test (handle,
      "tenant-a", &tenant_state, &readers, &waiters), ==, WYRELOG_E_OK);
  g_assert_cmpint (tenant_state, ==, WYL_FACT_TENANT_ADMISSION_CLOSED);
  g_assert_cmpuint (readers, ==, 0);
  g_assert_cmpuint (waiters, ==, 0);

  g_cond_clear (&queued.changed);
  g_mutex_clear (&queued.mutex);
  g_cond_clear (&writer.changed);
  g_mutex_clear (&writer.mutex);
  g_cond_clear (&admitted.changed);
  g_mutex_clear (&admitted.mutex);
  g_clear_object (&handle);
  remove_tree (root);
}

/* Commit one batch on order-x through the handle, as the daemon route does.
 * |n_retract| of |amounts| are retracted first and the rest asserted; with
 * op ASSERT every amount is asserted. */
static wyrelog_error_t
commit_order_x (WylHandle *handle, wyl_policy_store_t *policy,
    const wyl_policy_fact_graph_info_t *info, const gchar *batch_id,
    wyl_fact_store_op_t op, const gint64 *amounts, gsize n_amounts,
    gsize n_retract)
{
  g_autofree gchar *storage_path = lookup_graph_storage_path (policy,
          "tenant-a", "orders");
  g_assert_nonnull (storage_path);
  g_autofree gchar *fact_path = g_build_filename (storage_path,
          "facts.duckdb", NULL);
  g_autoptr (wyl_fact_store_t) store = NULL;
  wyrelog_error_t rc = wyl_fact_store_open (fact_path, &store);
  if (rc != WYRELOG_E_OK)
    return rc;
  const wyl_policy_fact_relation_schema_column_t columns[] = {
    {"order_id", "symbol", FALSE, TRUE},
    {"amount", "int64", FALSE, TRUE},
    {"expedited", "bool", FALSE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t schema = make_schema ("tenant-a",
          "orders", columns, G_N_ELEMENTS (columns));
  wyl_fact_value_t values[2][3];
  wyl_fact_row_t rows[2];
  g_assert_cmpuint (n_amounts, <=, G_N_ELEMENTS (rows));
  for (gsize i = 0; i < n_amounts; i++) {
    values[i][0] = (wyl_fact_value_t) {
      .type = WYL_FACT_VALUE_SYMBOL,.as.text = "order-x"
    };
    values[i][1] = (wyl_fact_value_t) {
      .type = WYL_FACT_VALUE_INT64,.as.int64_value = amounts[i]
    };
    values[i][2] = (wyl_fact_value_t) {
      .type = WYL_FACT_VALUE_BOOL,.as.bool_value = TRUE
    };
    rows[i] = (wyl_fact_row_t) {
      values[i], 3
    };
  }
  const wyl_fact_store_batch_t batch = {
    .batch_id = batch_id,
    .tenant_id = "tenant-a",
    .graph_id = "orders",
    .namespace_id = "shop.ns",
    .relation_name = "orders-rel",
    .schema_version = 1,
    .source = "test",
    .idempotency_key = batch_id,
    .op = op,
    .rows = rows,
    .n_rows = n_amounts,
    .n_retract_rows = n_retract,
  };
  gboolean inserted = FALSE;
  wyl_fact_mutation_outcome_t outcome;
  wyl_fact_mutation_outcome_init (&outcome);
  rc = wyl_handle_commit_fact_mutation (handle, &store, &schema, &batch, info,
          NULL, &inserted, &outcome);
  if (rc == WYRELOG_E_OK
      && (!inserted || outcome.mutation_class
      != WYL_FACT_MUTATION_COMMITTED_READY))
    rc = WYRELOG_E_INTERNAL;
  return rc;
}

/* Which of order-x's two amounts a snapshot shows: bit 0 for amount 1, bit 1
 * for amount 2.  Exactly one bit is a whole state; none or both is a torn
 * one. */
typedef struct
{
  guint amounts;
  guint rows;
} OrderXProbe;

static void
order_x_probe_cb (WylEngine *engine, const gchar *relation,
    const gint64 *row, guint ncols, gpointer user_data)
{
  OrderXProbe *probe = user_data;
  (void) engine;
  (void) relation;
  probe->rows++;
  if (ncols < 2)
    return;
  if (row[1] == 1)
    probe->amounts |= 1u;
  else if (row[1] == 2)
    probe->amounts |= 2u;
}

typedef struct
{
  WylHandle *handle;
  wyl_policy_store_t *policy;
  const wyl_policy_fact_graph_info_t *info;
  const gchar *observed;
  guint updates;
  volatile gint done;
  volatile gint writer_failures;
  volatile gint snapshot_failures;
  volatile gint torn;
  volatile gint observations;
} UpdateRaceCtx;

/* Flip order-x between amount 1 and amount 2, one update per flip. */
static gpointer
update_race_writer (gpointer data)
{
  UpdateRaceCtx *ctx = data;
  for (guint i = 0; i < ctx->updates; i++) {
    const gint64 from = i % 2 == 0 ? 1 : 2;
    const gint64 amounts[2] = { from, 3 - from };
    g_autofree gchar *batch_id = g_strdup_printf ("flip-%u", i);
    if (commit_order_x (ctx->handle, ctx->policy, ctx->info, batch_id,
        WYL_FACT_STORE_OP_UPDATE, amounts, 2, 1) != WYRELOG_E_OK)
      g_atomic_int_inc (&ctx->writer_failures);
  }
  g_atomic_int_set (&ctx->done, 1);
  return NULL;
}

static gpointer
update_race_reader (gpointer data)
{
  UpdateRaceCtx *ctx = data;
  while (!g_atomic_int_get (&ctx->done)) {
    OrderXProbe probe = { 0, 0 };
    if (wyl_handle_snapshot_fact_graph_relation (ctx->handle, "tenant-a",
        "orders", ctx->observed, order_x_probe_cb, &probe) != WYRELOG_E_OK) {
      g_atomic_int_inc (&ctx->snapshot_failures);
      continue;
    }
    g_atomic_int_inc (&ctx->observations);
    /* order-b plus exactly one order-x. */
    if ((probe.amounts != 1u && probe.amounts != 2u) || probe.rows != 2)
      g_atomic_int_inc (&ctx->torn);
  }
  return NULL;
}

/* #1344: an update is atomic to readers.  A query concurrent with updates
 * sees order-x at its old amount or its new one, never neither (the retract
 * without the assert) and never both (the reverse), and afterwards sees only
 * the last update's result.
 *
 * Readers query the engine generation each commit's refresh publishes.  The
 * gap the issue describes is between two commits, each refreshed on its own,
 * which is what a retract followed by an append is: writing the flips that
 * way makes this test fail.
 *
 * There is deliberately no extra refresher thread.  wyl_handle_refresh_fact_
 * graph called outside the daemon's write serialization contends with the
 * writer for the store file, and each side then refuses the other at random
 * -- measured on both sides -- which tests the harness, not the update. */
static void
test_commit_fact_mutation_update_is_atomic_to_readers (void)
{
  TEST ("an update is atomic to concurrent readers");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-update-race-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);
  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
    create_graph_with_schema (policy, root, "tenant-a", "orders");
    append_order_batches (policy, root, "tenant-a", "orders");
  }
  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);
  wyl_policy_store_t *policy = wyl_handle_get_policy_store (handle);
  FullGraphInfoProbe target = { "tenant-a", "orders", { 0 }, FALSE };
  g_assert_cmpint (wyl_policy_store_foreach_fact_graph (policy, "tenant-a",
      capture_full_graph_info_cb, &target), ==, WYRELOG_E_OK);
  g_assert_true (target.found);
  g_autofree gchar *relation = wyl_fact_replay_wirelog_relation_name
        ("shop.ns", "orders-rel");
  g_autofree gchar *observed = g_strdup_printf ("%s_observed", relation);

  const gint64 start[1] = { 1 };
  g_assert_cmpint (commit_order_x (handle, policy, &target.info, "seed-x",
      WYL_FACT_STORE_OP_ASSERT, start, 1, 0), ==, WYRELOG_E_OK);

  UpdateRaceCtx ctx = {
    .handle = handle,
    .policy = policy,
    .info = &target.info,
    .observed = observed,
    .updates = 40,
  };
  GThread *reader_a = g_thread_new ("update-reader-a", update_race_reader,
          &ctx);
  GThread *reader_b = g_thread_new ("update-reader-b", update_race_reader,
          &ctx);
  GThread *writer = g_thread_new ("update-writer", update_race_writer, &ctx);
  g_thread_join (writer);
  g_thread_join (reader_a);
  g_thread_join (reader_b);

  g_assert_cmpint (g_atomic_int_get (&ctx.writer_failures), ==, 0);
  g_assert_cmpint (g_atomic_int_get (&ctx.snapshot_failures), ==, 0);
  /* The readers really ran alongside the writer; zero torn reads out of zero
   * reads would prove nothing. */
  g_assert_cmpint (g_atomic_int_get (&ctx.observations), >, 0);
  g_assert_cmpint (g_atomic_int_get (&ctx.torn), ==, 0);

  /* 40 flips from amount 1 end at amount 1, and only there. */
  OrderXProbe last = { 0, 0 };
  g_assert_cmpint (wyl_handle_snapshot_fact_graph_relation (handle, "tenant-a",
      "orders", observed, order_x_probe_cb, &last), ==, WYRELOG_E_OK);
  g_assert_cmpuint (last.amounts, ==, 1u);
  g_assert_cmpuint (last.rows, ==, 2);

  clear_full_graph_info (&target.info);
  g_clear_object (&handle);
  remove_tree (root);
}

/* #1393 fixture: a graph with two relations in one namespace, orders-rel
 * (order_id, amount, expedited) and ship-rel (order_id, stage). */
static wyl_policy_fact_relation_schema_options_t
make_ship_schema (const gchar *tenant_id, const gchar *graph_id,
    const wyl_policy_fact_relation_schema_column_t *columns, gsize n_columns)
{
  wyl_policy_fact_relation_schema_options_t schema = make_schema (tenant_id,
          graph_id, columns, n_columns);
  schema.relation_name = "ship-rel";
  return schema;
}

static void
create_graph_with_two_relations (wyl_policy_store_t *store, const gchar *root,
    const gchar *tenant_id, const gchar *graph_id)
{
  gboolean created = FALSE;
  register_test_human (store, "tenant-owner");
  g_assert_cmpint (wyl_policy_store_create_tenant (store, tenant_id,
      "tenant-owner", &created), ==, WYRELOG_E_OK);

  const wyl_policy_fact_graph_column_t order_columns[] = {
    {"order_id", "symbol"},
    {"amount", "int64"},
    {"expedited", "bool"},
  };
  const wyl_policy_fact_graph_column_t ship_columns[] = {
    {"order_id", "symbol"},
    {"stage", "int64"},
  };
  const wyl_policy_fact_graph_relation_t graph_relations[] = {
    {"orders-rel", order_columns, G_N_ELEMENTS (order_columns)},
    {"ship-rel", ship_columns, G_N_ELEMENTS (ship_columns)},
  };
  const wyl_policy_fact_graph_create_options_t graph_opts = {
    .tenant_id = tenant_id,
    .graph_id = graph_id,
    .fact_root = root,
    .schema_version = 1,
    .owner_scope = tenant_id,
    .relations = graph_relations,
    .n_relations = G_N_ELEMENTS (graph_relations),
  };
  g_assert_cmpint (wyl_policy_store_create_fact_graph (store, &graph_opts,
      NULL), ==, WYRELOG_E_OK);

  const wyl_policy_fact_relation_schema_column_t order_schema_columns[] = {
    {"order_id", "symbol", FALSE, TRUE},
    {"amount", "int64", FALSE, TRUE},
    {"expedited", "bool", FALSE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t order_schema = make_schema
        (tenant_id, graph_id, order_schema_columns,
          G_N_ELEMENTS (order_schema_columns));
  g_assert_cmpint (wyl_policy_store_register_fact_relation_schema (store,
      &order_schema), ==, WYRELOG_E_OK);
  const wyl_policy_fact_relation_schema_column_t ship_schema_columns[] = {
    {"order_id", "symbol", FALSE, TRUE},
    {"stage", "int64", FALSE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t ship_schema = make_ship_schema
        (tenant_id, graph_id, ship_schema_columns,
          G_N_ELEMENTS (ship_schema_columns));
  g_assert_cmpint (wyl_policy_store_register_fact_relation_schema (store,
      &ship_schema), ==, WYRELOG_E_OK);
}

/* Seed order-x at amount 1 in orders-rel and at stage 1 in ship-rel through
 * the store, before the handle opens. */
static void
seed_order_x_in_both_relations (wyl_policy_store_t *policy,
    const gchar *tenant_id, const gchar *graph_id)
{
  g_autofree gchar *storage_path = lookup_graph_storage_path (policy,
          tenant_id, graph_id);
  g_assert_nonnull (storage_path);
  g_autofree gchar *fact_path = g_build_filename (storage_path,
          "facts.duckdb", NULL);
  g_autoptr (wyl_fact_store_t) store = NULL;
  g_assert_cmpint (wyl_fact_store_open (fact_path, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_store_create_schema (store), ==, WYRELOG_E_OK);

  const wyl_policy_fact_relation_schema_column_t order_columns[] = {
    {"order_id", "symbol", FALSE, TRUE},
    {"amount", "int64", FALSE, TRUE},
    {"expedited", "bool", FALSE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t order_schema = make_schema
        (tenant_id, graph_id, order_columns, G_N_ELEMENTS (order_columns));
  wyl_fact_value_t order_values[] = {
    {.type = WYL_FACT_VALUE_SYMBOL,.as.text = "order-x"},
    {.type = WYL_FACT_VALUE_INT64,.as.int64_value = 1},
    {.type = WYL_FACT_VALUE_BOOL,.as.bool_value = TRUE},
  };
  wyl_fact_row_t order_rows[] = { {order_values, 3} };
  const wyl_fact_store_batch_t order_batch = {
    .batch_id = "seed-orders",
    .tenant_id = tenant_id,
    .graph_id = graph_id,
    .namespace_id = "shop.ns",
    .relation_name = "orders-rel",
    .schema_version = 1,
    .source = "test",
    .idempotency_key = "seed-orders",
    .op = WYL_FACT_STORE_OP_ASSERT,
    .rows = order_rows,
    .n_rows = G_N_ELEMENTS (order_rows),
  };
  gboolean inserted = FALSE;
  g_assert_cmpint (wyl_fact_store_append_batch (store, &order_schema,
      &order_batch, &inserted), ==, WYRELOG_E_OK);
  g_assert_true (inserted);

  const wyl_policy_fact_relation_schema_column_t ship_columns[] = {
    {"order_id", "symbol", FALSE, TRUE},
    {"stage", "int64", FALSE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t ship_schema = make_ship_schema
        (tenant_id, graph_id, ship_columns, G_N_ELEMENTS (ship_columns));
  wyl_fact_value_t ship_values[] = {
    {.type = WYL_FACT_VALUE_SYMBOL,.as.text = "order-x"},
    {.type = WYL_FACT_VALUE_INT64,.as.int64_value = 1},
  };
  wyl_fact_row_t ship_rows[] = { {ship_values, 2} };
  const wyl_fact_store_batch_t ship_batch = {
    .batch_id = "seed-ship",
    .tenant_id = tenant_id,
    .graph_id = graph_id,
    .namespace_id = "shop.ns",
    .relation_name = "ship-rel",
    .schema_version = 1,
    .source = "test",
    .idempotency_key = "seed-ship",
    .op = WYL_FACT_STORE_OP_ASSERT,
    .rows = ship_rows,
    .n_rows = G_N_ELEMENTS (ship_rows),
  };
  g_assert_cmpint (wyl_fact_store_append_batch (store, &ship_schema,
      &ship_batch, &inserted), ==, WYRELOG_E_OK);
  g_assert_true (inserted);
  /* The secure fact root admits only a store file it owns outright, so a
   * store seeded outside the daemon is given the daemon's mode. */
  g_clear_pointer (&store, wyl_fact_store_close);
  g_autoptr (GError) error = NULL;
  g_assert_true (wyl_test_secure_regular_file (fact_path, &error));
  g_assert_no_error (error);
}

/* Move order-x from |from| to |to| in both relations in one graph-wide
 * update through the handle, as the daemon route does: amount in orders-rel
 * and stage in ship-rel, each retracting the old value and asserting the
 * new one. */
static wyrelog_error_t
commit_graph_flip (WylHandle *handle, wyl_policy_store_t *policy,
    const wyl_policy_fact_graph_info_t *info, const gchar *update_id,
    gint64 from, gint64 to)
{
  g_autofree gchar *storage_path = lookup_graph_storage_path (policy,
          "tenant-a", "orders");
  g_assert_nonnull (storage_path);
  g_autofree gchar *fact_path = g_build_filename (storage_path,
          "facts.duckdb", NULL);
  g_autoptr (wyl_fact_store_t) store = NULL;
  wyrelog_error_t rc = wyl_fact_store_open (fact_path, &store);
  if (rc != WYRELOG_E_OK)
    return rc;
  const wyl_policy_fact_relation_schema_column_t order_columns[] = {
    {"order_id", "symbol", FALSE, TRUE},
    {"amount", "int64", FALSE, TRUE},
    {"expedited", "bool", FALSE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t order_schema = make_schema
        ("tenant-a", "orders", order_columns, G_N_ELEMENTS (order_columns));
  const wyl_policy_fact_relation_schema_column_t ship_columns[] = {
    {"order_id", "symbol", FALSE, TRUE},
    {"stage", "int64", FALSE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t ship_schema = make_ship_schema
        ("tenant-a", "orders", ship_columns, G_N_ELEMENTS (ship_columns));
  const gint64 amounts[2] = { from, to };
  wyl_fact_value_t order_values[2][3];
  wyl_fact_row_t order_rows[2];
  wyl_fact_value_t ship_values[2][2];
  wyl_fact_row_t ship_rows[2];
  for (gsize i = 0; i < 2; i++) {
    order_values[i][0] = (wyl_fact_value_t) {
      .type = WYL_FACT_VALUE_SYMBOL,.as.text = "order-x"
    };
    order_values[i][1] = (wyl_fact_value_t) {
      .type = WYL_FACT_VALUE_INT64,.as.int64_value = amounts[i]
    };
    order_values[i][2] = (wyl_fact_value_t) {
      .type = WYL_FACT_VALUE_BOOL,.as.bool_value = TRUE
    };
    order_rows[i] = (wyl_fact_row_t) {
      order_values[i], 3
    };
    ship_values[i][0] = (wyl_fact_value_t) {
      .type = WYL_FACT_VALUE_SYMBOL,.as.text = "order-x"
    };
    ship_values[i][1] = (wyl_fact_value_t) {
      .type = WYL_FACT_VALUE_INT64,.as.int64_value = amounts[i]
    };
    ship_rows[i] = (wyl_fact_row_t) {
      ship_values[i], 2
    };
  }
  g_autofree gchar *order_batch_id = g_strdup_printf ("%s#orders-rel",
          update_id);
  g_autofree gchar *ship_batch_id = g_strdup_printf ("%s#ship-rel",
          update_id);
  const wyl_fact_store_batch_t order_batch = {
    .batch_id = order_batch_id,
    .tenant_id = "tenant-a",
    .graph_id = "orders",
    .namespace_id = "shop.ns",
    .relation_name = "orders-rel",
    .schema_version = 1,
    .source = "test",
    .request_id = update_id,
    .idempotency_key = order_batch_id,
    .op = WYL_FACT_STORE_OP_UPDATE,
    .rows = order_rows,
    .n_rows = 2,
    .n_retract_rows = 1,
  };
  const wyl_fact_store_batch_t ship_batch = {
    .batch_id = ship_batch_id,
    .tenant_id = "tenant-a",
    .graph_id = "orders",
    .namespace_id = "shop.ns",
    .relation_name = "ship-rel",
    .schema_version = 1,
    .source = "test",
    .request_id = update_id,
    .idempotency_key = ship_batch_id,
    .op = WYL_FACT_STORE_OP_UPDATE,
    .rows = ship_rows,
    .n_rows = 2,
    .n_retract_rows = 1,
  };
  const wyl_fact_store_update_part_t parts[2] = {
    {&order_schema, &order_batch}, {&ship_schema, &ship_batch},
  };
  gboolean inserted = FALSE;
  wyl_fact_mutation_outcome_t outcome;
  wyl_fact_mutation_outcome_init (&outcome);
  rc = wyl_handle_commit_fact_graph_update (handle, &store, parts, 2, info,
          NULL, &inserted, &outcome);
  if (rc == WYRELOG_E_OK
      && (!inserted || outcome.mutation_class
      != WYL_FACT_MUTATION_COMMITTED_READY
      || outcome.delta.committed_row_delta != 4))
    rc = WYRELOG_E_INTERNAL;
  return rc;
}

/* What one snapshot of both relations shows for order-x: bit 0 for value 1
 * and bit 1 for value 2, in each relation, with the row count of each. */
typedef struct
{
  const gchar *orders_observed;
  const gchar *ship_observed;
  guint amounts;
  guint stages;
  guint order_rows;
  guint ship_rows;
  guint other_rows;
} GraphFlipProbe;

static void
graph_flip_probe_cb (WylEngine *engine, const gchar *relation,
    const gint64 *row, guint ncols, gpointer user_data)
{
  GraphFlipProbe *probe = user_data;
  (void) engine;
  guint *bits = NULL;
  if (g_strcmp0 (relation, probe->orders_observed) == 0) {
    probe->order_rows++;
    bits = &probe->amounts;
  } else if (g_strcmp0 (relation, probe->ship_observed) == 0) {
    probe->ship_rows++;
    bits = &probe->stages;
  } else {
    probe->other_rows++;
    return;
  }
  if (ncols < 2)
    return;
  if (row[1] == 1)
    *bits |= 1u;
  else if (row[1] == 2)
    *bits |= 2u;
}

typedef struct
{
  WylHandle *handle;
  wyl_policy_store_t *policy;
  const wyl_policy_fact_graph_info_t *info;
  const gchar *orders_observed;
  const gchar *ship_observed;
  guint updates;
  volatile gint done;
  volatile gint writer_failures;
  volatile gint snapshot_failures;
  volatile gint torn;
  volatile gint observations;
} GraphRaceCtx;

static gpointer
graph_race_writer (gpointer data)
{
  GraphRaceCtx *ctx = data;
  for (guint i = 0; i < ctx->updates; i++) {
    const gint64 from = i % 2 == 0 ? 1 : 2;
    g_autofree gchar *update_id = g_strdup_printf ("graph-flip-%u", i);
    if (commit_graph_flip (ctx->handle, ctx->policy, ctx->info, update_id,
        from, 3 - from) != WYRELOG_E_OK)
      g_atomic_int_inc (&ctx->writer_failures);
  }
  g_atomic_int_set (&ctx->done, 1);
  return NULL;
}

/* One snapshot covers both relations.  A whole state is order-x at one
 * value in orders-rel and at the same value in ship-rel; anything else --
 * a relation at neither value or at both, or the two relations at different
 * values -- is a torn read. */
static gpointer
graph_race_reader (gpointer data)
{
  GraphRaceCtx *ctx = data;
  const gchar *relations[2] = { ctx->orders_observed, ctx->ship_observed };
  while (!g_atomic_int_get (&ctx->done)) {
    GraphFlipProbe probe = {
      .orders_observed = ctx->orders_observed,
      .ship_observed = ctx->ship_observed,
    };
    if (wyl_handle_snapshot_fact_graph_relations (ctx->handle, "tenant-a",
        "orders", relations, 2, graph_flip_probe_cb, &probe)
        != WYRELOG_E_OK) {
      g_atomic_int_inc (&ctx->snapshot_failures);
      continue;
    }
    g_atomic_int_inc (&ctx->observations);
    if ((probe.amounts != 1u && probe.amounts != 2u)
        || probe.stages != probe.amounts || probe.order_rows != 1
        || probe.ship_rows != 1 || probe.other_rows != 0)
      g_atomic_int_inc (&ctx->torn);
  }
  return NULL;
}

/* #1393: a graph-wide update is atomic to readers across its relations.  A
 * snapshot of both relations concurrent with updates that move order-x in
 * orders-rel and in ship-rel together sees the two at the same value, never
 * one moved and the other not, and never either relation at neither or at
 * both values; afterwards both show only the last update's result.
 *
 * Each update is one store commit and one engine refresh, which is what the
 * readers' snapshots are of.  Writing the two relations as two updates, each
 * refreshed on its own, makes this test fail. */
static void
test_commit_fact_graph_update_is_atomic_to_readers (void)
{
  TEST ("a graph-wide update is atomic to concurrent readers");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-graph-update-race-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);
  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
    create_graph_with_two_relations (policy, root, "tenant-a", "orders");
    seed_order_x_in_both_relations (policy, "tenant-a", "orders");
  }
  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);
  wyl_policy_store_t *policy = wyl_handle_get_policy_store (handle);
  FullGraphInfoProbe target = { "tenant-a", "orders", { 0 }, FALSE };
  g_assert_cmpint (wyl_policy_store_foreach_fact_graph (policy, "tenant-a",
      capture_full_graph_info_cb, &target), ==, WYRELOG_E_OK);
  g_assert_true (target.found);
  g_autofree gchar *orders_relation = wyl_fact_replay_wirelog_relation_name
        ("shop.ns", "orders-rel");
  g_autofree gchar *orders_observed = g_strdup_printf ("%s_observed",
          orders_relation);
  g_autofree gchar *ship_relation = wyl_fact_replay_wirelog_relation_name
        ("shop.ns", "ship-rel");
  g_autofree gchar *ship_observed = g_strdup_printf ("%s_observed",
          ship_relation);

  /* Publish the graph's engine before the race, as the daemon has long
   * before any update arrives, and check the seed through it: a reader
   * building the engine while the writer commits would contend for the
   * store file, which tests the harness rather than the update.  (The
   * single-relation test publishes it through its seed commit.) */
  WylFactGraphRuntimeStatus published = { 0 };
  g_assert_cmpint (wyl_handle_refresh_fact_graph (handle, &target.info,
      &published), ==, WYRELOG_E_OK);
  g_assert_true (published.queryable);
  wyl_fact_graph_runtime_status_clear (&published);
  const gchar *relations[2] = { orders_observed, ship_observed };
  GraphFlipProbe seed = {
    .orders_observed = orders_observed,
    .ship_observed = ship_observed,
  };
  g_assert_cmpint (wyl_handle_snapshot_fact_graph_relations (handle,
      "tenant-a", "orders", relations, 2, graph_flip_probe_cb, &seed), ==,
      WYRELOG_E_OK);
  g_assert_cmpuint (seed.amounts, ==, 1u);
  g_assert_cmpuint (seed.stages, ==, 1u);
  g_assert_cmpuint (seed.order_rows, ==, 1);
  g_assert_cmpuint (seed.ship_rows, ==, 1);
  g_assert_cmpuint (seed.other_rows, ==, 0);

  GraphRaceCtx ctx = {
    .handle = handle,
    .policy = policy,
    .info = &target.info,
    .orders_observed = orders_observed,
    .ship_observed = ship_observed,
    .updates = 40,
  };
  GThread *reader_a = g_thread_new ("graph-reader-a", graph_race_reader,
          &ctx);
  GThread *reader_b = g_thread_new ("graph-reader-b", graph_race_reader,
          &ctx);
  GThread *writer = g_thread_new ("graph-writer", graph_race_writer, &ctx);
  g_thread_join (writer);
  g_thread_join (reader_a);
  g_thread_join (reader_b);

  g_assert_cmpint (g_atomic_int_get (&ctx.writer_failures), ==, 0);
  g_assert_cmpint (g_atomic_int_get (&ctx.snapshot_failures), ==, 0);
  g_assert_cmpint (g_atomic_int_get (&ctx.observations), >, 0);
  g_assert_cmpint (g_atomic_int_get (&ctx.torn), ==, 0);

  /* 40 flips from value 1 end at value 1 in both relations, and only there. */
  GraphFlipProbe last = {
    .orders_observed = orders_observed,
    .ship_observed = ship_observed,
  };
  g_assert_cmpint (wyl_handle_snapshot_fact_graph_relations (handle,
      "tenant-a", "orders", relations, 2, graph_flip_probe_cb, &last), ==,
      WYRELOG_E_OK);
  g_assert_cmpuint (last.amounts, ==, 1u);
  g_assert_cmpuint (last.stages, ==, 1u);
  g_assert_cmpuint (last.order_rows, ==, 1);
  g_assert_cmpuint (last.ship_rows, ==, 1);

  clear_full_graph_info (&target.info);
  g_clear_object (&handle);
  remove_tree (root);
}

/* Issue #546: concurrent single-graph refreshes and queries on the same graph
 * stay race-free -- readers never see a partial generation.  Run under the
 * sanitizer builds this also exercises the runtime manager's generation swap
 * for data races. */
static void
test_handle_refresh_fact_graph_races_with_queries (void)
{
  TEST ("concurrent single-graph refresh and query stay race-free");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-refresh-race-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
    create_graph_with_schema (policy, root, "tenant-a", "orders");
    append_order_batches (policy, root, "tenant-a", "orders");
  }

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);

  FullGraphInfoProbe target = { "tenant-a", "orders", { 0 }, FALSE };
  g_assert_cmpint (wyl_policy_store_foreach_fact_graph
        (wyl_handle_get_policy_store (handle), "tenant-a",
      capture_full_graph_info_cb, &target), ==, WYRELOG_E_OK);
  g_assert_true (target.found);

  g_autofree gchar *relation = wyl_fact_replay_wirelog_relation_name
        ("shop.ns", "orders-rel");
  g_autofree gchar *observed = g_strdup_printf ("%s_observed", relation);

  RefreshRaceCtx ctx = { handle, &target.info, observed, 150, 0 };
  GThread *writer = g_thread_new ("refresh-writer", refresh_race_writer, &ctx);
  GThread *reader_a = g_thread_new ("refresh-reader-a", refresh_race_reader,
          &ctx);
  GThread *reader_b = g_thread_new ("refresh-reader-b", refresh_race_reader,
          &ctx);
  g_thread_join (writer);
  g_thread_join (reader_a);
  g_thread_join (reader_b);
  g_assert_cmpint (g_atomic_int_get (&ctx.failures), ==, 0);

  clear_full_graph_info (&target.info);
  g_clear_object (&handle);
  remove_tree (root);
}

/* A daemon configured without a fact root never probes for pending forgets at
 * all, which is not the same as a probe that was refused.  This pins that such
 * a boot reports no probe/build disagreement.
 *
 * Read what this does and does not establish.  It passes with the
 * forget_attempted guard removed, and it also passes with the ENTIRE tripwire
 * block deleted -- the counter is then permanently zero and both assertions
 * below hold in either configuration.  So this pins no part of the tripwire:
 * it cannot tell "present and correctly silent" from "absent".  With no fact
 * root the engine build fails for the same missing root, so graph_rc is never
 * OK and the tripwire cannot fire either way (measured: seen=1 loaded=0
 * degraded=1).  This is a characterization of the observable outcome, nothing
 * more.
 *
 * The tripwire itself cannot be driven from a test in either configuration:
 * off-bridge the two opens are the same call and would have to fail and then
 * succeed within one loop iteration, and under the bridge disagreeing also
 * means losing a LOCK_SH|LOCK_NB race on demand.  Note that off-bridge is
 * hard to drive, not impossible in production -- a transient EMFILE between
 * the two opens produces it.
 *
 * That is why it is counted rather than only logged -- the
 * belief that it never happens is then falsifiable in the field, which is the
 * evidence #550 would need to add a third forget state. */
static void
test_no_fact_root_is_not_a_probe_disagreement (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-replay-nofactroot-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);

  g_autoptr (wyl_policy_store_t) policy = NULL;
  g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
  create_graph_with_schema (policy, root, "tenant-a", "orders");

  g_autoptr (WylFactGraphRuntimeManager) manager = NULL;
  g_assert_cmpint (wyl_fact_graph_runtime_manager_new (&manager), ==,
      WYRELOG_E_OK);

  /* The control: the graph really is seen, so a zero below is the guard
   * holding and not an empty run. */
  wyl_fact_replay_summary_t summary = { 0 };
  (void) wyl_fact_replay_policy_graphs (policy, "", manager, &summary);
  g_assert_cmpuint (summary.graphs_seen, >, 0);
  g_assert_cmpuint (summary.graphs_forget_probe_disagreed, ==, 0);

  /* NULL is the other spelling of "no fact root" and must behave the same. */
  wyl_fact_replay_summary_t null_summary = { 0 };
  (void) wyl_fact_replay_policy_graphs (policy, NULL, manager, &null_summary);
  g_assert_cmpuint (null_summary.graphs_seen, >, 0);
  g_assert_cmpuint (null_summary.graphs_forget_probe_disagreed, ==, 0);

  remove_tree (root);
}

static void
test_handle_seal_requires_matching_write_lease (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-replay-seal-lease-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==,
        WYRELOG_E_OK);
    create_graph_with_schema (policy, root, "tenant-a", "orders");
  }

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);

  wyl_policy_fact_graph_info_t info = {
    .tenant_id = "tenant-a",
    .graph_id = "orders",
  };
  WylFactGraphSealOutcome outcome = { 0 };
  g_assert_cmpint (wyl_handle_seal_fact_graph (handle, NULL, &info, -1,
      &outcome), ==, WYRELOG_E_INVALID);
  g_assert_false (outcome.runtime_barrier_established);
  wyl_fact_graph_seal_outcome_clear (&outcome);

  g_autoptr (WylServiceAuthWriteLease) lease = NULL;
  g_assert_cmpint (wyl_service_auth_authority_acquire_write
        (wyl_handle_get_service_auth_authority (handle), handle, NULL, &lease),
      ==, WYRELOG_E_OK);
  g_autoptr (wyl_policy_store_t) other_store = NULL;
  g_assert_cmpint (wyl_policy_store_open (policy_path, &other_store), ==,
      WYRELOG_E_OK);
  wyl_policy_store_t *original_store =
      wyl_service_auth_write_lease_test_swap_pinned_store (lease,
          other_store);
  g_assert_nonnull (original_store);
  g_assert_cmpint (wyl_handle_seal_fact_graph (handle, lease, &info, -1,
      &outcome), ==, WYRELOG_E_POLICY);
  g_assert_false (outcome.runtime_barrier_established);
  wyl_fact_graph_seal_outcome_clear (&outcome);
  g_assert_true (wyl_service_auth_write_lease_test_swap_pinned_store (lease,
      original_store) == other_store);

  g_clear_pointer (&lease, wyl_service_auth_write_lease_free);
  g_clear_pointer (&other_store, wyl_policy_store_close);
  g_clear_object (&handle);
  remove_tree (root);
}

static void
test_handle_unseal_traces_coordinator_before_publication (void)
{
#ifndef WYL_HAS_SECURE_DUCKDB_BRIDGE
  g_test_skip ("handle fact unseal requires the secure fact-store bridge");
  return;
#else
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-replay-lock-order-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);

  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==,
        WYRELOG_E_OK);
    /* The real handle path uses the secure authority boundary.  A legacy
     * graph created with create_fact_graph() has no store identity and is
     * deliberately rejected by the secure opener during unseal. */
    gboolean created = FALSE;
    register_test_human (policy, "tenant-owner");
    g_assert_cmpint (wyl_policy_store_create_tenant (policy, "tenant-a",
        "tenant-owner",
        &created), ==, WYRELOG_E_OK);
    g_assert_true (created);
    provisioned_871_create_graph (policy, root, "tenant-a", "orders");
    g_autoptr (wyl_fact_store_t) store = NULL;
    g_assert_cmpint (wyl_fact_store_open_provisioned_graph (policy, root,
        "tenant-a", "orders", TRUE, &store), ==, WYRELOG_E_OK);
    g_autofree gchar *table = provisioned_871_append_one (store, "tenant-a",
            "orders", "lock-order-batch", "lock-order-key", "order-a", 11,
            TRUE);
    g_assert_nonnull (table);
  }

  g_autoptr (WylHandle) handle = NULL;
  const WylHandleOpenOptions opts = {
    .policy_store_path = policy_path,
    .fact_root = root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &handle), ==,
      WYRELOG_E_OK);
  wyl_policy_fact_graph_info_t info = {
    .tenant_id = "tenant-a",
    .graph_id = "orders",
  };
  g_autoptr (WylServiceAuthWriteLease) lease = NULL;
  g_assert_cmpint (wyl_service_auth_authority_acquire_write
        (wyl_handle_get_service_auth_authority (handle), handle, NULL, &lease),
      ==, WYRELOG_E_OK);
  WylFactGraphSealOutcome sealed = { 0 };
  g_assert_cmpint (wyl_handle_seal_fact_graph (handle, lease, &info, -1,
      &sealed), ==, WYRELOG_E_OK);
  wyl_fact_graph_seal_outcome_clear (&sealed);
  g_assert_cmpint (wyl_service_auth_write_lease_release_terminal (&lease), ==,
      WYRELOG_E_OK);
  g_autoptr (WylFactReplayAdmission) admission = NULL;
  g_assert_cmpint (wyl_handle_fact_replay_admission_acquire (handle,
      info.tenant_id, info.graph_id, NULL, &admission), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_handle_fact_replay_admission_acquire_service_write
        (admission, &lease), ==, WYRELOG_E_OK);

  PublicationLockTrace trace = { 0 };
  g_mutex_init (&trace.mutex);
  trace.events = g_array_new (FALSE, FALSE,
          sizeof (WylFactPublicationLockEvent));
  wyl_fact_publication_lock_event_set_hook (publication_lock_trace_event,
      &trace);
  WylFactGraphUnsealOutcome unsealed = { 0 };
  g_assert_cmpint (wyl_handle_unseal_fact_graph (handle, admission, lease,
      &info, -1, &unsealed), ==, WYRELOG_E_OK);
  wyl_fact_publication_lock_event_set_hook (NULL, NULL);
  g_assert_true (unsealed.engine_published);
  g_assert_true (unsealed.runtime_admission_open);

  guint coordinator = G_MAXUINT;
#ifdef WYL_HAS_SECURE_DUCKDB_BRIDGE
  guint artifact = G_MAXUINT;
#endif
  guint writer = G_MAXUINT;
  guint state = G_MAXUINT;
  guint policy = G_MAXUINT;
  for (guint i = 0; i < trace.events->len; i++) {
    WylFactPublicationLockEvent event =
        g_array_index (trace.events, WylFactPublicationLockEvent, i);
    if (event.phase != WYL_FACT_PUBLICATION_LOCK_ACQUIRED)
      continue;
    if (event.domain == WYL_FACT_PUBLICATION_LOCK_HANDLE_COORDINATOR
        && coordinator == G_MAXUINT)
      coordinator = i;
#ifdef WYL_HAS_SECURE_DUCKDB_BRIDGE
    else if (event.domain == WYL_FACT_PUBLICATION_LOCK_ARTIFACT_LEASE
        && artifact == G_MAXUINT && coordinator != G_MAXUINT)
      artifact = i;
#endif
    else if (event.domain == WYL_FACT_PUBLICATION_LOCK_RUNTIME_WRITER
        && writer == G_MAXUINT && coordinator != G_MAXUINT)
      writer = i;
    else if (event.domain == WYL_FACT_PUBLICATION_LOCK_RUNTIME_STATE
        && state == G_MAXUINT && writer != G_MAXUINT && i > writer)
      state = i;
    else if (event.domain == WYL_FACT_PUBLICATION_LOCK_POLICY_FENCE
        && policy == G_MAXUINT && state != G_MAXUINT && i > state)
      policy = i;
  }
  g_assert_cmpuint (coordinator, !=, G_MAXUINT);
#ifdef WYL_HAS_SECURE_DUCKDB_BRIDGE
  g_assert_cmpuint (artifact, !=, G_MAXUINT);
  g_assert_cmpuint (coordinator, <, artifact);
  g_assert_cmpuint (artifact, <, writer);
#else
  g_assert_cmpuint (coordinator, <, writer);
#endif
  g_assert_cmpuint (writer, !=, G_MAXUINT);
  g_assert_cmpuint (state, !=, G_MAXUINT);
  g_assert_cmpuint (policy, !=, G_MAXUINT);
  g_assert_cmpuint (writer, <, state);
  g_assert_cmpuint (state, <, policy);
  g_assert_cmpuint (trace.events->len, >, 0);
  g_array_free (trace.events, TRUE);
  g_mutex_clear (&trace.mutex);
  wyl_fact_graph_unseal_outcome_clear (&unsealed);
  g_clear_pointer (&lease, wyl_service_auth_write_lease_free);
  g_clear_object (&handle);
  remove_tree (root);
#endif
}

#define PROGRAM_SHOP "w_73_68_6f_70_"
#define PROGRAM_AUDIT PROGRAM_SHOP "w_61_75_64_69_74"
#define PROGRAM_HOLD PROGRAM_SHOP "w_68_6f_6c_64"
#define PROGRAM_ROUTE PROGRAM_SHOP "w_72_6f_75_74_65"

/* The program a graph engine is built from, read back through both of
 * replay's policy load paths and pinned byte for byte.  A rule pack will be
 * appended to this text, so a graph without one must keep producing exactly
 * this program.  The three relation names hash in the order route, audit,
 * hold, so a program ordered by hash-table iteration fails the pin. */
static void
test_graph_program_is_pinned_on_both_load_paths (void)
{
  TEST ("both policy load paths render the same pinned graph program");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-program-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);
  g_autoptr (wyl_policy_store_t) policy = NULL;
  g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
  gboolean created = FALSE;
  register_test_human (policy, "tenant-owner");
  g_assert_cmpint (wyl_policy_store_create_tenant (policy, "tenant-a",
      "tenant-owner", &created), ==, WYRELOG_E_OK);

  const wyl_policy_fact_graph_column_t audit_graph[] = { {"id", "symbol"} };
  const wyl_policy_fact_graph_column_t hold_graph[] = { {"qty", "int64"} };
  const wyl_policy_fact_graph_column_t route_graph[] = {
    {"ref", "compound_ref"},
  };
  const wyl_policy_fact_graph_relation_t graph_relations[] = {
    {"audit", audit_graph, G_N_ELEMENTS (audit_graph)},
    {"hold", hold_graph, G_N_ELEMENTS (hold_graph)},
    {"route", route_graph, G_N_ELEMENTS (route_graph)},
  };
  const wyl_policy_fact_graph_create_options_t graph_opts = {
    .tenant_id = "tenant-a",
    .graph_id = "shipping",
    .fact_root = root,
    .schema_version = 1,
    .owner_scope = "tenant-a",
    .relations = graph_relations,
    .n_relations = G_N_ELEMENTS (graph_relations),
  };
  g_assert_cmpint (wyl_policy_store_create_fact_graph (policy, &graph_opts,
      NULL), ==, WYRELOG_E_OK);

  const wyl_policy_fact_relation_schema_column_t audit_columns[] = {
    {"id", "symbol", FALSE, TRUE},
  };
  const wyl_policy_fact_relation_schema_column_t hold_columns[] = {
    {"qty", "int64", FALSE, TRUE},
  };
  const wyl_policy_fact_relation_schema_column_t route_columns[] = {
    {"ref", "compound_ref", FALSE, TRUE},
  };
  const struct
  {
    const gchar *name;
    const wyl_policy_fact_relation_schema_column_t *columns;
  } schemas[] = {
    {"audit", audit_columns},
    {"hold", hold_columns},
    {"route", route_columns},
  };
  for (guint i = 0; i < G_N_ELEMENTS (schemas); i++) {
    const wyl_policy_fact_relation_schema_options_t schema = {
      .tenant_id = "tenant-a",
      .graph_id = "shipping",
      .namespace_id = "shop",
      .relation_name = schemas[i].name,
      .schema_version = 1,
      .relation_visible = TRUE,
      .columns = schemas[i].columns,
      .n_columns = 1,
    };
    g_assert_cmpint (wyl_policy_store_register_fact_relation_schema (policy,
        &schema), ==, WYRELOG_E_OK);
  }

  const wyl_policy_fact_graph_info_t graph = {
    .tenant_id = "tenant-a",
    .graph_id = "shipping",
  };
  g_autofree gchar *direct = NULL;
  g_autofree gchar *captured = NULL;
  g_assert_cmpint (wyl_fact_replay_render_graph_program_for_test (policy,
      &graph, FALSE, &direct), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_replay_render_graph_program_for_test (policy,
      &graph, TRUE, &captured), ==, WYRELOG_E_OK);
  g_assert_cmpstr (direct, ==,
      ".decl " PROGRAM_AUDIT "(w_69_64: symbol)\n"
      ".decl " PROGRAM_AUDIT "_observed(w_69_64: symbol)\n"
      PROGRAM_AUDIT "_observed(V0) :- " PROGRAM_AUDIT "(V0).\n"
      ".decl " PROGRAM_HOLD "(w_71_74_79: int64)\n"
      ".decl " PROGRAM_HOLD "_observed(w_71_74_79: int64)\n"
      PROGRAM_HOLD "_observed(V0) :- " PROGRAM_HOLD "(V0).\n"
      ".decl " PROGRAM_ROUTE "(w_72_65_66: int64)\n"
      ".decl " PROGRAM_ROUTE "_observed(w_72_65_66: int64)\n"
      PROGRAM_ROUTE "_observed(V0) :- " PROGRAM_ROUTE "(V0).\n");
  g_assert_cmpstr (captured, ==, direct);

  g_clear_pointer (&policy, wyl_policy_store_close);
  remove_tree (root);
}

static void
assert_stored_rule_pack (wyl_policy_store_t *policy, const gchar *graph_id,
    guint32 version, const gchar *const *rules)
{
  wyl_policy_fact_rule_pack_info_t info = { 0 };
  g_assert_cmpint (wyl_policy_store_load_fact_rule_pack (policy, "tenant-a",
      graph_id, &info), ==, WYRELOG_E_OK);
  g_assert_cmpuint (info.pack_version, ==, version);
  g_assert_true (g_strv_equal ((const gchar * const *) info.rules, rules));
  wyl_policy_fact_rule_pack_info_clear (&info);
}

/* A pack is checked against the relations the graph's program declares and
 * stored as its canonical rules; a refused pack stores nothing and names the
 * rule that failed. */
static void
rule_result_count (const gchar *relation, const gint64 *row, guint ncols,
    gpointer user_data)
{
  (void) relation;
  (void) row;
  g_assert_cmpuint (ncols, ==, 1);
  (*(guint *) user_data)++;
}

static void
assert_rule_result_count (WylEngine *engine, const gchar *relation, guint expected)
{
  g_autofree gchar *wire = wyl_fact_replay_wirelog_relation_name ("shop.ns", relation);
  g_autofree gchar *observed = g_strdup_printf ("%s_observed", wire);
  guint count = 0;
  g_assert_cmpint (wyl_engine_snapshot (engine, observed, rule_result_count, &count), ==, WYRELOG_E_OK);
  g_assert_cmpuint (count, ==, expected);
}

typedef struct
{
  wyl_policy_store_t *policy;
  gboolean replaced;
} RulePackReplacement;

static void
replace_pack_during_replay (duckdb_connection connection,
    WylFactReplayStoreOperation operation, WylFactReplayStoreTestPhase phase,
    duckdb_state state, gpointer data)
{
  (void) connection; (void) operation; (void) state;
  RulePackReplacement *replacement = data;
  if (phase != WYL_FACT_REPLAY_STORE_TEST_BEFORE_EXECUTE
      || replacement->replaced)
    return;
  replacement->replaced = TRUE;
  const gchar *rule = "big(O):-orders-rel(O,999,false).";
  guint32 version = 0;
  g_assert_cmpint (wyl_policy_store_register_fact_rule_pack
        (replacement->policy, "tenant-a", "orders", &rule, 1, &version), ==,
      WYRELOG_E_OK);
}

static wyrelog_error_t
assert_pinned_rule_count (WylEngine *engine, gpointer data)
{
  g_assert_true (wyl_engine_has_fact_rule_pack (engine));
  assert_rule_result_count (engine, "big", GPOINTER_TO_UINT (data));
  return WYRELOG_E_OK;
}

static void
handle_rule_result_count (WylEngine *engine, const gchar *relation,
    const gint64 *row, guint ncols, gpointer data)
{
  (void) engine;
  rule_result_count (relation, row, ncols, data);
}

static void
assert_guarded_rule_count (WylHandle *handle, gboolean allowed,
    guint expected)
{
  g_autofree gchar *wire = wyl_fact_replay_wirelog_relation_name ("shop.ns", "big");
  g_autofree gchar *observed = g_strdup_printf ("%s_observed", wire);
  const gchar *relations[] = { observed };
  gboolean required = FALSE;
  guint count = 0;
  g_assert_cmpint (wyl_handle_snapshot_fact_graph_relations_guarded (handle,
      "tenant-a", "orders", relations, 1, handle_rule_result_count, &count,
      allowed, &required), ==, allowed ? WYRELOG_E_OK : WYRELOG_E_POLICY);
  g_assert_cmpint (required, ==, !allowed);
  g_assert_cmpuint (count, ==, allowed ? expected : 0);
}

#define REC_N WYL_TEST_RECURSIVE_VERTICES

typedef struct
{
  gchar *root;
  gchar *path;
  WylHandle *handle;
  guint batch;
  gboolean edges[REC_N][REC_N];
  gboolean durable[REC_N][REC_N];
} RecursiveFixture;

static const wyl_policy_fact_relation_schema_column_t recursive_columns[] = {
  { "src", "symbol", FALSE, TRUE }, { "dst", "symbol", FALSE, TRUE },
};
static const gchar *recursive_linear =
    "reachable(X,Y):-edge(X,Y).\n"
    "reachable(X,Z):-reachable(X,Y),edge(Y,Z).\n";

static void
recursive_restart (RecursiveFixture *f)
{
  g_clear_object (&f->handle);
  const WylHandleOpenOptions opts = {
    .policy_store_path = f->path, .fact_root = f->root,
  };
  g_assert_cmpint (wyl_handle_open_with_options (&opts, &f->handle), ==,
      WYRELOG_E_OK);
}

static void
recursive_register (RecursiveFixture *f, const gchar *tenant,
    const gchar *graph, const gchar *pack)
{
  const wyl_policy_fact_graph_info_t info = {
    .tenant_id = (gchar *) tenant, .graph_id = (gchar *) graph,
  };
  wyl_policy_fact_rule_pack_info_t stored = { 0 };
  wyl_fact_rule_pack_rejection_t rejection = { 0 };
  g_assert_cmpint (wyl_fact_replay_register_rule_pack (
        wyl_handle_get_policy_store (f->handle), &info, pack, strlen (pack),
        &stored, &rejection), ==, WYRELOG_E_OK);
  wyl_policy_fact_rule_pack_info_clear (&stored);
  wyl_fact_rule_pack_rejection_clear (&rejection);
  WylFactGraphRuntimeStatus status = { 0 };
  g_assert_cmpint (wyl_handle_refresh_fact_graph (f->handle, &info, &status),
      ==, WYRELOG_E_OK);
  wyl_fact_graph_runtime_status_clear (&status);
}

static void
recursive_init (RecursiveFixture *f, const gchar *pack)
{
  memset (f, 0, sizeof (*f));
  g_autoptr (GError) error = NULL;
  f->root = wyl_test_make_secure_fact_root ("wyl-recursive-XXXXXX", &error);
  g_assert_no_error (error);
  f->path = g_build_filename (f->root, "policy.sqlite", NULL);
  g_autoptr (wyl_policy_store_t) policy = NULL;
  g_assert_cmpint (wyl_policy_store_open (f->path, &policy), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
  const gchar *tenants[] = { "tenant-a", "tenant-a", "tenant-b" };
  const gchar *graphs[] = { "recursive", "sibling", "recursive" };
  const gchar *relations[] = { "edge", "reachable", "p", "blocked" };
  for (guint g = 0; g < G_N_ELEMENTS (graphs); g++) {
    create_graph_with_schema (policy, f->root, tenants[g], graphs[g]);
    for (guint r = 0; r < G_N_ELEMENTS (relations); r++) {
      wyl_policy_fact_relation_schema_options_t schema = make_schema (
        tenants[g], graphs[g], recursive_columns, 2);
      schema.relation_name = relations[r];
      g_assert_cmpint (wyl_policy_store_register_fact_relation_schema (policy,
          &schema), ==, WYRELOG_E_OK);
    }
  }
  /* Seed an unrelated declared relation before runtime ownership, matching
   * the legacy store identity contract; recursive inputs remain empty. */
  for (guint g = 0; g < G_N_ELEMENTS (graphs); g++)
    append_order_batches (policy, f->root, tenants[g], graphs[g]);

  g_clear_pointer (&policy, wyl_policy_store_close);
  recursive_restart (f);
  if (pack != NULL)
    for (guint g = 0; g < G_N_ELEMENTS (graphs); g++)
      recursive_register (f, tenants[g], graphs[g], pack);
}

static void
recursive_clear (RecursiveFixture *f)
{
  g_clear_object (&f->handle);
  remove_tree (f->root);
  g_free (f->path);
  g_free (f->root);
}

static gchar *
recursive_mutate (RecursiveFixture *f, const gchar *tenant,
    const gchar *graph, const gchar *relation, wyl_fact_store_op_t op,
    guint src, guint dst)
{
  wyl_policy_store_t *policy = wyl_handle_get_policy_store (f->handle);
  g_autofree gchar *storage = lookup_graph_storage_path (policy, tenant, graph);
  g_autofree gchar *path = g_build_filename (storage, "facts.duckdb", NULL);
  g_autoptr (wyl_fact_store_t) store = NULL;
  g_assert_cmpint (wyl_fact_store_open_legacy_graph (policy, path, f->root,
      tenant, graph, TRUE, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_store_create_schema (store), ==, WYRELOG_E_OK);
  wyl_policy_fact_relation_schema_options_t schema = make_schema (
    tenant, graph, recursive_columns, 2);
  schema.relation_name = relation;
  g_autofree gchar *a = g_strdup_printf ("v%u", src);
  g_autofree gchar *b = g_strdup_printf ("v%u", dst);
  wyl_fact_value_t values[] = {
    { .type = WYL_FACT_VALUE_SYMBOL, .as.text = a },
    { .type = WYL_FACT_VALUE_SYMBOL, .as.text = b },
  };
  wyl_fact_row_t row = { values, 2 };
  gchar *id = g_strdup_printf ("recursive-%u", ++f->batch);
  const wyl_fact_store_batch_t batch = {
    .batch_id = id, .tenant_id = tenant, .graph_id = graph,
    .namespace_id = "shop.ns", .relation_name = relation,
    .schema_version = 1, .source = "test", .idempotency_key = id,
    .op = op, .rows = &row, .n_rows = 1,
  };
  FullGraphInfoProbe target = { tenant, graph, { 0 }, FALSE };
  g_assert_cmpint (wyl_policy_store_foreach_fact_graph (policy, tenant,
      capture_full_graph_info_cb, &target), ==, WYRELOG_E_OK);
  g_assert_true (target.found);
  wyl_fact_mutation_outcome_t outcome;
  wyl_fact_mutation_outcome_init (&outcome);
  gboolean inserted = FALSE;
  g_assert_cmpint (wyl_handle_commit_fact_mutation (f->handle, &store,
      &schema, &batch, &target.info, NULL, &inserted, &outcome), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (outcome.mutation_class, ==, WYL_FACT_MUTATION_COMMITTED_READY);
  g_assert_true (inserted);
  g_assert_null (store);
  clear_full_graph_info (&target.info);
  if (g_str_equal (tenant, "tenant-a") && g_str_equal (graph, "recursive")) {
    if (g_str_equal (relation, "edge"))
      f->edges[src][dst] = op == WYL_FACT_STORE_OP_ASSERT;
    if (g_str_equal (relation, "reachable"))
      f->durable[src][dst] = op == WYL_FACT_STORE_OP_ASSERT;
  }
  return id;
}

typedef struct
{
  const gchar *relation;
  gboolean rows[REC_N][REC_N];
} RecursiveImage;

static void
recursive_capture (WylEngine *engine, const gchar *relation,
    const gint64 *row, guint width, gpointer data)
{
  RecursiveImage *image = data;
  g_assert_cmpstr (relation, ==, image->relation);
  g_assert_cmpuint (width, ==, 2);
  g_autofree gchar *a = wyl_engine_owned_dup_interned_symbol (engine, row[0]);
  g_autofree gchar *b = wyl_engine_owned_dup_interned_symbol (engine, row[1]);
  g_assert_nonnull (a); g_assert_nonnull (b);
  g_assert_cmpint (a[0], ==, 'v'); g_assert_cmpint (b[0], ==, 'v');
  guint src = (guint) g_ascii_strtoull (a + 1, NULL, 10);
  guint dst = (guint) g_ascii_strtoull (b + 1, NULL, 10);
  g_assert_cmpuint (src, <, REC_N); g_assert_cmpuint (dst, <, REC_N);
  g_assert_false (image->rows[src][dst]);
  image->rows[src][dst] = TRUE;
}

static void
recursive_assert_set (RecursiveFixture *f, const gchar *tenant,
    const gchar *graph, const gchar *relation, const gboolean expected[REC_N][REC_N])
{
  g_autofree gchar *wire = wyl_fact_replay_wirelog_relation_name (
    "shop.ns", relation);
  g_autofree gchar *observed = g_strconcat (wire, "_observed", NULL);
  RecursiveImage image = { .relation = observed };
  g_assert_cmpint (wyl_handle_snapshot_fact_graph_relation (f->handle,
      tenant, graph, observed, recursive_capture, &image), ==, WYRELOG_E_OK);
  for (guint a = 0; a < REC_N; a++)
    for (guint b = 0; b < REC_N; b++) {
      if (image.rows[a][b] != expected[a][b])
        g_test_message ("batch=%u %s/%s %s v%u->v%u actual=%d expected=%d",
            f->batch, tenant, graph, relation, a, b,
            image.rows[a][b], expected[a][b]);
      g_assert_cmpint (image.rows[a][b], ==, expected[a][b]);
    }
}

static void
recursive_assert_closure (RecursiveFixture *f)
{
  gboolean expected[REC_N][REC_N];
  wyl_test_recursive_closure (f->edges, expected);
  /* A durable head seeds the linear rule's left operand; only EDB edges
   * extend it. It must not become an extra right-hand edge. */
  gboolean edge_closure[REC_N][REC_N];
  memcpy (edge_closure, expected, sizeof expected);
  for (guint a = 0; a < REC_N; a++)
    for (guint b = 0; b < REC_N; b++) {
      expected[a][b] |= f->durable[a][b];
      for (guint seed = 0; seed < REC_N; seed++)
        expected[a][b] |= f->durable[a][seed] && edge_closure[seed][b];
    }
  recursive_assert_set (f, "tenant-a", "recursive", "reachable", expected);
}

static void
recursive_forget (RecursiveFixture *f, const gchar *batch, const gchar *relation)
{
  wyl_policy_store_t *policy = wyl_handle_get_policy_store (f->handle);
  g_autofree gchar *storage = lookup_graph_storage_path (policy,
          "tenant-a", "recursive");
  g_autofree gchar *path = g_build_filename (storage, "facts.duckdb", NULL);
  g_autoptr (wyl_fact_store_t) store = NULL;
  g_assert_cmpint (wyl_fact_store_open_legacy_graph (policy, path, f->root,
      "tenant-a", "recursive", TRUE, &store), ==, WYRELOG_E_OK);
  wyl_policy_fact_relation_schema_options_t schema = make_schema (
    "tenant-a", "recursive", recursive_columns, 2);
  schema.relation_name = relation;
  const wyl_fact_store_forget_options_t opts = {
    .batch_id = batch, .operator_id = "test-owner", .reason = "test-erasure",
  };
  g_assert_cmpint (wyl_fact_store_forget (store, &schema, &opts, NULL), ==,
      WYRELOG_E_OK);
  g_clear_pointer (&store, wyl_fact_store_close);
  const wyl_policy_fact_graph_info_t graph = {
    .tenant_id = "tenant-a", .graph_id = "recursive",
  };
  WylFactGraphRuntimeStatus status = { 0 };
  g_assert_cmpint (wyl_handle_refresh_fact_graph (f->handle, &graph, &status),
      ==, WYRELOG_E_OK);
  wyl_fact_graph_runtime_status_clear (&status);
}

static void
assert_stored_reachable (WylHandle *handle, const gchar *rows)
{
  const wyl_fact_datalog_query_options_t opts = {
    .tenant_id = "tenant-a", .graph_id = "recursive", .query = "reachable(X,Y)",
    .stored_only = TRUE,
  };
  g_autofree gchar *json = NULL;
  gint before = wyl_engine_fact_snapshot_count_for_test ();
  g_assert_cmpint (wyl_fact_datalog_query_json (handle, &opts, &json,
      NULL, NULL, NULL), ==, WYRELOG_E_OK);
  g_assert_nonnull (strstr (json, rows));
  g_assert_nonnull (strstr (json, "\"inferred\":false"));
  g_assert_cmpint (wyl_engine_fact_snapshot_count_for_test (), ==, before);
}

static void
test_recursive_durable_lifecycle (void)
{
  RecursiveFixture f;
  recursive_init (&f, recursive_linear);
  assert_stored_reachable (f.handle, "\"rows\":[]");
  recursive_assert_closure (&f); /* empty seed */
  g_autofree gchar *ab = recursive_mutate (&f, "tenant-a", "recursive",
          "edge", WYL_FACT_STORE_OP_ASSERT, 0, 1);
  g_autofree gchar *bc = recursive_mutate (&f, "tenant-a", "recursive",
          "edge", WYL_FACT_STORE_OP_ASSERT, 1, 2);
  recursive_assert_closure (&f);
  recursive_assert_closure (&f); /* stable cached model */
  g_free (recursive_mutate (&f, "tenant-a", "recursive", "edge",
      WYL_FACT_STORE_OP_RETRACT, 1, 2));
  recursive_assert_closure (&f); /* unsupported a->c disappears */
  g_free (recursive_mutate (&f, "tenant-a", "recursive", "edge",
      WYL_FACT_STORE_OP_ASSERT, 1, 2));
  g_free (recursive_mutate (&f, "tenant-a", "recursive", "edge",
      WYL_FACT_STORE_OP_ASSERT, 0, 3));
  g_autofree gchar *dc = recursive_mutate (&f, "tenant-a", "recursive",
          "edge", WYL_FACT_STORE_OP_ASSERT, 3, 2);
  g_free (recursive_mutate (&f, "tenant-a", "recursive", "edge",
      WYL_FACT_STORE_OP_RETRACT, 1, 2));
  recursive_assert_closure (&f); /* alternate a->d->c remains */
  g_autofree gchar *ac = recursive_mutate (&f, "tenant-a", "recursive",
          "reachable", WYL_FACT_STORE_OP_ASSERT, 0, 2);
  assert_stored_reachable (f.handle, "\"rows\":[{\"X\":\"v0\",\"Y\":\"v2\"}]");
  recursive_restart (&f);
  assert_stored_reachable (f.handle, "\"rows\":[{\"X\":\"v0\",\"Y\":\"v2\"}]");
  recursive_assert_closure (&f); /* same derived and durable tuple emitted once */
  recursive_forget (&f, dc, "edge");
  f.edges[3][2] = FALSE;
  recursive_assert_closure (&f); /* durable head outlives derived support */
  recursive_forget (&f, ac, "reachable");
  f.durable[0][2] = FALSE;
  assert_stored_reachable (f.handle, "\"rows\":[]");
  recursive_assert_closure (&f);
  recursive_forget (&f, ab, "edge");
  f.edges[0][1] = FALSE;
  recursive_assert_closure (&f); /* independent forgotten supporting batch */
  recursive_restart (&f);
  recursive_assert_closure (&f);
  gboolean isolated[REC_N][REC_N] = { { FALSE } };
  g_free (recursive_mutate (&f, "tenant-b", "recursive", "edge",
      WYL_FACT_STORE_OP_ASSERT, 2, 0));
  isolated[2][0] = TRUE;
  recursive_assert_set (&f, "tenant-b", "recursive", "reachable", isolated);
  recursive_assert_closure (&f);
  memset (isolated, 0, sizeof isolated);
  recursive_assert_set (&f, "tenant-a", "sibling", "reachable", isolated);
  recursive_clear (&f);
}

static void
test_recursive_program_forms (void)
{
  static const gchar *const packs[] = {
    "reachable(X,Y):-edge(X,Y).\n"
    "reachable(X,Z):-reachable(X,Y),reachable(Y,Z).",
    "p(X,Y):-edge(X,Y).\nreachable(X,Y):-p(X,Y).\n"
    "p(X,Z):-reachable(X,Y),edge(Y,Z).",
  };
  for (guint p = 0; p < G_N_ELEMENTS (packs); p++) {
    RecursiveFixture f;
    recursive_init (&f, packs[p]);
    recursive_assert_closure (&f);
    for (guint i = 0; i < 4; i++)
      g_free (recursive_mutate (&f, "tenant-a", "recursive", "edge",
          WYL_FACT_STORE_OP_ASSERT, i, (i + 1) % 4));
    recursive_assert_closure (&f); /* cyclic EDB and fixed-point set semantics */
    g_free (recursive_mutate (&f, "tenant-a", "recursive", "edge",
        WYL_FACT_STORE_OP_RETRACT, 1, 2));
    recursive_assert_closure (&f);
    recursive_restart (&f);
    recursive_assert_closure (&f);
    recursive_clear (&f);
  }
}

typedef struct
{
  GMutex mutex;
  GCond changed;
  gboolean entered;
  gboolean released;
  gboolean fail;
} RecursiveBarrier;

static void
recursive_barrier_init (RecursiveBarrier *b)
{
  memset (b, 0, sizeof (*b));
  g_mutex_init (&b->mutex);
  g_cond_init (&b->changed);
}

static void
recursive_barrier_enter (gpointer data)
{
  RecursiveBarrier *b = data;
  g_mutex_lock (&b->mutex);
  b->entered = TRUE;
  g_cond_broadcast (&b->changed);
  gint64 deadline = g_get_monotonic_time () + 30 * G_TIME_SPAN_SECOND;
  while (!b->released && g_cond_wait_until (&b->changed, &b->mutex, deadline));
  g_assert_true (b->released);
  g_mutex_unlock (&b->mutex);
}

static void
recursive_barrier_wait (RecursiveBarrier *b)
{
  g_mutex_lock (&b->mutex);
  gint64 deadline = g_get_monotonic_time () + 30 * G_TIME_SPAN_SECOND;
  while (!b->entered && g_cond_wait_until (&b->changed, &b->mutex, deadline));
  g_assert_true (b->entered);
  g_mutex_unlock (&b->mutex);
}

static void
recursive_barrier_release (RecursiveBarrier *b)
{
  g_mutex_lock (&b->mutex);
  b->released = TRUE;
  g_cond_broadcast (&b->changed);
  g_mutex_unlock (&b->mutex);
}

static void
recursive_barrier_clear (RecursiveBarrier *b)
{
  g_cond_clear (&b->changed);
  g_mutex_clear (&b->mutex);
}

typedef struct
{
  WylHandle *handle;
  const gchar *query;
  gboolean stored_only;
  gboolean allow;
  gboolean required;
  wyrelog_error_t rc;
  gchar *json;
} RecursiveQuery;

static gpointer
recursive_query_thread (gpointer data)
{
  RecursiveQuery *q = data;
  const wyl_fact_datalog_query_options_t opts = {
    .tenant_id = "tenant-a", .graph_id = "recursive", .query = q->query,
    .stored_only = q->stored_only, .allow_inference = q->allow,
    .out_inference_required = &q->required,
  };
  q->rc = wyl_fact_datalog_query_json (q->handle, &opts, &q->json,
          NULL, NULL, NULL);
  return NULL;
}

static void
test_recursive_generation_races (void)
{
  RecursiveFixture f;
  recursive_init (&f, NULL);
  g_free (recursive_mutate (&f, "tenant-a", "recursive", "edge",
      WYL_FACT_STORE_OP_ASSERT, 0, 1));
  /* Query-only is sufficient for the actual no-pack generation. */
  RecursiveQuery q = { .handle = f.handle, .query = "edge(X,Y)" };
  recursive_query_thread (&q);
  g_assert_cmpint (q.rc, ==, WYRELOG_E_OK);
  g_assert_nonnull (strstr (q.json, "\"X\":\"v0\",\"Y\":\"v1\""));
  g_clear_pointer (&q.json, g_free);
  RecursiveBarrier barrier;
  recursive_barrier_init (&barrier);
  wyl_fact_datalog_query_set_pre_snapshot_hook_for_test (
    recursive_barrier_enter, &barrier);
  gint before = wyl_engine_fact_snapshot_count_for_test ();
  GThread *thread = g_thread_new ("first-pack-query", recursive_query_thread, &q);
  recursive_barrier_wait (&barrier);
  recursive_register (&f, "tenant-a", "recursive", recursive_linear);
  recursive_barrier_release (&barrier);
  g_thread_join (thread);
  wyl_fact_datalog_query_set_pre_snapshot_hook_for_test (NULL, NULL);
  recursive_barrier_clear (&barrier);
  g_assert_cmpint (q.rc, ==, WYRELOG_E_POLICY);
  g_assert_true (q.required);
  g_assert_null (q.json);
  g_assert_cmpint (wyl_engine_fact_snapshot_count_for_test (), ==, before);
  q.allow = TRUE;
  recursive_query_thread (&q);
  g_assert_cmpint (q.rc, ==, WYRELOG_E_OK);
  g_clear_pointer (&q.json, g_free);

  /* The old two-symbol decoder pauses before pinning; publish an int64
   * one-column version with a different pack while it is paused. */
  q.query = "reachable(X,Y)";
  q.stored_only = TRUE;
  recursive_barrier_init (&barrier);
  wyl_fact_datalog_query_set_pre_snapshot_hook_for_test (
    recursive_barrier_enter, &barrier);
  before = wyl_engine_fact_snapshot_count_for_test ();
  thread = g_thread_new ("schema-replacement-query", recursive_query_thread, &q);
  recursive_barrier_wait (&barrier);
  wyl_policy_store_t *policy = wyl_handle_get_policy_store (f.handle);
  const wyl_policy_fact_relation_schema_column_t column = {
    "answer", "int64", FALSE, TRUE,
  };
  wyl_policy_fact_relation_schema_options_t schema = make_schema (
    "tenant-a", "recursive", &column, 1);
  const wyl_policy_fact_relation_schema_query_t query_v2 = {
    .query_name = "reachable_v2", .required_permission_id = "wr.datalog.query",
    .max_rows = 1000,
  };
  schema.relation_name = "reachable";
  schema.schema_version = 2;
  schema.queries = &query_v2;
  schema.n_queries = 1;
  g_assert_cmpint (wyl_policy_store_register_fact_relation_schema (policy,
      &schema), ==, WYRELOG_E_OK);
  WylPolicyAuthorityMutationResult ar;
  g_assert_cmpint (wyl_policy_store_reserve_relation_activation (policy,
      "tenant-a", "recursive", "shop.ns", "reachable", &ar), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_transition_relation_activation (policy,
      "tenant-a", "recursive", "shop.ns", "reachable",
      WYL_POLICY_RELATION_ACTIVATION_UNBOUND, 0,
      WYL_POLICY_RELATION_ACTIVATION_ACTIVATING, FALSE, 0, TRUE, 2,
      "none", &ar), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_transition_relation_activation (policy,
      "tenant-a", "recursive", "shop.ns", "reachable",
      WYL_POLICY_RELATION_ACTIVATION_ACTIVATING, 1,
      WYL_POLICY_RELATION_ACTIVATION_ACTIVE, TRUE, 2, FALSE, 0,
      "none", &ar), ==, WYRELOG_E_OK);
  recursive_register (&f, "tenant-a", "recursive", "reachable(42):-edge(X,Y).");
  recursive_barrier_release (&barrier);
  g_thread_join (thread);
  wyl_fact_datalog_query_set_pre_snapshot_hook_for_test (NULL, NULL);
  recursive_barrier_clear (&barrier);
  g_assert_cmpint (q.rc, ==, WYRELOG_E_POLICY);
  g_assert_false (q.required);
  g_assert_null (q.json);
  g_assert_cmpint (wyl_engine_fact_snapshot_count_for_test (), ==, before);
  q.query = "reachable_v2(V)";
  recursive_query_thread (&q);
  g_assert_cmpint (q.rc, ==, WYRELOG_E_OK);
  g_assert_nonnull (strstr (q.json, "\"rows\":[]"));
  g_clear_pointer (&q.json, g_free);
  q.stored_only = FALSE;
  recursive_query_thread (&q);
  g_assert_cmpint (q.rc, ==, WYRELOG_E_OK);
  g_assert_nonnull (strstr (q.json, "\"row_count\":1"));
  g_assert_nonnull (strstr (q.json, "\"rows\":[{\"V\":42}]"));
  g_clear_pointer (&q.json, g_free);
  recursive_clear (&f);
}

typedef struct
{
  WylEngine *engine;
  RecursiveImage *image;
} RecursiveEngineImage;

static void
recursive_engine_capture (const gchar *relation, const gint64 *row,
    guint width, gpointer data)
{
  RecursiveEngineImage *capture = data;
  recursive_capture (capture->engine, relation, row, width, capture->image);
}

static void
test_recursive_restore_model (void)
{
  RecursiveFixture f;
  recursive_init (&f, recursive_linear);
  for (guint i = 0; i < 4; i++)
    g_free (recursive_mutate (&f, "tenant-a", "recursive", "edge",
        WYL_FACT_STORE_OP_ASSERT, i, (i + 1) % 4));
  g_free (recursive_mutate (&f, "tenant-a", "recursive", "edge",
      WYL_FACT_STORE_OP_RETRACT, 1, 2));
  gboolean expected[REC_N][REC_N];
  wyl_test_recursive_closure (f.edges, expected);
  recursive_assert_closure (&f);
  g_clear_object (&f.handle);
  g_autoptr (wyl_policy_store_t) policy = NULL;
  g_assert_cmpint (wyl_policy_store_open (f.path, &policy), ==, WYRELOG_E_OK);
  g_autofree gchar *storage = lookup_graph_storage_path (policy, "tenant-a", "recursive");
  g_autofree gchar *path = g_build_filename (storage, "facts.duckdb", NULL);
  /* A stopped-writer artifact copy, opened through the same supplied-store
   * restore replay contract; secure stage-reader coverage lives separately. */
  g_autofree gchar *copy = g_build_filename (f.root, "restored.duckdb", NULL);
  g_autofree gchar *bytes = NULL;
  gsize length = 0;
  g_assert_true (g_file_get_contents (path, &bytes, &length, NULL));
  g_assert_true (g_file_set_contents (copy, bytes, length, NULL));
  g_autoptr (wyl_fact_store_t) store = NULL;
  g_assert_cmpint (wyl_fact_store_open (copy, &store), ==, WYRELOG_E_OK);
  wyl_policy_fact_graph_info_t info = {
    .tenant_id = "tenant-a", .graph_id = "recursive", .schema_version = 1,
    .sealed = TRUE,
  };
  info.sealed = FALSE;
  g_autoptr (WylEngine) engine = NULL;
  g_assert_cmpint (wyl_fact_replay_open_graph_engine_with_store_for_test (
        policy, store, &info, &engine), ==, WYRELOG_E_OK);
  g_autofree gchar *wire = wyl_fact_replay_wirelog_relation_name ("shop.ns", "reachable");
  g_autofree gchar *observed = g_strconcat (wire, "_observed", NULL);
  for (guint repeat = 0; repeat < 2; repeat++) {
    RecursiveImage image = { .relation = observed };
    RecursiveEngineImage capture = { engine, &image };
    g_assert_cmpint (wyl_engine_snapshot (engine, observed, recursive_engine_capture,
        &capture), ==, WYRELOG_E_OK);
    for (guint a = 0; a < REC_N; a++)
      for (guint b = 0; b < REC_N; b++)
        g_assert_cmpint (image.rows[a][b], ==, expected[a][b]);
  }
  g_clear_pointer (&engine, wyl_engine_close);
  g_assert_cmpint (wyl_policy_store_seal_fact_graph (policy, "tenant-a",
      "recursive"), ==, WYRELOG_E_OK);
  WylPolicyFactBackupSnapshot *backup = NULL;
  g_assert_cmpint (wyl_policy_store_read_fact_backup_snapshot (policy,
      "tenant-a", &backup), ==, WYRELOG_E_OK);
  const gchar *digest = NULL;
  for (guint i = 0; i < backup->graphs->len; i++) {
    const WylPolicyFactBackupGraphSnapshot *g = g_ptr_array_index (backup->graphs, i);
    if (g_str_equal (g->authority->graph_id, "recursive"))
      digest = g->active_schema_digest;
  }
  g_assert_nonnull (digest);
  info.sealed = TRUE;
  RestoreReplayCall call = { .policy = policy, .store = store,
                             .graph_info = &info, .expected_schema_digest = digest };
  gint before = wyl_engine_fact_snapshot_count_for_test ();
  g_assert_cmpint (run_restore_replay_job (&call), ==, WYRELOG_E_OK);
  g_assert_cmpstr (call.observed_schema_digest, ==, digest);
  g_assert_cmpint (wyl_engine_fact_snapshot_count_for_test (), ==, before);
  g_free (call.observed_schema_digest);
  wyl_policy_fact_backup_snapshot_free (backup);
  g_clear_pointer (&store, wyl_fact_store_close);
  g_clear_pointer (&policy, wyl_policy_store_close);
  recursive_clear (&f);
}

static void
test_recursive_stratified_negation (void)
{
  RecursiveFixture f;
  recursive_init (&f, "p(X,Y):-edge(X,Y).\n"
      "p(X,Z):-p(X,Y),edge(Y,Z).\n"
      "reachable(X,Y):-p(X,Y),!blocked(X,Y).");
  for (guint i = 0; i < 8; i++)
    g_free (recursive_mutate (&f, "tenant-a", "recursive", "edge",
        WYL_FACT_STORE_OP_ASSERT, i, i + 1));
  recursive_assert_closure (&f);
  g_autofree gchar *blocked = recursive_mutate (&f, "tenant-a", "recursive",
          "blocked", WYL_FACT_STORE_OP_ASSERT, 0, 8);
  gboolean expected[REC_N][REC_N];
  wyl_test_recursive_closure (f.edges, expected);
  expected[0][8] = FALSE;
  recursive_assert_set (&f, "tenant-a", "recursive", "reachable", expected);
  recursive_restart (&f);
  recursive_assert_set (&f, "tenant-a", "recursive", "reachable", expected);
  recursive_forget (&f, blocked, "blocked");
  recursive_assert_closure (&f);
  g_free (recursive_mutate (&f, "tenant-a", "recursive", "edge",
      WYL_FACT_STORE_OP_RETRACT, 3, 4));
  recursive_assert_closure (&f);
  recursive_clear (&f);
}

#ifdef WL_SESSION_TEST_HOOKS
extern uint32_t wl_columnar_eval_serial_test_iteration_limit;
extern uint32_t wl_columnar_session_test_iteration_limit;

static void
test_recursive_lazy_retry (void)
{
  RecursiveFixture f;
  recursive_init (&f, "p(X,Y):-edge(X,Y).\nreachable(X,Y):-p(X,Y).\n"
      "p(X,Z):-reachable(X,Y),edge(Y,Z).");
  for (guint i = 0; i < 13; i++)
    g_free (recursive_mutate (&f, "tenant-a", "recursive", "edge",
        WYL_FACT_STORE_OP_ASSERT, i, i + 1));
  WylFactGraphRuntimeStatus before = { 0 }, after = { 0 };
  g_assert_cmpint (wyl_handle_get_fact_graph_runtime_status (f.handle,
      "tenant-a", "recursive", &before), ==, WYRELOG_E_OK);
  /* Both base and derived snapshots evaluate the entire program. No partial
   * JSON escapes an actual provider cap; the same published engine retries. */
  const gchar *queries[] = { "edge(X,Y)", "reachable(X,Y)" };
  for (guint i = 0; i < G_N_ELEMENTS (queries); i++) {
    wl_columnar_eval_serial_test_iteration_limit = 1;
    wl_columnar_session_test_iteration_limit = 1;
    RecursiveQuery q = { .handle = f.handle, .query = queries[i], .allow = TRUE };
    recursive_query_thread (&q);
    wl_columnar_eval_serial_test_iteration_limit = 0;
    wl_columnar_session_test_iteration_limit = 0;
    g_assert_cmpint (q.rc, ==, WYRELOG_E_EXEC);
    g_assert_null (q.json);
    g_assert_false (q.required);
  }
  recursive_assert_closure (&f);
  recursive_assert_closure (&f);
  g_assert_cmpint (wyl_handle_get_fact_graph_runtime_status (f.handle,
      "tenant-a", "recursive", &after), ==, WYRELOG_E_OK);
  g_assert_cmpuint (after.engine_generation, ==, before.engine_generation);
  g_assert_cmpuint (after.active_engine_calls, ==, 0);
  g_assert_cmpuint (after.active_snapshots, ==, 0);
  wyl_fact_graph_runtime_status_clear (&before);
  wyl_fact_graph_runtime_status_clear (&after);
  recursive_clear (&f);
}
#endif

static wyrelog_error_t
recursive_evaluation_barrier (WylEngine *engine, gpointer data)
{
  (void) engine;
  RecursiveBarrier *b = data;
  recursive_barrier_enter (b);
  return b->fail ? WYRELOG_E_EXEC : WYRELOG_E_OK;
}

typedef struct
{
  WylHandle *handle;
  wyrelog_error_t rc;
} RecursiveSeal;

static gpointer
recursive_seal_thread (gpointer data)
{
  RecursiveSeal *s = data;
  g_autoptr (WylServiceAuthWriteLease) lease = NULL;
  s->rc = wyl_service_auth_authority_acquire_write (
    wyl_handle_get_service_auth_authority (s->handle), s->handle, NULL, &lease);
  if (s->rc != WYRELOG_E_OK)
    return NULL;
  const wyl_policy_fact_graph_info_t info = {
    .tenant_id = "tenant-a", .graph_id = "recursive",
  };
  WylFactGraphSealOutcome outcome = { 0 };
  s->rc = wyl_handle_seal_fact_graph (s->handle, lease, &info,
          20 * G_TIME_SPAN_SECOND, &outcome);
  wyl_fact_graph_seal_outcome_clear (&outcome);
  return NULL;
}

static void
test_recursive_query_seal_barrier (void)
{
  for (guint fail = 0; fail < 2; fail++) {
    RecursiveFixture f;
    recursive_init (&f, recursive_linear);
    g_free (recursive_mutate (&f, "tenant-a", "recursive", "edge",
        WYL_FACT_STORE_OP_ASSERT, 0, 1));
    RecursiveBarrier barrier;
    recursive_barrier_init (&barrier);
    barrier.fail = fail;
    wyl_engine_set_fact_snapshot_hook_for_test (recursive_evaluation_barrier,
        &barrier);
    RecursiveQuery q = { .handle = f.handle, .query = "reachable(X,Y)",
                         .allow = TRUE };
    GThread *reader = g_thread_new ("recursive-query", recursive_query_thread, &q);
    recursive_barrier_wait (&barrier);
    RecursiveSeal seal = { .handle = f.handle };
    GThread *writer = g_thread_new ("recursive-seal", recursive_seal_thread, &seal);
    gboolean closed = FALSE;
    gint64 deadline = g_get_monotonic_time () + 10 * G_TIME_SPAN_SECOND;
    do {
      WylFactGraphRuntimeStatus status = { 0 };
      g_assert_cmpint (wyl_handle_get_fact_graph_runtime_status (f.handle,
          "tenant-a", "recursive", &status), ==, WYRELOG_E_OK);
      closed = status.admission == WYL_FACT_GRAPH_ADMISSION_CLOSED;
      if (closed) {
        g_assert_cmpuint (status.active_engine_calls, ==, 1);
        g_assert_cmpuint (status.active_snapshots, ==, 1);
      }
      wyl_fact_graph_runtime_status_clear (&status);
      if (!closed) g_thread_yield ();
    } while (!closed && g_get_monotonic_time () < deadline);
    g_assert_true (closed); /* observed barrier, not a timing assumption */
    gint before = wyl_engine_fact_snapshot_count_for_test ();
    g_autofree gchar *wire = wyl_fact_replay_wirelog_relation_name ("shop.ns", "reachable");
    g_autofree gchar *observed = g_strconcat (wire, "_observed", NULL);
    RecursiveImage image = { .relation = observed };
    g_assert_cmpint (wyl_handle_snapshot_fact_graph_relation (f.handle,
        "tenant-a", "recursive", observed, recursive_capture, &image), !=,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_engine_fact_snapshot_count_for_test (), ==, before);
    recursive_barrier_release (&barrier);
    g_thread_join (reader);
    g_thread_join (writer);
    wyl_engine_set_fact_snapshot_hook_for_test (NULL, NULL);
    recursive_barrier_clear (&barrier);
    g_assert_cmpint (seal.rc, ==, WYRELOG_E_OK);
    g_assert_cmpint (q.rc, ==, fail ? WYRELOG_E_EXEC : WYRELOG_E_OK);
    if (fail) g_assert_null (q.json);
    else g_assert_nonnull (strstr (q.json, "\"rows\":[{\"X\":\"v0\",\"Y\":\"v1\"}]"));
    g_clear_pointer (&q.json, g_free);
    before = wyl_engine_fact_snapshot_count_for_test ();
    recursive_query_thread (&q);
    g_assert_cmpint (q.rc, !=, WYRELOG_E_OK);
    g_assert_null (q.json);
    g_assert_cmpint (wyl_engine_fact_snapshot_count_for_test (), ==, before);
    WylFactTenantAdmissionState state;
    guint readers = 99, waiters = 99;
    g_assert_cmpint (wyl_handle_get_fact_tenant_admission_for_test (f.handle,
        "tenant-a", &state, &readers, &waiters), ==, WYRELOG_E_OK);
    g_assert_cmpuint (readers, ==, 0);
    g_assert_cmpuint (waiters, ==, 0);
    recursive_clear (&f);
  }
}

static void
test_recursive_pack_activation (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root (
    "wyl-recursive-activation-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *path = g_build_filename (root, "policy.sqlite", NULL);
  g_autoptr (wyl_policy_store_t) policy = NULL;
  g_assert_cmpint (wyl_policy_store_open (path, &policy), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
  create_graph_with_schema (policy, root, "tenant-a", "orders");
  append_order_batches (policy, root, "tenant-a", "orders");
  const wyl_policy_fact_graph_info_t graph = {
    .tenant_id = "tenant-a", .graph_id = "orders",
  };
  const gchar *pack = "orders-rel(O,A,E):-orders-rel(O,A,E).";
  wyl_policy_fact_rule_pack_info_t info = { 0 };
  wyl_fact_rule_pack_rejection_t rejection = { 0 };
  g_assert_cmpint (wyl_fact_replay_register_rule_pack (policy, &graph,
      pack, strlen (pack), &info, &rejection), ==, WYRELOG_E_OK);
  g_assert_cmpuint (info.pack_version, ==, 1);
  g_autoptr (WylEngine) engine = NULL;
  g_assert_cmpint (wyl_fact_replay_open_graph_engine (policy, root, &graph,
      &engine), ==, WYRELOG_E_OK);
  g_assert_true (wyl_engine_has_fact_rule_pack (engine));
  wyl_policy_fact_rule_pack_info_clear (&info);
  g_clear_object (&engine);
  g_clear_pointer (&policy, wyl_policy_store_close);
  remove_tree (root);
}

static void
test_register_rule_pack_checks_then_stores (void)
{
  TEST ("a rule pack is checked against the graph, then stored canonically");
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-fact-rule-pack-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);
  g_autoptr (wyl_policy_store_t) policy = NULL;
  g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
  create_graph_with_schema (policy, root, "tenant-a", "orders");
  const wyl_policy_fact_relation_schema_column_t big_columns[] = {
    {"order_id", "symbol", FALSE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t big = make_schema ("tenant-a",
          "orders", big_columns, G_N_ELEMENTS (big_columns));
  big.relation_name = "big";
  g_assert_cmpint (wyl_policy_store_register_fact_relation_schema (policy,
      &big), ==, WYRELOG_E_OK);

  const wyl_policy_fact_graph_info_t graph = {
    .tenant_id = "tenant-a",
    .graph_id = "orders",
  };
  const gchar *pack = "# large orders\n"
      "big(O) :- orders-rel(O, Amount, true).  # expedited\n"
      "  big(O) :- orders-rel(O, 22, false).\r\n";
  const gchar *const stored[] = {
    "big(O):-orders-rel(O,Amount,true).",
    "big(O):-orders-rel(O,22,false).",
    NULL,
  };
  wyl_policy_fact_rule_pack_info_t info = { 0 };
  wyl_fact_rule_pack_rejection_t rejection = { 0 };
  g_assert_cmpint (wyl_fact_replay_register_rule_pack (policy, &graph, pack,
      strlen (pack), &info, &rejection), ==, WYRELOG_E_OK);
  g_assert_cmpint (rejection.reason, ==, WYL_FACT_RULE_PACK_REJECT_NONE);
  g_assert_cmpuint (info.pack_version, ==, 1);
  g_assert_cmpuint (info.n_rules, ==, 2);
  g_assert_true (g_strv_equal ((const gchar * const *) info.rules, stored));
  guint8 digest[WYL_POLICY_FACT_RULE_PACK_DIGEST_SIZE];
  g_assert_cmpint (wyl_policy_fact_rule_pack_digest (stored, 2, digest), ==,
      WYRELOG_E_OK);
  g_assert_cmpmem (info.digest, sizeof info.digest, digest, sizeof digest);
  wyl_policy_fact_rule_pack_info_clear (&info);
  assert_stored_rule_pack (policy, "orders", 1, stored);
  append_order_batches (policy, root, "tenant-a", "orders");
  /* Unsafe negative recursion still preserves the stored identity. */
  const gchar *recursive_packs[] = {
    "big(O):-orders-rel(O,_,_),!big(O).",
    "big(O):-orders-rel(O,_,_).\n"
    "orders-rel(O,22,false):-big(O),!orders-rel(O,22,false).",
  };
  for (guint i = 0; i < G_N_ELEMENTS (recursive_packs); i++) {
    const gchar *recursive = recursive_packs[i];
    g_assert_cmpint (wyl_fact_replay_register_rule_pack (policy, &graph,
        recursive, strlen (recursive), &info, &rejection), ==, WYRELOG_E_POLICY);
    g_assert_cmpint (rejection.reason, ==, WYL_FACT_RULE_PACK_REJECT_NEGATIVE_CYCLE);
    g_assert_cmpuint (rejection.rule_index, ==, i + 1);
    g_assert_cmpuint (rejection.n_cycle_rules, ==, i + 1);
    g_assert_cmpuint (info.pack_version, ==, 0);
    g_assert_null (info.rules);
    wyl_fact_rule_pack_rejection_clear (&rejection);
    assert_stored_rule_pack (policy, "orders", 1, stored);
    g_assert_cmpint (wyl_policy_store_load_fact_rule_pack (policy, "tenant-a",
        "orders", &info), ==, WYRELOG_E_OK);
    g_assert_cmpmem (info.digest, sizeof info.digest, digest, sizeof digest);
    wyl_policy_fact_rule_pack_info_clear (&info);
  }
  /* The head has no batches. Its only row is derived by the stored rules. */
  g_autoptr (WylEngine) derived_engine = NULL;
  g_assert_cmpint (wyl_fact_replay_open_graph_engine (policy, root, &graph,
      &derived_engine), ==, WYRELOG_E_OK);
  assert_rule_result_count (derived_engine, "big", 1);

  /* The second rule reads a relation the graph does not have. */
  const gchar *unknown = "big(O) :- orders-rel(O, _, _).\n"
      "big(O) :- refunds(O).\n";
  info.pack_version = 7;
  g_assert_cmpint (wyl_fact_replay_register_rule_pack (policy, &graph,
      unknown, strlen (unknown), &info, &rejection), ==, WYRELOG_E_POLICY);
  g_assert_cmpuint (info.pack_version, ==, 0);
  g_assert_null (info.rules);
  g_assert_cmpstr (wyl_fact_rule_pack_reject_name (rejection.reason), ==,
      "rule_pack_unknown_relation");
  g_assert_cmpuint (rejection.rule_index, ==, 2);
  g_assert_cmpuint (rejection.atom_index, ==, 1);
  wyl_fact_rule_pack_rejection_clear (&rejection);

  /* A pack of comments compiles to nothing, which is not a pack. */
  const gchar *empty = "# nothing yet\n";
  g_assert_cmpint (wyl_fact_replay_register_rule_pack (policy, &graph, empty,
      strlen (empty), &info, &rejection), ==, WYRELOG_E_POLICY);
  g_assert_cmpstr (wyl_fact_rule_pack_reject_name (rejection.reason), ==,
      "rule_pack_empty");
  g_assert_cmpuint (rejection.rule_index, ==, 0);
  wyl_fact_rule_pack_rejection_clear (&rejection);
  assert_stored_rule_pack (policy, "orders", 1, stored);

  /* A replacement is a new version. */
  const gchar *replacement = "big(O) :- orders-rel(O, _, _).";
  const gchar *const replaced[] = { "big(O):-orders-rel(O,_,_).", NULL };
  g_assert_cmpint (wyl_fact_replay_register_rule_pack (policy, &graph,
      replacement, strlen (replacement), &info, &rejection), ==,
      WYRELOG_E_OK);
  g_assert_cmpuint (info.pack_version, ==, 2);
  wyl_policy_fact_rule_pack_info_clear (&info);
  assert_stored_rule_pack (policy, "orders", 2, replaced);

  const wyl_policy_fact_graph_info_t missing = {
    .tenant_id = "tenant-a",
    .graph_id = "missing",
  };
  g_assert_cmpint (wyl_fact_replay_register_rule_pack (policy, &missing,
      replacement, strlen (replacement), &info, &rejection), ==,
      WYRELOG_E_NOT_FOUND);
  g_assert_cmpint (rejection.reason, ==, WYL_FACT_RULE_PACK_REJECT_NONE);
  g_assert_cmpint (wyl_fact_replay_register_rule_pack (policy, &graph, NULL,
      0, &info, &rejection), ==, WYRELOG_E_INVALID);

  /* An acyclic chain, safe negation and escaped constants execute together.
   * Neither intermediate nor excluded has any durable batch. */
  big.relation_name = "intermediate";
  g_assert_cmpint (wyl_policy_store_register_fact_relation_schema (policy,
      &big), ==, WYRELOG_E_OK);
  big.relation_name = "excluded";
  g_assert_cmpint (wyl_policy_store_register_fact_relation_schema (policy,
      &big), ==, WYRELOG_E_OK);
  const gchar *chain =
      "intermediate(O):-orders-rel(O,_,_).\n"
      "big(\"quote\\\"slash\\\\\"):-intermediate(O),!excluded(O).";
  g_assert_cmpint (wyl_fact_replay_register_rule_pack (policy, &graph,
      chain, strlen (chain), &info, &rejection), ==, WYRELOG_E_OK);
  wyl_policy_fact_rule_pack_info_clear (&info);
  create_graph_with_schema (policy, root, "tenant-b", "orders");
  append_order_batches (policy, root, "tenant-b", "orders");
  g_clear_pointer (&policy, wyl_policy_store_close);
  const WylHandleOpenOptions options = {
    .policy_store_path = policy_path, .fact_root = root,
  };
  g_autoptr (WylHandle) handle = NULL;
  g_assert_cmpint (wyl_handle_open_with_options (&options, &handle), ==,
      WYRELOG_E_OK);
  assert_guarded_rule_count (handle, FALSE, 0);
  assert_guarded_rule_count (handle, TRUE, 1);
  assert_handle_replayed_order_b_only (handle, "tenant-b", "orders");

  /* Invalid but correctly digested stored packs fail graph-locally. A failed
   * replacement keeps the previous engine and its inference requirement. */
  wyl_policy_store_t *live = wyl_handle_get_policy_store (handle);
  const gchar *invalid[] = {
    "big(O):-missing(O).", "big(O):-orders-rel(O,_,_),!big(O).",
    "big(O) :- orders-rel(O,_,_).", "big(O):-orders-rel(O,_).",
    "big(O):-orders-rel(O,true,_).",
  };
  for (guint i = 0; i < G_N_ELEMENTS (invalid); i++) {
    guint32 version = 0;
    g_assert_cmpint (wyl_policy_store_register_fact_rule_pack (live,
        "tenant-a", "orders", &invalid[i], 1, &version), ==, WYRELOG_E_OK);
    WylFactGraphRuntimeStatus status = { 0 };
    g_assert_cmpint (wyl_handle_refresh_fact_graph (handle, &graph, &status),
        !=, WYRELOG_E_OK);
    g_assert_true (status.queryable);
    wyl_fact_graph_runtime_status_clear (&status);
    assert_guarded_rule_count (handle, FALSE, 0);
    assert_guarded_rule_count (handle, TRUE, 1);
    assert_handle_replayed_order_b_only (handle, "tenant-b", "orders");
  }
  /* A recursive latest version now survives restart, with the other tenant
   * remaining independent and canonical stored identity unchanged. */
  const gchar *recursive_latest[] = {
    "big(O):-orders-rel(O,_,_).", "big(O):-big(O).",
  };
  guint32 recursive_version = 0;
  g_assert_cmpint (wyl_policy_store_register_fact_rule_pack (live, "tenant-a",
      "orders", recursive_latest, 2, &recursive_version), ==, WYRELOG_E_OK);
  g_clear_object (&handle);
  g_assert_cmpint (wyl_handle_open_with_options (&options, &handle), ==,
      WYRELOG_E_OK);
  GraphGenerations bad = capture_generations (handle, "tenant-a", "orders");
  g_assert_true (bad.queryable);
  assert_guarded_rule_count (handle, TRUE, 1);
  assert_handle_replayed_order_b_only (handle, "tenant-b", "orders");
  live = wyl_handle_get_policy_store (handle);
  const gchar *const recursive_stored[] = {
    recursive_latest[0], recursive_latest[1], NULL,
  };
  assert_stored_rule_pack (live, "orders", recursive_version, recursive_stored);
  const gchar *no_match = "big(O):-orders-rel(O,999,false).";
  g_assert_cmpint (wyl_fact_replay_register_rule_pack (live, &graph,
      no_match, strlen (no_match), &info, &rejection), ==, WYRELOG_E_OK);
  wyl_policy_fact_rule_pack_info_clear (&info);
  WylFactGraphRuntimeStatus recovered = { 0 };
  g_assert_cmpint (wyl_handle_refresh_fact_graph (handle, &graph, &recovered),
      ==, WYRELOG_E_OK);
  wyl_fact_graph_runtime_status_clear (&recovered);
  assert_guarded_rule_count (handle, TRUE, 0);
  g_autoptr (WylFactGraphRuntimeManager) manager =
      wyl_handle_fact_graph_runtime_ref (handle);
  WylFactGraphKey pin_key = { 0 };
  g_assert_cmpint (wyl_fact_graph_key_init (&pin_key, "tenant-a", "orders"),
      ==, WYRELOG_E_OK);
  g_autoptr (WylFactGraphSnapshot) pinned = NULL;
  g_assert_cmpint (wyl_fact_graph_runtime_manager_acquire_snapshot (manager,
      &pin_key, &pinned), ==, WYRELOG_E_OK);
  wyl_fact_graph_key_clear (&pin_key);
  g_assert_cmpint (wyl_fact_replay_register_rule_pack (live, &graph,
      chain, strlen (chain), &info, &rejection), ==, WYRELOG_E_OK);
  wyl_policy_fact_rule_pack_info_clear (&info);
  g_assert_cmpint (wyl_handle_refresh_fact_graph (handle, &graph, &recovered),
      ==, WYRELOG_E_OK);
  wyl_fact_graph_runtime_status_clear (&recovered);
  assert_guarded_rule_count (handle, TRUE, 1);
  g_assert_cmpint (wyl_fact_graph_snapshot_use (pinned,
      assert_pinned_rule_count, GUINT_TO_POINTER (0)), ==, WYRELOG_E_OK);
  g_clear_pointer (&pinned, wyl_fact_graph_snapshot_unref);
  g_clear_pointer (&manager, wyl_fact_graph_runtime_manager_unref);
  /* Replacing durable policy after replay captured its SQL snapshot cannot
   * mix new rules with the old captured schemas. The next replay sees it. */
  RulePackReplacement replacement_during_replay = { .policy = live };
  wyl_fact_replay_store_set_before_execute_test_hook (replace_pack_during_replay,
      &replacement_during_replay);
  g_autoptr (WylEngine) captured_engine = NULL;
  g_assert_cmpint (wyl_fact_replay_open_graph_engine (live, root, &graph,
      &captured_engine), ==, WYRELOG_E_OK);
  wyl_fact_replay_store_set_before_execute_test_hook (NULL, NULL);
  g_assert_true (replacement_during_replay.replaced);
  assert_rule_result_count (captured_engine, "big", 1);
  g_clear_object (&captured_engine);
  g_assert_cmpint (wyl_fact_replay_open_graph_engine (live, root, &graph,
      &captured_engine), ==, WYRELOG_E_OK);
  assert_rule_result_count (captured_engine, "big", 0);
  g_clear_object (&captured_engine);
  /* A previously opened engine remains a coherent, independent generation. */
  assert_rule_result_count (derived_engine, "big", 1);
  g_clear_object (&handle);
  g_clear_object (&derived_engine);
  remove_tree (root);
}

static wyrelog_error_t
delete_test_authorize (gpointer data, const gchar *actor, gboolean *admin)
{
  (void) data; (void) actor; *admin = FALSE; return WYRELOG_E_OK;
}

static wyrelog_error_t
delete_test_validate (gpointer data)
{
  (void) data; return WYRELOG_E_OK;
}

static wyrelog_error_t
delete_test_checkpoint (const gchar *point, gpointer data)
{
  return g_strcmp0 (point, data) == 0 ? WYRELOG_E_IO : WYRELOG_E_OK;
}

static wyrelog_error_t
user_delete_test_authorize (gpointer data, const gchar *actor, gboolean *admin)
{
  (void) data; (void) actor; *admin = TRUE; return WYRELOG_E_OK;
}

static gpointer
tenant_seal_scope_writer (gpointer data)
{
  SealBarrierHold *hold = data;
  g_autoptr (WylServiceAuthWriteLease) write = NULL;
  hold->result = wyl_service_auth_authority_acquire_write (
    wyl_handle_get_service_auth_authority (hold->handle), hold->handle, NULL, &write);
  WylTenantSealCoordination *scope = NULL;
  if (hold->result == WYRELOG_E_OK)
    hold->result = wyl_handle_tenant_seal_prepare (hold->handle, write, "tenant-a", &scope);
  wyrelog_error_t cleanup = wyl_handle_tenant_seal_finish (scope, WYL_DURABLE_COMMIT_NOT_COMMITTED);
  if (hold->result == WYRELOG_E_OK) hold->result = cleanup;
  return NULL;
}

static void
assert_tenant_seal_scope_waits_for_snapshot (WylHandle *handle)
{
  SealBarrierHold reader = {.handle = handle};
  SealBarrierHold writer = {.handle = handle};
  g_mutex_init (&reader.mutex);
  g_cond_init (&reader.changed);
  GThread *read_thread = g_thread_new ("held-snapshot", seal_barrier_holder, &reader);
  g_mutex_lock (&reader.mutex);
  gint64 deadline = g_get_monotonic_time () + 5 * G_TIME_SPAN_SECOND;
  while (!reader.inside && g_cond_wait_until (&reader.changed, &reader.mutex, deadline));
  g_assert_true (reader.inside);
  g_mutex_unlock (&reader.mutex);
  GThread *write_thread = g_thread_new ("tenant-seal-scope", tenant_seal_scope_writer, &writer);
  guint readers = 0, waiters = 0;
  WylFactTenantAdmissionState state;
  deadline = g_get_monotonic_time () + 5 * G_TIME_SPAN_SECOND;
  do {
    g_assert_cmpint (wyl_handle_get_fact_tenant_admission_for_test (handle, "tenant-a", &state, &readers, &waiters), ==, WYRELOG_E_OK);
    if (waiters > 0) break;
    g_usleep (1000);
  } while (g_get_monotonic_time () < deadline);
  g_assert_cmpuint (readers, ==, 1);
  g_assert_cmpuint (waiters, ==, 1);
  g_mutex_lock (&reader.mutex);
  reader.release = TRUE;
  g_cond_broadcast (&reader.changed);
  g_mutex_unlock (&reader.mutex);
  g_thread_join (read_thread);
  g_thread_join (write_thread);
  g_assert_cmpint (reader.result, ==, WYRELOG_E_OK);
  g_assert_cmpint (writer.result, ==, WYRELOG_E_OK);
  g_cond_clear (&reader.changed);
  g_mutex_clear (&reader.mutex);
  assert_handle_replayed_order_b_only (handle, "tenant-a", "orders");
}

static void
test_tenant_seal_scope_outcomes (void)
{
  g_autofree gchar *root = wyl_test_make_secure_fact_root ("wyl-tenant-seal-scope-XXXXXX", NULL);
  g_autofree gchar *path = g_build_filename (root, "policy.sqlite", NULL);
  {
    g_autoptr (wyl_policy_store_t) store = NULL;
    g_assert_cmpint (wyl_policy_store_open (path, &store), ==, WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
    create_graph_with_schema (store, root, "tenant-a", "orders");
    append_order_batches (store, root, "tenant-a", "orders");
  }
  const WylHandleOpenOptions options = {.policy_store_path = path, .fact_root = root};
  g_autoptr (WylHandle) handle = NULL;
  g_assert_cmpint (wyl_handle_open_with_options (&options, &handle), ==, WYRELOG_E_OK);
  assert_handle_replayed_order_b_only (handle, "tenant-a", "orders");
  assert_tenant_seal_scope_waits_for_snapshot (handle);
  const WylDurableCommitState outcomes[] = {
    WYL_DURABLE_COMMIT_NOT_COMMITTED, WYL_DURABLE_COMMIT_COMMITTED,
    WYL_DURABLE_COMMIT_UNCERTAIN, WYL_DURABLE_COMMIT_NOT_COMMITTED
  };
  for (guint i = 0; i < G_N_ELEMENTS (outcomes); i++) {
    g_autoptr (WylServiceAuthWriteLease) write = NULL;
    g_assert_cmpint (wyl_service_auth_authority_acquire_write (
          wyl_handle_get_service_auth_authority (handle), handle, NULL, &write), ==, WYRELOG_E_OK);
    WylTenantSealCoordination *scope = NULL;
    g_assert_cmpint (wyl_handle_tenant_seal_prepare (handle, write, "tenant-a", &scope), ==, WYRELOG_E_OK);
    g_assert_nonnull (scope);
    g_assert_cmpint (wyl_handle_tenant_seal_finish (scope, outcomes[i]), ==, WYRELOG_E_OK);
    g_clear_pointer (&write, wyl_service_auth_write_lease_free);
    if (i < 2)
      assert_handle_replayed_order_b_only (handle, "tenant-a", "orders");
    else {
      /* An uncertain outcome closes admission; a later rollback must preserve
       * that pre-existing closure rather than reopening the graph. */
      g_autofree gchar *relation = wyl_fact_replay_wirelog_relation_name ("shop.ns", "orders-rel");
      g_autofree gchar *observed = g_strdup_printf ("%s_observed", relation);
      SnapshotProbe probe = {observed, 0, FALSE};
      g_assert_cmpint (wyl_handle_snapshot_fact_graph_relation (handle, "tenant-a", "orders", observed, handle_snapshot_cb, &probe), !=, WYRELOG_E_OK);
      g_assert_cmpuint (probe.count, ==, 0);
    }
  }
  g_clear_object (&handle);
  remove_tree (root);
}

static void
test_user_delete_restart (void)
{
  const gchar *faults[] = {"user_child_prepared", "before_user_commit", "after_user_commit",
                           "before_unlink", "after_unlink", "before_journal_complete", "user_child_cleaned"};
  for (guint i = 0; i < G_N_ELEMENTS (faults); i++) {
    g_test_message ("User cascade restart checkpoint: %s", faults[i]);
    g_autofree gchar *root = wyl_test_make_secure_fact_root ("wyl-user-delete-XXXXXX", NULL);
    g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite", NULL);
    g_autofree gchar *storage_a = NULL;
    g_autofree gchar *storage_b = NULL;
    {
      g_autoptr (wyl_policy_store_t) policy = NULL;
      g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==, WYRELOG_E_OK);
      g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
      register_test_human (policy, "admin");
      g_assert_cmpint (wyl_policy_store_grant_role_membership (policy, "admin", "wr.system_admin", "__wr_default"), ==, WYRELOG_E_OK);
      const gchar *tenants[] = {"tenant-a", "tenant-b"};
      for (guint t = 0; t < G_N_ELEMENTS (tenants); t++) {
        create_graph_with_schema (policy, root, tenants[t], "orders");
        if (t == 0)
          append_order_batches (policy, root, tenants[t], "orders");
        WylPolicyAuthorityMutationResult result;
        g_assert_cmpint (wyl_policy_store_reconcile_tenant_authority (policy, tenants[t], WYL_POLICY_TENANT_LIFECYCLE_SEALED, 0, 0, &result), ==, WYRELOG_E_OK);
        g_assert_cmpint (result, ==, WYL_POLICY_AUTHORITY_MUTATION_APPLIED);
      }
      storage_a = lookup_graph_storage_path (policy, "tenant-a", "orders");
      storage_b = lookup_graph_storage_path (policy, "tenant-b", "orders");
    }
    WylHandleOpenOptions options = {.policy_store_path=policy_path,.fact_root=root};
    g_autoptr (WylHandle) handle = NULL;
    g_assert_cmpint (wyl_handle_open_with_options (&options, &handle), ==, WYRELOG_E_OK);
    gchar request[WYL_REQUEST_ID_STRING_BUF];
    g_assert_cmpint (wyl_request_id_new (request, sizeof request), ==, WYRELOG_E_OK);
    WylTenantDeleteRuntime runtime = {.authorize=user_delete_test_authorize,.validate=delete_test_validate,
                                      .checkpoint=delete_test_checkpoint,.data=(gpointer) faults[i]};
    g_auto (WylUserDeletePreview) preview = {0};
    g_assert_cmpint (wyl_handle_user_preview (handle, "tenant-owner", "admin", &runtime, &preview), ==, WYRELOG_E_OK);
    g_assert_cmpuint (preview.tenants->len, ==, 2);
    g_assert_cmpuint (preview.data_bytes, >, 0);
    g_auto (WylUserOperation) operation = {0};
    g_assert_cmpint (wyl_handle_user_mutate (handle, "tenant-owner", "admin", "delete", request,
        preview.fingerprint, &runtime, &operation), ==, WYRELOG_E_IO);
    g_clear_object (&handle);
    g_assert_cmpint (wyl_handle_open_with_options (&options, &handle), ==, WYRELOG_E_OK);
    wyl_policy_store_t *policy = wyl_handle_get_policy_store (handle);
    gboolean exists = FALSE;
    g_assert_cmpint (wyl_policy_store_tenant_exists (policy, "tenant-a", &exists), ==, WYRELOG_E_OK);
    g_assert_cmpint (exists, ==, i < 2);
    g_assert_cmpint (wyl_policy_store_tenant_exists (policy, "tenant-b", &exists), ==, WYRELOG_E_OK);
    g_assert_cmpint (exists, ==, i < 2);
    g_assert_cmpint (g_file_test (storage_a, G_FILE_TEST_IS_DIR), ==, i < 2);
    g_assert_cmpint (g_file_test (storage_b, G_FILE_TEST_IS_DIR), ==, i < 2);
    wyl_user_operation_clear (&operation);
    if (i < 2) {
      g_assert_cmpint (wyl_policy_store_user_operation_read (policy, request, &operation), ==, WYRELOG_E_NOT_FOUND);
      wyl_user_delete_preview_clear (&preview);
      g_assert_cmpint (wyl_handle_user_preview (handle, "tenant-owner", "admin", &runtime, &preview), ==, WYRELOG_E_OK);
    } else {
      g_assert_cmpint (wyl_policy_store_user_operation_read (policy, request, &operation), ==, WYRELOG_E_OK);
      g_assert_true (operation.complete);
      g_autoptr (GPtrArray) children = NULL;
      g_assert_cmpint (wyl_policy_store_user_children (policy, request, &children), ==, WYRELOG_E_OK);
      g_assert_cmpuint (children->len, ==, 2);
      for (guint c = 0; c < children->len; c++) g_assert_true (((WylTenantDeleteRecord *) g_ptr_array_index (children, c))->complete);
    }
    runtime.checkpoint = NULL;
    wyl_user_operation_clear (&operation);
    g_assert_cmpint (wyl_handle_user_mutate (handle, "tenant-owner", "admin", "delete", request,
        preview.fingerprint, &runtime, &operation), ==, WYRELOG_E_OK);
    g_assert_false (g_file_test (storage_a, G_FILE_TEST_IS_DIR));
    g_assert_false (g_file_test (storage_b, G_FILE_TEST_IS_DIR));
    g_clear_object (&handle);
    remove_tree (root);
  }
}

static void
test_tenant_delete_restart (void)
{
  const gchar *faults[] = {"before_policy_commit", "after_policy_commit",
                           "before_unlink", "after_unlink", "before_journal_complete"};
  for (guint i = 0; i < G_N_ELEMENTS (faults); i++) {
    g_autofree gchar *root = wyl_test_make_secure_fact_root ("wyl-delete-XXXXXX", NULL);
    g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite", NULL);
    g_autofree gchar *storage = NULL;
    {
      g_autoptr (wyl_policy_store_t) policy = NULL;
      g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==, WYRELOG_E_OK);
      g_assert_cmpint (wyl_policy_store_create_schema (policy), ==, WYRELOG_E_OK);
      create_graph_with_schema (policy, root, "tenant-a", "orders");
      append_order_batches (policy, root, "tenant-a", "orders");
      storage = lookup_graph_storage_path (policy, "tenant-a", "orders");
      g_assert_cmpint (wyl_policy_store_set_tenant_sealed (policy, "tenant-a", TRUE), ==, WYRELOG_E_OK);
      sqlite3 *db = wyl_policy_store_get_db (policy);
      g_assert_cmpint (sqlite3_exec (db, "UPDATE tenants SET lifecycle_state='sealed',lifecycle_generation=lifecycle_generation+1,reconciliation_generation=reconciliation_generation+1 WHERE tenant_id='tenant-a' AND lifecycle_state='legacy_unclassified'", NULL, NULL, NULL), ==, SQLITE_OK);
    }
    WylHandleOpenOptions options = {.policy_store_path=policy_path,.fact_root=root};
    g_autoptr (WylHandle) handle = NULL;
    g_assert_cmpint (wyl_handle_open_with_options (&options, &handle), ==, WYRELOG_E_OK);
    gchar request[WYL_REQUEST_ID_STRING_BUF];
    g_assert_cmpint (wyl_request_id_new (request, sizeof request), ==, WYRELOG_E_OK);
    WylTenantDeleteRuntime runtime = {.authorize=delete_test_authorize,.validate=delete_test_validate,
                                      .checkpoint=delete_test_checkpoint,.data=(gpointer) faults[i]};
    g_auto (WylTenantDeleteRecord) record = {0};
    g_assert_cmpint (wyl_handle_delete_tenant (handle, "tenant-a", "tenant-owner", request, &runtime, &record), ==, WYRELOG_E_IO);
    g_clear_object (&handle);
    g_assert_cmpint (wyl_handle_open_with_options (&options, &handle), ==, WYRELOG_E_OK);
    wyl_policy_store_t *policy = wyl_handle_get_policy_store (handle);
    gboolean exists = FALSE;
    g_assert_cmpint (wyl_policy_store_tenant_exists (policy, "tenant-a", &exists), ==, WYRELOG_E_OK);
    g_assert_cmpint (exists, ==, i == 0);
    g_assert_cmpint (g_file_test (storage, G_FILE_TEST_IS_DIR), ==, i == 0);
    wyl_tenant_delete_record_clear (&record);
    if (i == 0) {
      g_assert_cmpint (wyl_policy_store_tenant_delete_read (policy, "tenant-a", &record), ==, WYRELOG_E_NOT_FOUND);
      runtime.checkpoint = NULL;
      g_assert_cmpint (wyl_handle_delete_tenant (handle, "tenant-a", "tenant-owner", request, &runtime, &record), ==, WYRELOG_E_OK);
    } else {
      g_assert_cmpint (wyl_policy_store_tenant_delete_read (policy, "tenant-a", &record), ==, WYRELOG_E_OK);
      g_assert_true (record.complete);
    }
    g_clear_object (&handle);
    remove_tree (root);
  }
}

typedef struct
{
  WylHandle *handle;
  wyrelog_error_t result;
} DeleteOrderProbe;

static gpointer
delete_order_worker (gpointer data)
{
  DeleteOrderProbe *probe = data;
  WylTenantDeleteRuntime runtime = {.authorize=delete_test_authorize,.validate=delete_test_validate};
  gchar request[WYL_REQUEST_ID_STRING_BUF];
  g_assert_cmpint (wyl_request_id_new (request, sizeof request), ==, WYRELOG_E_OK);
  g_auto (WylTenantDeleteRecord) record = {0};
  probe->result = wyl_handle_delete_tenant (probe->handle, "delete-order", "alice", request, &runtime, &record);
  return NULL;
}

static void
test_tenant_delete_lock_order (void)
{
  g_autoptr (WylHandle) handle = NULL;
  WylHandleOpenOptions options = {0};
  g_assert_cmpint (wyl_handle_open_with_options (&options, &handle), ==, WYRELOG_E_OK);
  wyl_policy_store_t *store = wyl_handle_get_policy_store (handle);
  gboolean created = FALSE;
  register_test_human (store, "alice");
  g_assert_cmpint (wyl_policy_store_create_tenant (store, "delete-order", "alice", &created), ==, WYRELOG_E_OK);
  WylPolicyAuthorityMutationResult result;
  g_assert_cmpint (wyl_policy_store_reconcile_tenant_authority (store, "delete-order", WYL_POLICY_TENANT_LIFECYCLE_SEALED, 0, 0, &result), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_POLICY_AUTHORITY_MUTATION_APPLIED);
  WylServiceAuthAuthority *authority = wyl_handle_get_service_auth_authority (handle);
  WylServiceAuthWriteLease *write = NULL;
  g_assert_cmpint (wyl_service_auth_authority_acquire_write (authority, handle, NULL, &write), ==, WYRELOG_E_OK);
  DeleteOrderProbe probe = {.handle=handle};
  GThread *worker = g_thread_new ("delete-order", delete_order_worker, &probe);
  gint64 deadline = g_get_monotonic_time () + 5 * G_USEC_PER_SEC;
  for (;;) {
    WylServiceAuthAuthoritySnapshot snapshot = {0};
    wyl_service_auth_authority_snapshot (authority, &snapshot);
    if (snapshot.waiting_writers > 0) break;
    g_assert_cmpint (g_get_monotonic_time (), <, deadline);
    g_usleep (1000);
  }
  /* A queued deletion must not hold admission while this WRITE owner could
   * need it for graph lifecycle work (ADR 0002). */
  WylFactTenantAdmissionState state;
  g_assert_cmpint (wyl_handle_get_fact_tenant_admission_for_test (handle,
      "delete-order", &state, NULL, NULL), ==, WYRELOG_E_NOT_FOUND);
  g_assert_cmpint (wyl_service_auth_write_lease_release_terminal (&write), ==, WYRELOG_E_OK);
  g_thread_join (worker);
  g_assert_cmpint (probe.result, ==, WYRELOG_E_OK);
}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/fact-replay/tenant-delete-lock-order", test_tenant_delete_lock_order);
  g_test_add_func ("/fact-replay/tenant-delete-restart", test_tenant_delete_restart);
  g_test_add_func ("/fact-replay/tenant-seal-scope-outcomes", test_tenant_seal_scope_outcomes);
  g_test_add_func ("/fact-replay/user-delete-restart", test_user_delete_restart);
  g_test_add_func ("/fact-replay/recursive/durable-lifecycle",
      test_recursive_durable_lifecycle);
  g_test_add_func ("/fact-replay/recursive/program-forms",
      test_recursive_program_forms);
  g_test_add_func ("/fact-replay/recursive/restore-model", test_recursive_restore_model);
  g_test_add_func ("/fact-replay/recursive/stratified-negation",
      test_recursive_stratified_negation);
#ifdef WL_SESSION_TEST_HOOKS
  g_test_add_func ("/fact-replay/recursive/lazy-retry", test_recursive_lazy_retry);
#endif
  g_test_add_func ("/fact-replay/recursive/generation-races",
      test_recursive_generation_races);
  g_test_add_func ("/fact-replay/recursive/query-seal",
      test_recursive_query_seal_barrier);
  g_test_add_func ("/fact-replay/recursive/activation",
      test_recursive_pack_activation);
  g_test_add_func ("/fact-replay/register-rule-pack",
      test_register_rule_pack_checks_then_stores);
  g_test_add_func ("/fact-replay/graph-program-pinned",
      test_graph_program_is_pinned_on_both_load_paths);
  g_test_add_func ("/fact-replay/boot-converges-interrupted-forget",
      test_boot_converges_interrupted_forget);
  g_test_add_func ("/fact-replay/boot-forget-per-graph-never-aborts",
      test_boot_forget_is_per_graph_and_never_aborts);
  g_test_add_func ("/fact-replay/forget-state-clears-on-convergence",
      test_forget_state_clears_on_convergence_but_not_on_refresh);
  g_test_add_func ("/fact-replay/replay-failure-outranks-erasure",
      test_replay_failure_outranks_an_outstanding_erasure);
  g_test_add_func ("/fact-replay/forget-state-survives-retire-recreate",
      test_forget_state_survives_retire_and_recreate);
  g_test_add_func ("/fact-replay/status-not-ready-while-erasure-outstanding",
      test_status_is_not_ready_while_an_erasure_is_outstanding);
  g_test_add_func ("/fact-replay/provisioned-graph-reports-empty",
      test_provisioned_graph_reports_empty_not_degraded);
  g_test_add_func ("/fact-replay/registered-empty-with-store",
      test_replay_keeps_registered_empty_sibling_with_existing_store);
  g_test_add_func ("/fact-replay/schema-only-multiple-versions",
      test_schema_only_multiple_versions_fail_closed);
  g_test_add_func ("/fact-replay/materialized-store-loss-unavailable",
      test_materialized_store_loss_reports_unavailable);
  g_test_add_func ("/fact-replay/boot-converges-forget-on-sealed-graph",
      test_boot_converges_forget_on_sealed_graph);
  g_test_add_func
    ("/fact-replay/boot-converges-forget-on-sealed-provisioned-graph",
      test_boot_converges_forget_on_sealed_provisioned_graph);
  g_test_add_func ("/fact-replay/no-fact-root-is-not-a-probe-disagreement",
      test_no_fact_root_is_not_a_probe_disagreement);
  g_test_add_func ("/fact-replay/seal-requires-matching-write-lease",
      test_handle_seal_requires_matching_write_lease);
  g_test_add_func ("/fact-replay/handle-unseal-lock-order",
      test_handle_unseal_traces_coordinator_before_publication);
  g_test_add_func ("/fact-replay/direct",
      test_direct_replay_retracts_and_mangles);
  g_test_add_func ("/fact-replay/bounded-preserves-generation",
      test_bounded_replay_preserves_published_generation);
  g_test_add_func ("/fact-replay/nonartifact-validation-cancel",
      test_nonartifact_validation_cancels_before_query_teardown);
  g_test_add_func ("/fact-replay/startup-rolls-past-producer-batch",
      test_startup_rolls_past_one_producer_batch);
  g_test_add_func ("/fact-replay/startup-policy-snapshot",
      test_startup_uses_per_job_immutable_policy_snapshot);
  g_test_add_func ("/fact-replay/startup-authority-snapshot",
      test_startup_snapshot_includes_post_admission_graph_authority);
  g_test_add_func ("/fact-replay/targeted-policy-snapshot",
      test_targeted_refresh_uses_immutable_policy_snapshot);
  g_test_add_func ("/fact-replay/validation-authority-snapshot",
      test_bounded_validation_owns_authority_and_preserves_graph_not_found);
  g_test_add_func ("/fact-replay/legacy-null-fails-closed",
      test_replay_keeps_legacy_nullable_null_fail_closed);
  g_test_add_func ("/fact-replay/compound-shared",
      test_direct_replay_shares_compounds_across_relations);
  g_test_add_func ("/fact-replay/compound-cache-nested",
      test_compound_replay_cache_reuses_nested_child);
  g_test_add_func ("/fact-replay/replay-store-c-fixed-operations",
      test_replay_store_c_adapter_fixed_operations);
  g_test_add_data_func ("/fact-replay/replay-store-late-cancel/empty",
      GINT_TO_POINTER (FALSE), test_replay_store_late_cancel);
  g_test_add_data_func ("/fact-replay/replay-store-late-cancel/populated",
      GINT_TO_POINTER (TRUE), test_replay_store_late_cancel);
  g_test_add_data_func ("/fact-replay/replay-store-late-cancel/last-row",
      GINT_TO_POINTER (2), test_replay_store_late_cancel);
  g_test_add_func ("/fact-replay/handle",
      test_handle_replay_is_idempotent_and_graph_local);
  g_test_add_func ("/fact-replay/handle-root-replacement",
      test_handle_replay_rejects_fact_root_replacement);
  g_test_add_func ("/fact-replay/dup-version-degrades",
      test_replay_dup_version_relation_degrades);
  g_test_add_func ("/fact-replay/single-graph-refresh-isolated",
      test_handle_refresh_fact_graph_is_isolated);
  g_test_add_func ("/fact-replay/mutation-commits-and-refreshes",
      test_handle_commit_fact_mutation_refreshes_only_its_graph);
  g_test_add_func ("/fact-replay/mutation-materialization-markers",
      test_commit_fact_mutation_materialization_markers);
  g_test_add_func ("/fact-replay/mutation-failed-not-materialized",
      test_failed_fact_mutation_does_not_materialize);
  g_test_add_func ("/fact-replay/mutation-marker-failure-preserves-commit",
      test_materialization_marker_failure_preserves_commit);
  g_test_add_func ("/fact-replay/mutation-isolation-concurrent",
      test_mutation_isolation_is_concurrent);
  g_test_add_func ("/fact-replay/mutation-precommit-failed-is-isolated",
      test_commit_fact_mutation_precommit_failure_is_isolated);
  g_test_add_func ("/fact-replay/mutation-idempotent-retry",
      test_commit_fact_mutation_idempotent_retry);
  g_test_add_func ("/fact-replay/mutation-committed-degraded",
      test_commit_fact_mutation_reports_committed_degraded);
  g_test_add_func ("/fact-replay/refresh-recovers-from-degraded",
      test_handle_refresh_fact_graph_recovers_from_degraded);
  g_test_add_func ("/fact-replay/single-graph-refresh-degrades",
      test_handle_refresh_fact_graph_reports_degraded);
  g_test_add_func ("/fact-replay/single-graph-refresh-race",
      test_handle_refresh_fact_graph_races_with_queries);
  g_test_add_func ("/fact-replay/update-atomic-to-readers",
      test_commit_fact_mutation_update_is_atomic_to_readers);
  g_test_add_func ("/fact-replay/graph-update-atomic-to-readers",
      test_commit_fact_graph_update_is_atomic_to_readers);
  g_test_add_func ("/fact-replay/tenant-admission-query-drain",
      test_tenant_admission_holds_query_snapshot_until_callback_returns);
  g_test_add_func ("/fact-replay/closed-graph-reports-sealed",
      test_closed_graph_reports_sealed_not_ready);
  g_test_add_func ("/fact-replay/barrier-refusal-is-not-degraded",
      test_mutation_refused_by_a_barrier_is_not_degraded);
  g_test_add_func ("/fact-replay/evicted-closed-outranks-sealed",
      test_evicted_and_closed_reports_evicted_not_sealed);
  g_test_add_func ("/fact-replay/rejects-cross-scope-store",
      test_replay_rejects_store_from_another_scope);
  g_test_add_func ("/fact-replay/restore-store-snapshot-replay",
      test_restore_replay_uses_one_sealed_policy_snapshot);
#ifdef WYL_HAS_SECURE_DUCKDB_BRIDGE
  g_test_add_func ("/fact-replay/unleased-metadata-refused",
      test_unleased_replay_rejects_metadata);
  g_test_add_func ("/fact-replay/provisioned-never-validation-matches-replay",
      test_provisioned_never_validation_matches_replay);
#endif
  return wyl_test_normalize_exit_status (g_test_run ());
}
