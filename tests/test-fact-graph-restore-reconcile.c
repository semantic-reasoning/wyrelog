/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef _WIN32
/* c_std=c17 is strict ISO C, so glibc hides truncate() unless a feature-test
 * macro is set before the first system header. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif
/* Recovery of a forced graph for restore (#1619):
 * wyl_fact_graph_reconcile_for_restore and its handle wrapper.  Built only
 * with the secure DuckDB bridge on POSIX, where a provisioned graph has the
 * artifact namespace, the held directory and the opener the operation needs.
 * The fixture helpers are duplicated from tests/test-fact-graph-seal.c, whose
 * own cases and timing these stay out of. */
#include "human-user-test-support.h"
#include "test-exit-status.h"
#include <glib.h>
#include <glib/gstdio.h>
#include <sqlite3.h>
#include <string.h>
#include <unistd.h>

#include "fact-test-support.h"
#include "wyrelog/fact/graph-seal-private.h"
#include "wyrelog/fact/offline-restore-journal-store-private.h"
#include "wyrelog/fact/provisioning-run-private.h"
#include "wyrelog/fact/store-private.h"
#include "wyrelog/fact/store-open-private.h"
#include "wyrelog/fact/store-test-seams-private.h"
#include "wyrelog/fact/replay-private.h"
#include "wyrelog/fact/runtime-private.h"
#include "wyrelog/fact/publication-lock-event-private.h"
#include "wyrelog/policy/store-private.h"
#include "wyrelog/wyl-handle-private.h"
#include "wyrelog/auth/service-auth-coordination-private.h"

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
create_authority_graph_with_schema (wyl_policy_store_t *store,
    const gchar *root, const gchar *tenant_id, const gchar *graph_id)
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
  gchar op_uuid[WYL_ID_STRING_BUF] = { 0 };
  g_assert_cmpint (wyl_policy_store_create_fact_graph_provisioning (store,
      &graph_opts, NULL, op_uuid), ==, WYRELOG_E_OK);
  /* Complete both sides of the provisioning state machine.  Moving only the
   * authority row to ACTIVE leaves the operation RESERVED, which is an
   * invalid production state and is rejected by the secure store opener. */
  g_assert_cmpint (wyl_fact_graph_provisioning_recover (store, op_uuid, root,
      NULL), ==, WYRELOG_E_OK);
  WylPolicyGraphProvisioningRecord *operation = NULL;
  WylPolicyGraphAuthorityRecord *authority = NULL;
  g_assert_cmpint (wyl_policy_store_graph_provisioning_read (store, op_uuid,
      &operation), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_read_graph_authority (store, tenant_id,
      graph_id, &authority), ==, WYRELOG_E_OK);
  g_assert_nonnull (operation);
  g_assert_nonnull (authority);
  g_assert_cmpint (operation->phase, ==, WYL_POLICY_GRAPH_PROVISIONING_ACTIVE);
  g_assert_cmpint (authority->lifecycle_state, ==,
      WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE);
  g_assert_cmpstr (operation->tenant_id, ==, tenant_id);
  g_assert_cmpstr (operation->graph_id, ==, graph_id);
  g_assert_cmpstr (authority->tenant_id, ==, tenant_id);
  g_assert_cmpstr (authority->graph_id, ==, graph_id);
  g_assert_nonnull (operation->store_uuid);
  g_assert_cmpstr (operation->store_uuid, ==, authority->store_uuid);
  wyl_policy_graph_provisioning_record_free (operation);
  wyl_policy_graph_authority_record_free (authority);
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

typedef struct
{
  const gchar *tenant_id;
  const gchar *graph_id;
  gchar *storage_path;
} GraphPathProbe;

static wyrelog_error_t
capture_graph_path_cb (const wyl_policy_fact_graph_info_t *info,
    gpointer user_data)
{
  GraphPathProbe *probe = user_data;
  if (g_strcmp0 (probe->tenant_id, info->tenant_id) == 0
      && g_strcmp0 (probe->graph_id, info->graph_id) == 0) {
    /* Replace rather than overwrite.  One tenant/graph pair is expected to
     * match once, but the callback has no say in how often it is invoked,
     * and a plain assignment would drop the previous duplicate on the floor
     * (#1105). */
    g_free (probe->storage_path);
    probe->storage_path = g_strdup (info->storage_path);
  }
  return WYRELOG_E_OK;
}

/* Give the graph a real store so its engine builds and a seal has something
 * to evict.  Three of these four steps are obvious; the fourth is not, and it
 * is the one that blocks: open_graph_store refuses facts.duckdb unless it is
 * mode 0600, so without the chmod the build fails at its first step with
 * WYRELOG_E_POLICY and every later ingredient is irrelevant. */
static void
materialize_graph_engine (wyl_policy_store_t *policy, const gchar *root,
    const gchar *tenant_id, const gchar *graph_id)
{
  GraphPathProbe probe = { tenant_id, graph_id, NULL };
  g_assert_cmpint (wyl_policy_store_foreach_fact_graph (policy, tenant_id,
      capture_graph_path_cb, &probe), ==, WYRELOG_E_OK);
  g_assert_nonnull (probe.storage_path);
  g_autofree gchar *storage_path = probe.storage_path;
  g_autofree gchar *fact_path = g_build_filename (storage_path,
          "facts.duckdb", NULL);

  {
    g_autoptr (wyl_fact_store_t) store = NULL;
    g_assert_cmpint (wyl_fact_store_open_provisioned_graph (policy, root,
        tenant_id, graph_id, TRUE, &store), ==, WYRELOG_E_OK);
    g_assert_cmpint (wyl_fact_store_create_schema (store), ==, WYRELOG_E_OK);
    const wyl_policy_fact_relation_schema_column_t columns[] = {
      {"order_id", "symbol", FALSE, TRUE},
      {"amount", "int64", FALSE, TRUE},
      {"expedited", "bool", FALSE, TRUE},
    };
    wyl_policy_fact_relation_schema_options_t schema = make_schema (tenant_id,
            graph_id, columns, G_N_ELEMENTS (columns));
    wyl_fact_value_t values[] = {
      {.type = WYL_FACT_VALUE_SYMBOL,.as.text = "order-a"},
      {.type = WYL_FACT_VALUE_INT64,.as.int64_value = 11},
      {.type = WYL_FACT_VALUE_BOOL,.as.bool_value = TRUE},
    };
    wyl_fact_row_t rows[] = { {values, 3} };
    const wyl_fact_store_batch_t batch = {
      .batch_id = "batch-1",
      .tenant_id = tenant_id,
      .graph_id = graph_id,
      .namespace_id = "shop.ns",
      .relation_name = "orders-rel",
      .schema_version = 1,
      .source = "test",
      .idempotency_key = "key-1",
      .op = WYL_FACT_STORE_OP_ASSERT,
      .rows = rows,
      .n_rows = G_N_ELEMENTS (rows),
    };
    gboolean inserted = FALSE;
    g_assert_cmpint (wyl_fact_store_append_batch (store, &schema, &batch,
        &inserted), ==, WYRELOG_E_OK);
    g_assert_true (inserted);
  }

  g_autoptr (GError) error = NULL;
  g_assert_true (wyl_test_secure_regular_file (fact_path, &error));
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

static void
create_provisioned_graph_fixture (wyl_policy_store_t *policy,
    const gchar *root, const gchar *tenant_id, const gchar *graph_id)
{
  gboolean created = FALSE;
  register_test_human (policy, "tenant-owner");
  g_assert_cmpint (wyl_policy_store_create_tenant (policy, tenant_id,
      "tenant-owner", &created),
      ==, WYRELOG_E_OK);
  const wyl_policy_fact_graph_column_t graph_columns[] = {
    {"order_id", "symbol"}, {"amount", "int64"}, {"expedited", "bool"},
  };
  const wyl_policy_fact_graph_relation_t graph_relations[] = {
    {"orders-rel", graph_columns, G_N_ELEMENTS (graph_columns)},
  };
  const wyl_policy_fact_graph_create_options_t graph_opts = {
    .tenant_id = tenant_id, .graph_id = graph_id, .fact_root = root,
    .schema_version = 1, .owner_scope = tenant_id,
    .relations = graph_relations, .n_relations = G_N_ELEMENTS (graph_relations),
  };
  gchar op_uuid[WYL_ID_STRING_BUF] = { 0 };
  g_assert_cmpint (wyl_policy_store_create_fact_graph_provisioning (policy,
      &graph_opts, NULL, op_uuid), ==, WYRELOG_E_OK);
  g_assert_cmpstr (op_uuid, !=, "");
  g_assert_cmpint (wyl_fact_graph_provisioning_recover (policy, op_uuid, root,
      NULL), ==, WYRELOG_E_OK);
  WylPolicyGraphProvisioningRecord *operation = NULL;
  WylPolicyGraphAuthorityRecord *authority = NULL;
  g_assert_cmpint (wyl_policy_store_graph_provisioning_read (policy, op_uuid,
      &operation), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_read_graph_authority (policy, tenant_id,
      graph_id, &authority), ==, WYRELOG_E_OK);
  g_assert_nonnull (operation);
  g_assert_nonnull (authority);
  g_assert_cmpint (operation->phase, ==, WYL_POLICY_GRAPH_PROVISIONING_ACTIVE);
  g_assert_cmpint (authority->lifecycle_state, ==,
      WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE);
  g_assert_cmpstr (operation->tenant_id, ==, tenant_id);
  g_assert_cmpstr (operation->graph_id, ==, graph_id);
  g_assert_cmpstr (authority->tenant_id, ==, tenant_id);
  g_assert_cmpstr (authority->graph_id, ==, graph_id);
  g_assert_nonnull (operation->store_uuid);
  g_assert_true (authority->has_store_identity);
  g_assert_nonnull (authority->store_uuid);
  g_assert_cmpstr (operation->store_uuid, ==, authority->store_uuid);
  wyl_policy_graph_provisioning_record_free (operation);
  wyl_policy_graph_authority_record_free (authority);
  const wyl_policy_fact_relation_schema_column_t columns[] = {
    {"order_id", "symbol", FALSE, TRUE}, {"amount", "int64", FALSE, TRUE},
    {"expedited", "bool", FALSE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t schema = make_schema (tenant_id,
          graph_id, columns, G_N_ELEMENTS (columns));
  g_assert_cmpint (wyl_policy_store_register_fact_relation_schema (policy,
      &schema), ==, WYRELOG_E_OK);
}

static void
append_provisioned_batch (wyl_policy_store_t *policy, const gchar *root,
    const gchar *tenant_id, const gchar *graph_id)
{
  wyl_fact_store_t *store = NULL;
  g_assert_cmpint (wyl_fact_store_open_provisioned_graph (policy, root,
      tenant_id, graph_id, TRUE, &store), ==, WYRELOG_E_OK);
  g_assert_nonnull (store);
  g_assert_cmpint (wyl_fact_store_create_schema (store), ==, WYRELOG_E_OK);
  const wyl_policy_fact_relation_schema_column_t columns[] = {
    {"order_id", "symbol", FALSE, TRUE}, {"amount", "int64", FALSE, TRUE},
    {"expedited", "bool", FALSE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t schema = make_schema (tenant_id,
          graph_id, columns, G_N_ELEMENTS (columns));
  wyl_fact_value_t values[] = {
    {.type = WYL_FACT_VALUE_SYMBOL,.as.text = "order-a"},
    {.type = WYL_FACT_VALUE_INT64,.as.int64_value = 11},
    {.type = WYL_FACT_VALUE_BOOL,.as.bool_value = TRUE},
  };
  wyl_fact_row_t rows[] = { {values, G_N_ELEMENTS (values)} };
  const wyl_fact_store_batch_t batch = {
    .batch_id = "provisioned-live-owner", .tenant_id = tenant_id,
    .graph_id = graph_id, .namespace_id = "shop.ns",
    .relation_name = "orders-rel", .schema_version = 1, .source = "test",
    .idempotency_key = "provisioned-live-owner:1",
    .op = WYL_FACT_STORE_OP_ASSERT,
    .rows = rows, .n_rows = G_N_ELEMENTS (rows),
  };
  gboolean inserted = FALSE;
  g_assert_cmpint (wyl_fact_store_append_batch (store, &schema, &batch,
      &inserted), ==, WYRELOG_E_OK);
  g_assert_true (inserted);
  wyl_fact_store_close (store);
}

static WylFactGraphRuntimeStatus
status_of (WylFactGraphRuntimeManager *manager, const gchar *tenant_id,
    const gchar *graph_id)
{
  WylFactGraphKey key = { 0 };
  g_assert_cmpint (wyl_fact_graph_key_init (&key, tenant_id, graph_id), ==,
      WYRELOG_E_OK);
  WylFactGraphRuntimeStatus status = { 0 };
  g_assert_cmpint (wyl_fact_graph_runtime_manager_get_status (manager, &key,
      &status), ==, WYRELOG_E_OK);
  wyl_fact_graph_key_clear (&key);
  return status;
}

typedef struct
{
  gchar *root;
  wyl_policy_store_t *policy;
  WylFactGraphRuntimeManager *manager;
} SealFixture;

static void
seal_fixture_clear (SealFixture *fixture)
{
  wyl_fact_graph_seal_set_test_hook (NULL, NULL);
  g_clear_pointer (&fixture->manager, wyl_fact_graph_runtime_manager_unref);
  g_clear_pointer (&fixture->policy, wyl_policy_store_close);
  g_clear_pointer (&fixture->root, g_free);
}

static void
authority_seal_fixture_init (SealFixture *fixture, const gchar *template_name)
{
  g_autoptr (GError) error = NULL;
  fixture->root = wyl_test_make_secure_fact_root (template_name, &error);
  g_assert_nonnull (fixture->root);
  g_autofree gchar *policy_path = g_build_filename (fixture->root,
          "policy.db", NULL);
  g_assert_cmpint (wyl_policy_store_open (policy_path, &fixture->policy), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (fixture->policy), ==,
      WYRELOG_E_OK);
  create_authority_graph_with_schema (fixture->policy, fixture->root,
      "tenant-a", "orders");
  materialize_graph_engine (fixture->policy, fixture->root, "tenant-a",
      "orders");
  g_assert_cmpint (wyl_fact_graph_runtime_manager_new (&fixture->manager), ==,
      WYRELOG_E_OK);
  wyl_fact_replay_summary_t summary = { 0 };
  (void) wyl_fact_replay_policy_graphs (fixture->policy, fixture->root,
      fixture->manager, &summary);
  g_assert_cmpuint (summary.graphs_loaded, ==, 1);
}

/* Recovery for restore (#1619).  Each case starts from the authority
 * fixture, whose boot replay leaves the runtime OPEN; a forced clear would
 * have evicted it, and a refusal must hand back the admission it found. */
static gchar *
restore_reconcile_graph_file (SealFixture *fixture, const gchar *name)
{
  GraphPathProbe probe = { "tenant-a", "orders", NULL };
  g_assert_cmpint (wyl_policy_store_foreach_fact_graph (fixture->policy,
      "tenant-a", capture_graph_path_cb, &probe), ==, WYRELOG_E_OK);
  g_assert_nonnull (probe.storage_path);
  gchar *path = name == NULL ? g_strdup (probe.storage_path)
      : g_build_filename (probe.storage_path, name, NULL);
  g_free (probe.storage_path);
  return path;
}

static gint
restore_reconcile_name_compare (gconstpointer a, gconstpointer b)
{
  return g_strcmp0 (*(const gchar *const *) a, *(const gchar *const *) b);
}

/* Every name in the graph directory in name order and, unless names_only,
 * the SHA-256 of each regular file's bytes. */
static gchar *
restore_reconcile_snapshot (SealFixture *fixture, gboolean names_only)
{
  g_autofree gchar *dir_path = restore_reconcile_graph_file (fixture, NULL);
  g_autoptr (GDir) dir = g_dir_open (dir_path, 0, NULL);
  g_assert_nonnull (dir);
  g_autoptr (GPtrArray) names = g_ptr_array_new_with_free_func (g_free);
  const gchar *name = NULL;
  while ((name = g_dir_read_name (dir)) != NULL)
    g_ptr_array_add (names, g_strdup (name));
  g_ptr_array_sort (names, restore_reconcile_name_compare);
  GString *snapshot = g_string_new (NULL);
  for (guint i = 0; i < names->len; i++) {
    const gchar *entry = g_ptr_array_index (names, i);
    g_autofree gchar *path = g_build_filename (dir_path, entry, NULL);
    g_autofree gchar *contents = NULL;
    gsize length = 0;
    g_string_append (snapshot, entry);
    if (!names_only && g_file_test (path, G_FILE_TEST_IS_REGULAR)) {
      g_assert_true (g_file_get_contents (path, &contents, &length, NULL));
      g_autofree gchar *digest = g_compute_checksum_for_data
            (G_CHECKSUM_SHA256, (const guchar *) contents, length);
      g_string_append_printf (snapshot, " %s", digest);
    }
    g_string_append_c (snapshot, '\n');
  }
  return g_string_free (snapshot, FALSE);
}

/* State, generations, error class and sealed bit, compared as one value. */
static gchar *
restore_reconcile_authority (SealFixture *fixture)
{
  WylPolicyGraphAuthorityRecord *authority = NULL;
  g_assert_cmpint (wyl_policy_store_read_graph_authority (fixture->policy,
      "tenant-a", "orders", &authority), ==, WYRELOG_E_OK);
  gchar *text = g_strdup_printf ("%d/%" G_GUINT64_FORMAT "/%"
          G_GUINT64_FORMAT "/%d/%d", authority->lifecycle_state,
          authority->lifecycle_generation,
          authority->reconciliation_generation, authority->last_error_class,
          authority->sealed_compatibility);
  wyl_policy_graph_authority_record_free (authority);
  return text;
}

static void
restore_reconcile_degrade (SealFixture *fixture)
{
  WylPolicyGraphAuthorityRecord *authority = NULL;
  g_assert_cmpint (wyl_policy_store_read_graph_authority (fixture->policy,
      "tenant-a", "orders", &authority), ==, WYRELOG_E_OK);
  WylPolicyAuthorityMutationResult mutation =
      WYL_POLICY_AUTHORITY_MUTATION_ILLEGAL_TRANSITION;
  g_assert_cmpint (wyl_policy_store_transition_graph_authority
        (fixture->policy, "tenant-a", "orders",
      WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE,
      WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED, WYL_POLICY_GRAPH_ERROR_REPLAY,
      authority->lifecycle_generation,
      authority->reconciliation_generation, &mutation), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (mutation, ==, WYL_POLICY_AUTHORITY_MUTATION_APPLIED);
  wyl_policy_graph_authority_record_free (authority);
}

/* SEALED back to ACTIVE, one lifecycle generation on. */
static void
restore_reconcile_unseal (SealFixture *fixture)
{
  WylPolicyGraphAuthorityRecord *authority = NULL;
  g_assert_cmpint (wyl_policy_store_read_graph_authority (fixture->policy,
      "tenant-a", "orders", &authority), ==, WYRELOG_E_OK);
  WylPolicyAuthorityMutationResult mutation =
      WYL_POLICY_AUTHORITY_MUTATION_ILLEGAL_TRANSITION;
  g_assert_cmpint (wyl_policy_store_transition_graph_authority
        (fixture->policy, "tenant-a", "orders",
      WYL_POLICY_GRAPH_LIFECYCLE_SEALED,
      WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE, WYL_POLICY_GRAPH_ERROR_NONE,
      authority->lifecycle_generation,
      authority->reconciliation_generation, &mutation), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (mutation, ==, WYL_POLICY_AUTHORITY_MUTATION_APPLIED);
  wyl_policy_graph_authority_record_free (authority);
}

static void
restore_reconcile_seal (SealFixture *fixture)
{
  wyl_policy_fact_graph_info_t info = {
    .tenant_id = "tenant-a", .graph_id = "orders",
  };
  WylFactGraphSealOutcome sealed = { 0 };
  g_assert_cmpint (wyl_fact_graph_seal (fixture->policy, &info,
      fixture->manager, -1, &sealed), ==, WYRELOG_E_OK);
  wyl_fact_graph_seal_outcome_clear (&sealed);
}

/* One batch written with the shutdown checkpoint disabled, so its WAL
 * survives the close and no engine owns it, as tenant_v8_write_wal does. */
static void
restore_reconcile_write_wal (SealFixture *fixture)
{
  wyl_fact_store_t *store = NULL;
  g_assert_cmpint (wyl_fact_store_open_provisioned_graph (fixture->policy,
      fixture->root, "tenant-a", "orders", TRUE, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_store_test_exec_sql (store,
      "PRAGMA disable_checkpoint_on_shutdown;"), ==, WYRELOG_E_OK);
  const wyl_policy_fact_relation_schema_column_t columns[] = {
    {"order_id", "symbol", FALSE, TRUE}, {"amount", "int64", FALSE, TRUE},
    {"expedited", "bool", FALSE, TRUE},
  };
  wyl_policy_fact_relation_schema_options_t schema = make_schema ("tenant-a",
          "orders", columns, G_N_ELEMENTS (columns));
  wyl_fact_value_t values[] = {
    {.type = WYL_FACT_VALUE_SYMBOL,.as.text = "order-wal"},
    {.type = WYL_FACT_VALUE_INT64,.as.int64_value = 12},
    {.type = WYL_FACT_VALUE_BOOL,.as.bool_value = FALSE},
  };
  wyl_fact_row_t rows[] = { {values, G_N_ELEMENTS (values)} };
  const wyl_fact_store_batch_t batch = {
    .batch_id = "restore-reconcile-wal", .tenant_id = "tenant-a",
    .graph_id = "orders", .namespace_id = "shop.ns",
    .relation_name = "orders-rel", .schema_version = 1, .source = "test",
    .idempotency_key = "restore-reconcile-wal",
    .op = WYL_FACT_STORE_OP_ASSERT, .rows = rows,
    .n_rows = G_N_ELEMENTS (rows),
  };
  gboolean inserted = FALSE;
  g_assert_cmpint (wyl_fact_store_append_batch (store, &schema, &batch,
      &inserted), ==, WYRELOG_E_OK);
  g_assert_true (inserted);
  g_assert_cmpint (wyl_fact_store_close_checked (store), ==, WYRELOG_E_OK);
  g_autofree gchar *wal = restore_reconcile_graph_file (fixture,
          "facts.duckdb.wal");
  g_assert_true (g_file_test (wal, G_FILE_TEST_IS_REGULAR));
}

static gint64
restore_reconcile_wal_rows (SealFixture *fixture)
{
  wyl_fact_store_t *store = NULL;
  g_assert_cmpint (wyl_fact_store_open_provisioned_graph (fixture->policy,
      fixture->root, "tenant-a", "orders", FALSE, &store), ==, WYRELOG_E_OK);
  gint64 count = -1;
  g_assert_cmpint (wyl_fact_store_test_query_int64 (store,
      "SELECT count(*) FROM fact_batches "
      "WHERE batch_id='restore-reconcile-wal';", &count), ==, WYRELOG_E_OK);
  wyl_fact_store_close (store);
  return count;
}

static void
restore_reconcile_plant (SealFixture *fixture, const gchar *name)
{
  g_autofree gchar *path = restore_reconcile_graph_file (fixture, name);
  g_autoptr (GError) error = NULL;
  g_assert_true (g_file_set_contents (path, "stray", -1, &error));
  g_assert_no_error (error);
  g_assert_cmpint (g_chmod (path, 0600), ==, 0);
}

static gboolean
restore_reconcile_any_wal (SealFixture *fixture)
{
  static const gchar *const names[] = {
    "facts.duckdb.wal", "facts.duckdb.wal.checkpoint",
    "facts.duckdb.wal.recovery",
  };
  for (guint i = 0; i < G_N_ELEMENTS (names); i++) {
    g_autofree gchar *path = restore_reconcile_graph_file (fixture, names[i]);
    if (g_file_test (path, G_FILE_TEST_EXISTS))
      return TRUE;
  }
  return FALSE;
}

static WylFactGraphAdmission
restore_reconcile_admission (SealFixture *fixture)
{
  WylFactGraphRuntimeStatus status = status_of (fixture->manager, "tenant-a",
          "orders");
  WylFactGraphAdmission admission = status.admission;
  wyl_fact_graph_runtime_status_clear (&status);
  return admission;
}

static wyrelog_error_t
restore_reconcile_call (SealFixture *fixture,
    WylFactGraphReconcileForRestoreOutcome *outcome)
{
  WylFactRootWriterLease *lease = NULL;
  g_assert_cmpint (wyl_fact_root_writer_lease_acquire (fixture->root,
      &lease), ==, WYRELOG_E_OK);
  wyl_policy_fact_graph_info_t info = {
    .tenant_id = "tenant-a", .graph_id = "orders",
  };
  wyrelog_error_t rc = wyl_fact_graph_reconcile_for_restore (fixture->policy,
          fixture->root, lease, &info, fixture->manager, G_TIME_SPAN_SECOND,
          outcome);
  wyl_fact_root_writer_lease_release (lease);
  return rc;
}

/* A refusal that leaves the authority, every name and byte of the graph
 * directory, and the runtime admission as they were. */
static void
restore_reconcile_refused (SealFixture *fixture, wyrelog_error_t expected,
    WylFactGraphReconcileForRestoreOutcome *outcome)
{
  g_autofree gchar *authority = restore_reconcile_authority (fixture);
  g_autofree gchar *files = restore_reconcile_snapshot (fixture, FALSE);
  WylFactGraphAdmission admission = restore_reconcile_admission (fixture);
  g_assert_cmpint (restore_reconcile_call (fixture, outcome), ==, expected);
  g_assert_false (outcome->durable_applied);
  g_assert_false (outcome->absorbed);
  g_assert_false (outcome->outcome_unknown);
  g_autofree gchar *authority_after = restore_reconcile_authority (fixture);
  g_autofree gchar *files_after = restore_reconcile_snapshot (fixture, FALSE);
  g_assert_cmpstr (authority_after, ==, authority);
  g_assert_cmpstr (files_after, ==, files);
  g_assert_cmpint (restore_reconcile_admission (fixture), ==, admission);
}

static void
restore_reconcile_finish (SealFixture *fixture)
{
  g_autofree gchar *root = g_strdup (fixture->root);
  seal_fixture_clear (fixture);
  remove_tree (root);
}

typedef struct
{
  SealFixture *fixture;
  wyrelog_error_t quiesce_rc;
  guint quiesced_seen;
  guint validated_seen;
  gboolean plant_wal;
  gboolean bump_authority;
  /* After the absorb's clean close: answer this, or make the WAL-family
   * re-read fail by putting a directory under a WAL-family name. */
  wyrelog_error_t closed_rc;
  gboolean closed_unreadable;
} RestoreReconcileHook;

/* While the token is held, a second quiescence of the graph is refused;
 * after the validation, a test may plant a WAL name the re-check must see. */
static wyrelog_error_t
restore_reconcile_hook (const gchar *phase, gpointer user_data)
{
  RestoreReconcileHook *hook = user_data;
  if (g_strcmp0 (phase,
      WYL_FACT_GRAPH_SEAL_PHASE_RESTORE_RECONCILE_QUIESCED) == 0) {
    hook->quiesced_seen++;
    WylFactGraphKey key = { 0 };
    g_assert_cmpint (wyl_fact_graph_key_init (&key, "tenant-a", "orders"),
        ==, WYRELOG_E_OK);
    WylFactGraphQuiescenceToken *token = NULL;
    hook->quiesce_rc = wyl_fact_graph_runtime_manager_quiesce
          (hook->fixture->manager, &key, 0, &token);
    g_clear_pointer (&token, wyl_fact_graph_quiescence_token_release);
    wyl_fact_graph_key_clear (&key);
    /* A rival authority change between the pre-read and the token. */
    if (hook->bump_authority)
      restore_reconcile_unseal (hook->fixture);
  } else if (g_strcmp0 (phase,
      WYL_FACT_GRAPH_SEAL_PHASE_RESTORE_RECONCILE_VALIDATED) == 0) {
    hook->validated_seen++;
    if (hook->plant_wal)
      restore_reconcile_plant (hook->fixture, "facts.duckdb.wal");
  } else if (g_strcmp0 (phase,
      WYL_FACT_GRAPH_SEAL_PHASE_RESTORE_RECONCILE_CLOSED) == 0) {
    if (hook->closed_unreadable) {
      g_autofree gchar *path = restore_reconcile_graph_file (hook->fixture,
              "facts.duckdb.wal.checkpoint");
      g_assert_cmpint (g_mkdir (path, 0700), ==, 0);
    }
    return hook->closed_rc;
  }
  return WYRELOG_E_OK;
}

/* DEGRADED with clean files: validated, then one store transaction to
 * SEALED, the runtime evicted and closed, no name added or removed. */
static void
test_restore_reconcile_degraded_seals (void)
{
  SealFixture fixture = { 0 };
  authority_seal_fixture_init (&fixture, "wyl-restore-reconcile-XXXXXX");
  restore_reconcile_degrade (&fixture);
  WylPolicyGraphAuthorityRecord *before = NULL;
  g_assert_cmpint (wyl_policy_store_read_graph_authority (fixture.policy,
      "tenant-a", "orders", &before), ==, WYRELOG_E_OK);
  g_autofree gchar *names = restore_reconcile_snapshot (&fixture, TRUE);
  RestoreReconcileHook hook = {
    .fixture = &fixture, .quiesce_rc = WYRELOG_E_INTERNAL,
  };
  wyl_fact_graph_seal_set_test_hook (restore_reconcile_hook, &hook);
  WylFactGraphReconcileForRestoreOutcome outcome = { 0 };
  g_assert_cmpint (restore_reconcile_call (&fixture, &outcome), ==,
      WYRELOG_E_OK);
  wyl_fact_graph_seal_set_test_hook (NULL, NULL);
  g_assert_cmpuint (hook.quiesced_seen, ==, 1);
  g_assert_cmpint (hook.quiesce_rc, ==, WYRELOG_E_BUSY);
  g_assert_cmpuint (hook.validated_seen, ==, 1);
  g_assert_true (outcome.validated);
  g_assert_true (outcome.durable_applied);
  g_assert_false (outcome.absorbed);
  g_assert_false (outcome.outcome_unknown);
  g_assert_true (outcome.engine_evicted);
  g_assert_cmpint (outcome.store_rc, ==, WYRELOG_E_OK);
  g_assert_cmpint (outcome.store_result, ==,
      WYL_POLICY_AUTHORITY_MUTATION_APPLIED);

  WylPolicyGraphAuthorityRecord *after = NULL;
  g_assert_cmpint (wyl_policy_store_read_graph_authority (fixture.policy,
      "tenant-a", "orders", &after), ==, WYRELOG_E_OK);
  g_assert_cmpint (after->lifecycle_state, ==,
      WYL_POLICY_GRAPH_LIFECYCLE_SEALED);
  g_assert_true (after->sealed_compatibility);
  g_assert_cmpuint (after->lifecycle_generation, ==,
      before->lifecycle_generation + 2);
  g_assert_cmpuint (after->reconciliation_generation, ==,
      before->reconciliation_generation + 1);
  g_assert_cmpint (after->last_error_class, ==, WYL_POLICY_GRAPH_ERROR_NONE);
  wyl_policy_graph_authority_record_free (after);
  wyl_policy_graph_authority_record_free (before);
  WylFactGraphRuntimeStatus status = status_of (fixture.manager, "tenant-a",
          "orders");
  g_assert_cmpint (status.state, ==, WYL_FACT_GRAPH_RUNTIME_EVICTED);
  g_assert_cmpint (status.admission, ==, WYL_FACT_GRAPH_ADMISSION_CLOSED);
  wyl_fact_graph_runtime_status_clear (&status);
  g_autofree gchar *names_after = restore_reconcile_snapshot (&fixture, TRUE);
  g_assert_cmpstr (names_after, ==, names);
  restore_reconcile_finish (&fixture);
}

/* DEGRADED with any WAL-family name, here a real WAL under each name, is
 * refused before any open: validation would replay it outside the absorb. */
static void
test_restore_reconcile_degraded_wal (gconstpointer data)
{
  const gchar *name = data;
  SealFixture fixture = { 0 };
  authority_seal_fixture_init (&fixture, "wyl-restore-reconcile-wal-XXXXXX");
  restore_reconcile_write_wal (&fixture);
  if (g_strcmp0 (name, "facts.duckdb.wal") != 0) {
    g_autofree gchar *wal = restore_reconcile_graph_file (&fixture,
            "facts.duckdb.wal");
    g_autofree gchar *renamed = restore_reconcile_graph_file (&fixture, name);
    g_assert_cmpint (g_rename (wal, renamed), ==, 0);
  }
  restore_reconcile_degrade (&fixture);
  WylFactGraphReconcileForRestoreOutcome outcome = { 0 };
  restore_reconcile_refused (&fixture, WYRELOG_E_POLICY, &outcome);
  g_assert_false (outcome.validated);
  g_autofree gchar *path = restore_reconcile_graph_file (&fixture, name);
  g_assert_true (g_file_test (path, G_FILE_TEST_IS_REGULAR));
  restore_reconcile_finish (&fixture);
}

/* A missing main is refused before any open, and none is created. */
static void
test_restore_reconcile_degraded_missing_main (void)
{
  SealFixture fixture = { 0 };
  authority_seal_fixture_init (&fixture,
      "wyl-restore-reconcile-missing-XXXXXX");
  restore_reconcile_degrade (&fixture);
  g_autofree gchar *main_path = restore_reconcile_graph_file (&fixture,
          "facts.duckdb");
  g_assert_cmpint (g_remove (main_path), ==, 0);
  WylFactGraphReconcileForRestoreOutcome outcome = { 0 };
  restore_reconcile_refused (&fixture, WYRELOG_E_POLICY, &outcome);
  g_assert_false (outcome.validated);
  g_assert_false (g_file_test (main_path, G_FILE_TEST_EXISTS));
  restore_reconcile_finish (&fixture);
}

/* A main that fails validation keeps the graph DEGRADED with its recorded
 * error class.  The validation answers IO for the truncated file; nothing
 * durable is applied and the outcome is known. */
static void
test_restore_reconcile_degraded_truncated_main (void)
{
  SealFixture fixture = { 0 };
  authority_seal_fixture_init (&fixture,
      "wyl-restore-reconcile-truncated-XXXXXX");
  restore_reconcile_degrade (&fixture);
  g_autofree gchar *main_path = restore_reconcile_graph_file (&fixture,
          "facts.duckdb");
  g_assert_cmpint (truncate (main_path, 4096), ==, 0);
  g_autofree gchar *authority = restore_reconcile_authority (&fixture);
  WylFactGraphReconcileForRestoreOutcome outcome = { 0 };
  g_assert_cmpint (restore_reconcile_call (&fixture, &outcome), ==,
      WYRELOG_E_IO);
  g_assert_false (outcome.validated);
  g_assert_false (outcome.durable_applied);
  g_assert_false (outcome.outcome_unknown);
  g_autofree gchar *authority_after = restore_reconcile_authority (&fixture);
  g_assert_cmpstr (authority_after, ==, authority);
  restore_reconcile_finish (&fixture);
}

/* SEALED with a real WAL: DuckDB folds it into the main on a writable open
 * and a clean close; the row is kept, no WAL name is left, and the
 * authority does not move. */
static void
test_restore_reconcile_sealed_wal_absorbed (void)
{
  SealFixture fixture = { 0 };
  authority_seal_fixture_init (&fixture,
      "wyl-restore-reconcile-absorb-XXXXXX");
  restore_reconcile_write_wal (&fixture);
  restore_reconcile_seal (&fixture);
  g_autofree gchar *authority = restore_reconcile_authority (&fixture);
  WylFactGraphReconcileForRestoreOutcome outcome = { 0 };
  g_assert_cmpint (restore_reconcile_call (&fixture, &outcome), ==,
      WYRELOG_E_OK);
  g_assert_true (outcome.absorbed);
  g_assert_false (outcome.validated);
  g_assert_true (outcome.durable_applied);
  g_assert_false (outcome.outcome_unknown);
  g_assert_true (outcome.engine_evicted);
  g_assert_false (restore_reconcile_any_wal (&fixture));
  g_assert_cmpint (restore_reconcile_wal_rows (&fixture), ==, 1);
  g_autofree gchar *authority_after = restore_reconcile_authority (&fixture);
  g_assert_cmpstr (authority_after, ==, authority);
  g_assert_cmpint (restore_reconcile_admission (&fixture), ==,
      WYL_FACT_GRAPH_ADMISSION_CLOSED);
  restore_reconcile_finish (&fixture);
}

/* SEALED with a WAL name DuckDB cannot fold: the name stays, byte for
 * byte, and the answer is POLICY. */
static void
test_restore_reconcile_sealed_wal_garbage (void)
{
  SealFixture fixture = { 0 };
  authority_seal_fixture_init (&fixture,
      "wyl-restore-reconcile-garbage-XXXXXX");
  restore_reconcile_seal (&fixture);
  restore_reconcile_plant (&fixture, "facts.duckdb.wal.checkpoint");
  WylFactGraphReconcileForRestoreOutcome outcome = { 0 };
  restore_reconcile_refused (&fixture, WYRELOG_E_POLICY, &outcome);
  restore_reconcile_finish (&fixture);
}

/* SEALED with a real WAL and a .wal.recovery DuckDB cannot use: the open
 * folds the WAL before the re-check finds the stray name, so the answer is
 * POLICY yet the main changed.  durable_applied says so; absorbed does not,
 * since a name is left.  The stray stays byte for byte and the row is kept. */
static void
test_restore_reconcile_sealed_wal_partial (void)
{
  SealFixture fixture = { 0 };
  authority_seal_fixture_init (&fixture,
      "wyl-restore-reconcile-partial-XXXXXX");
  restore_reconcile_write_wal (&fixture);
  restore_reconcile_seal (&fixture);
  restore_reconcile_plant (&fixture, "facts.duckdb.wal.recovery");
  g_autofree gchar *authority = restore_reconcile_authority (&fixture);
  g_autofree gchar *recovery = restore_reconcile_graph_file (&fixture,
          "facts.duckdb.wal.recovery");
  g_autofree gchar *wal = restore_reconcile_graph_file (&fixture,
          "facts.duckdb.wal");
  g_autofree gchar *stray = NULL;
  g_assert_true (g_file_get_contents (recovery, &stray, NULL, NULL));
  WylFactGraphReconcileForRestoreOutcome outcome = { 0 };
  g_assert_cmpint (restore_reconcile_call (&fixture, &outcome), ==,
      WYRELOG_E_POLICY);
  g_assert_true (outcome.durable_applied);
  g_assert_false (outcome.absorbed);
  g_assert_false (outcome.outcome_unknown);
  g_assert_false (outcome.engine_evicted);
  g_assert_false (g_file_test (wal, G_FILE_TEST_EXISTS));
  g_autofree gchar *stray_after = NULL;
  g_assert_true (g_file_get_contents (recovery, &stray_after, NULL, NULL));
  g_assert_cmpstr (stray_after, ==, stray);
  g_autofree gchar *authority_after = restore_reconcile_authority (&fixture);
  g_assert_cmpstr (authority_after, ==, authority);
  g_assert_cmpint (restore_reconcile_admission (&fixture), ==,
      WYL_FACT_GRAPH_ADMISSION_CLOSED);
  g_assert_cmpint (g_remove (recovery), ==, 0);
  g_assert_cmpint (restore_reconcile_wal_rows (&fixture), ==, 1);
  restore_reconcile_finish (&fixture);
}

/* The absorb's close failing after DuckDB may have folded: the error
 * answers as itself with outcome_unknown, and an unreadable WAL-family
 * name after a clean close is outcome_unknown too.  Neither is absorbed,
 * and the sealed graph's admission stays closed. */
static void
test_restore_reconcile_sealed_close_unknown (gconstpointer data)
{
  gboolean unreadable = GPOINTER_TO_INT (data);
  SealFixture fixture = { 0 };
  authority_seal_fixture_init (&fixture,
      "wyl-restore-reconcile-close-XXXXXX");
  restore_reconcile_write_wal (&fixture);
  restore_reconcile_seal (&fixture);
  g_autofree gchar *authority = restore_reconcile_authority (&fixture);
  RestoreReconcileHook hook = {
    .fixture = &fixture, .quiesce_rc = WYRELOG_E_INTERNAL,
    .closed_rc = unreadable ? WYRELOG_E_OK : WYRELOG_E_IO,
    .closed_unreadable = unreadable,
  };
  wyl_fact_graph_seal_set_test_hook (restore_reconcile_hook, &hook);
  WylFactGraphReconcileForRestoreOutcome outcome = { 0 };
  wyrelog_error_t rc = restore_reconcile_call (&fixture, &outcome);
  wyl_fact_graph_seal_set_test_hook (NULL, NULL);
  g_assert_cmpint (rc, ==, unreadable ? WYRELOG_E_POLICY : WYRELOG_E_IO);
  g_assert_true (outcome.outcome_unknown);
  g_assert_false (outcome.absorbed);
  g_assert_false (outcome.engine_evicted);
  g_autofree gchar *authority_after = restore_reconcile_authority (&fixture);
  g_assert_cmpstr (authority_after, ==, authority);
  g_assert_cmpint (restore_reconcile_admission (&fixture), ==,
      WYL_FACT_GRAPH_ADMISSION_CLOSED);
  if (unreadable) {
    g_autofree gchar *path = restore_reconcile_graph_file (&fixture,
            "facts.duckdb.wal.checkpoint");
    g_assert_cmpint (g_rmdir (path), ==, 0);
  }
  restore_reconcile_finish (&fixture);
}

/* SEALED with a real WAL but no main: refused before any open, so no main
 * is created and the WAL is not touched. */
static void
test_restore_reconcile_sealed_missing_main (void)
{
  SealFixture fixture = { 0 };
  authority_seal_fixture_init (&fixture,
      "wyl-restore-reconcile-sealed-missing-XXXXXX");
  restore_reconcile_write_wal (&fixture);
  restore_reconcile_seal (&fixture);
  g_autofree gchar *main_path = restore_reconcile_graph_file (&fixture,
          "facts.duckdb");
  g_assert_cmpint (g_remove (main_path), ==, 0);
  WylFactGraphReconcileForRestoreOutcome outcome = { 0 };
  restore_reconcile_refused (&fixture, WYRELOG_E_POLICY, &outcome);
  g_assert_false (g_file_test (main_path, G_FILE_TEST_EXISTS));
  g_assert_true (restore_reconcile_any_wal (&fixture));
  restore_reconcile_finish (&fixture);
}

#ifdef __linux__
/* SEALED and clean, but the main lost the stage name provisioning left it
 * paired with: refused, though a main is there. */
static void
test_restore_reconcile_sealed_unpaired_main (void)
{
  SealFixture fixture = { 0 };
  authority_seal_fixture_init (&fixture,
      "wyl-restore-reconcile-sealed-unpaired-XXXXXX");
  restore_reconcile_seal (&fixture);
  g_autofree gchar *dir_path = restore_reconcile_graph_file (&fixture, NULL);
  g_autoptr (GDir) dir = g_dir_open (dir_path, 0, NULL);
  g_assert_nonnull (dir);
  guint removed = 0;
  const gchar *name = NULL;
  while ((name = g_dir_read_name (dir)) != NULL) {
    if (!g_str_has_prefix (name, "provision-"))
      continue;
    g_autofree gchar *stage = g_build_filename (dir_path, name, NULL);
    g_assert_cmpint (g_remove (stage), ==, 0);
    removed++;
  }
  g_assert_cmpuint (removed, ==, 1);
  WylFactGraphReconcileForRestoreOutcome outcome = { 0 };
  restore_reconcile_refused (&fixture, WYRELOG_E_POLICY, &outcome);
  restore_reconcile_finish (&fixture);
}
#endif

/* Declines like build_graph_engine does for a sealed graph. */
static wyrelog_error_t
restore_reconcile_sealed_build (const WylFactGraphKey *key,
    WylEngine **out_engine, gpointer user_data)
{
  (void) key;
  (void) user_data;
  *out_engine = NULL;
  return WYRELOG_E_POLICY;
}

/* Boot replay closes a SEALED graph's admission after its refresh, but a
 * refresh of a key the runtime has never held -- on a fresh manager, as
 * after a restart -- mints the entry OPEN whatever its build answers, and
 * the boot path that rejects a scheduler submission refreshes without the
 * close.  A refusal of such a graph leaves its admission CLOSED: only a
 * DEGRADED graph is handed back OPEN. */
static void
test_restore_reconcile_sealed_minted_open (void)
{
  SealFixture fixture = { 0 };
  authority_seal_fixture_init (&fixture,
      "wyl-restore-reconcile-minted-XXXXXX");
  restore_reconcile_seal (&fixture);
  restore_reconcile_plant (&fixture, "facts.duckdb.wal.checkpoint");
  g_clear_pointer (&fixture.manager, wyl_fact_graph_runtime_manager_unref);
  g_assert_cmpint (wyl_fact_graph_runtime_manager_new (&fixture.manager), ==,
      WYRELOG_E_OK);
  WylFactGraphKey key = { 0 };
  g_assert_cmpint (wyl_fact_graph_key_init (&key, "tenant-a", "orders"), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_runtime_manager_refresh (fixture.manager,
      &key, restore_reconcile_sealed_build, NULL, NULL), ==,
      WYRELOG_E_POLICY);
  wyl_fact_graph_key_clear (&key);
  g_assert_cmpint (restore_reconcile_admission (&fixture), ==,
      WYL_FACT_GRAPH_ADMISSION_OPEN);
  g_autofree gchar *authority = restore_reconcile_authority (&fixture);
  g_autofree gchar *files = restore_reconcile_snapshot (&fixture, FALSE);
  WylFactGraphReconcileForRestoreOutcome outcome = { 0 };
  g_assert_cmpint (restore_reconcile_call (&fixture, &outcome), ==,
      WYRELOG_E_POLICY);
  g_assert_false (outcome.durable_applied);
  g_assert_false (outcome.outcome_unknown);
  g_autofree gchar *authority_after = restore_reconcile_authority (&fixture);
  g_autofree gchar *files_after = restore_reconcile_snapshot (&fixture,
          FALSE);
  g_assert_cmpstr (authority_after, ==, authority);
  g_assert_cmpstr (files_after, ==, files);
  g_assert_cmpint (restore_reconcile_admission (&fixture), ==,
      WYL_FACT_GRAPH_ADMISSION_CLOSED);
  restore_reconcile_finish (&fixture);
}

/* The store transaction failing at either injected stage answers IO,
 * which may or may not have committed: outcome_unknown, so the admission
 * the call closed stays closed.  The transaction rolled back, so the
 * authority is still DEGRADED as it was. */
static void
test_restore_reconcile_store_fault (gconstpointer data)
{
  WylPolicyGraphAuthorityMutationFailStage stage = GPOINTER_TO_INT (data);
  SealFixture fixture = { 0 };
  authority_seal_fixture_init (&fixture,
      "wyl-restore-reconcile-store-fault-XXXXXX");
  restore_reconcile_degrade (&fixture);
  g_assert_cmpint (restore_reconcile_admission (&fixture), ==,
      WYL_FACT_GRAPH_ADMISSION_OPEN);
  g_autofree gchar *authority = restore_reconcile_authority (&fixture);
  wyl_policy_store_graph_authority_mutation_fail_once (fixture.policy, stage);
  WylFactGraphReconcileForRestoreOutcome outcome = { 0 };
  g_assert_cmpint (restore_reconcile_call (&fixture, &outcome), ==,
      WYRELOG_E_IO);
  g_assert_true (outcome.validated);
  g_assert_true (outcome.outcome_unknown);
  g_assert_false (outcome.durable_applied);
  g_assert_false (outcome.absorbed);
  g_assert_false (outcome.engine_evicted);
  g_assert_cmpint (outcome.store_rc, ==, WYRELOG_E_IO);
  g_autofree gchar *authority_after = restore_reconcile_authority (&fixture);
  g_assert_cmpstr (authority_after, ==, authority);
  g_assert_cmpint (restore_reconcile_admission (&fixture), ==,
      WYL_FACT_GRAPH_ADMISSION_CLOSED);
  restore_reconcile_finish (&fixture);
}

/* An authority change between the pre-read and the token is BUSY under
 * the token, before any file is read.  The graph is SEALED and clean, so
 * without the re-read the call would answer OK; the admission the seal
 * closed stays closed. */
static void
test_restore_reconcile_authority_raced (void)
{
  SealFixture fixture = { 0 };
  authority_seal_fixture_init (&fixture,
      "wyl-restore-reconcile-raced-XXXXXX");
  restore_reconcile_seal (&fixture);
  g_autofree gchar *files = restore_reconcile_snapshot (&fixture, FALSE);
  RestoreReconcileHook hook = {
    .fixture = &fixture, .quiesce_rc = WYRELOG_E_INTERNAL,
    .bump_authority = TRUE,
  };
  wyl_fact_graph_seal_set_test_hook (restore_reconcile_hook, &hook);
  WylFactGraphReconcileForRestoreOutcome outcome = { 0 };
  g_assert_cmpint (restore_reconcile_call (&fixture, &outcome), ==,
      WYRELOG_E_BUSY);
  wyl_fact_graph_seal_set_test_hook (NULL, NULL);
  g_assert_cmpuint (hook.quiesced_seen, ==, 1);
  g_assert_false (outcome.durable_applied);
  g_assert_false (outcome.outcome_unknown);
  g_assert_false (outcome.engine_evicted);
  g_assert_cmpint (outcome.store_rc, ==, WYRELOG_E_OK);
  g_autofree gchar *files_after = restore_reconcile_snapshot (&fixture,
          FALSE);
  g_assert_cmpstr (files_after, ==, files);
  g_assert_cmpint (restore_reconcile_admission (&fixture), ==,
      WYL_FACT_GRAPH_ADMISSION_CLOSED);
  restore_reconcile_finish (&fixture);
}

/* SEALED with no WAL name: nothing to do, nothing durable. */
static void
test_restore_reconcile_sealed_clean (void)
{
  SealFixture fixture = { 0 };
  authority_seal_fixture_init (&fixture, "wyl-restore-reconcile-noop-XXXXXX");
  restore_reconcile_seal (&fixture);
  g_autofree gchar *authority = restore_reconcile_authority (&fixture);
  g_autofree gchar *files = restore_reconcile_snapshot (&fixture, FALSE);
  WylFactGraphReconcileForRestoreOutcome outcome = { 0 };
  g_assert_cmpint (restore_reconcile_call (&fixture, &outcome), ==,
      WYRELOG_E_OK);
  g_assert_false (outcome.absorbed);
  g_assert_false (outcome.validated);
  g_assert_false (outcome.durable_applied);
  g_autofree gchar *authority_after = restore_reconcile_authority (&fixture);
  g_autofree gchar *files_after = restore_reconcile_snapshot (&fixture,
          FALSE);
  g_assert_cmpstr (authority_after, ==, authority);
  g_assert_cmpstr (files_after, ==, files);
  g_assert_cmpint (restore_reconcile_admission (&fixture), ==,
      WYL_FACT_GRAPH_ADMISSION_CLOSED);
  restore_reconcile_finish (&fixture);
}

/* ACTIVE is refused before anything is closed, even holding a real WAL the
 * absorb could fold. */
static void
test_restore_reconcile_active_refused (void)
{
  SealFixture fixture = { 0 };
  authority_seal_fixture_init (&fixture,
      "wyl-restore-reconcile-active-XXXXXX");
  restore_reconcile_write_wal (&fixture);
  WylFactGraphReconcileForRestoreOutcome outcome = { 0 };
  restore_reconcile_refused (&fixture, WYRELOG_E_POLICY, &outcome);
  g_assert_cmpint (restore_reconcile_admission (&fixture), ==,
      WYL_FACT_GRAPH_ADMISSION_OPEN);
  restore_reconcile_finish (&fixture);
}

/* A graph restore journal and claim on a sibling graph of the tenant,
 * created through the journal store as a restore begin would. */
static void
restore_reconcile_plant_journal (SealFixture *fixture)
{
  const wyl_policy_fact_graph_column_t graph_columns[] = {
    {"order_id", "symbol"},
  };
  const wyl_policy_fact_graph_relation_t graph_relations[] = {
    {"orders-rel", graph_columns, G_N_ELEMENTS (graph_columns)},
  };
  const wyl_policy_fact_graph_create_options_t graph_opts = {
    .tenant_id = "tenant-a", .graph_id = "beta", .fact_root = fixture->root,
    .schema_version = 1, .owner_scope = "tenant-a",
    .relations = graph_relations, .n_relations = G_N_ELEMENTS (graph_relations),
  };
  g_assert_cmpint (wyl_policy_store_create_fact_graph (fixture->policy,
      &graph_opts, NULL), ==, WYRELOG_E_OK);
  WylFactOfflineBackupManifest manifest = { 0 };
  g_assert_cmpint (wyl_fact_offline_backup_manifest_init (&manifest,
      "tenant-a", 7), ==, WYRELOG_E_OK);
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
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_create
        (fixture->policy, &initial, &created, &current), ==, WYRELOG_E_OK);
  g_assert_cmpint (created, ==, WYL_FACT_OFFLINE_RESTORE_STORE_APPLIED);
}

/* The status carries no admission generation; the only reader is a close,
 * which bumps it when the graph was OPEN.  So probe with a close that is
 * undone at once: an OPEN graph ends the probe OPEN again but two
 * generations on (*out_bumps), a CLOSED one is left untouched. */
static guint64
restore_reconcile_admission_generation (SealFixture *fixture,
    guint64 *out_bumps)
{
  WylFactGraphKey key = { 0 };
  g_assert_cmpint (wyl_fact_graph_key_init (&key, "tenant-a", "orders"), ==,
      WYRELOG_E_OK);
  WylFactGraphAdmission previous = WYL_FACT_GRAPH_ADMISSION_CLOSED;
  guint64 generation = 0;
  g_assert_cmpint (wyl_fact_graph_runtime_manager_close_admission_with_previous
        (fixture->manager, &key, &previous, &generation), ==, WYRELOG_E_OK);
  *out_bumps = 0;
  if (previous == WYL_FACT_GRAPH_ADMISSION_OPEN) {
    g_assert_cmpint (wyl_fact_graph_runtime_manager_open_admission
          (fixture->manager, &key), ==, WYRELOG_E_OK);
    generation--;
    *out_bumps = 2;
  }
  wyl_fact_graph_key_clear (&key);
  return generation;
}

/* A refusal of the read-only pre-check: answered before the runtime is
 * closed, drained or quiesced, so not even the admission generation moves
 * and the quiesced phase is never reached. */
static void
restore_reconcile_refused_untouched (SealFixture *fixture,
    wyrelog_error_t expected, WylFactGraphReconcileForRestoreOutcome *outcome)
{
  guint64 bumps = 0;
  guint64 generation = restore_reconcile_admission_generation (fixture,
          &bumps);
  RestoreReconcileHook hook = {
    .fixture = fixture, .quiesce_rc = WYRELOG_E_INTERNAL,
  };
  wyl_fact_graph_seal_set_test_hook (restore_reconcile_hook, &hook);
  restore_reconcile_refused (fixture, expected, outcome);
  wyl_fact_graph_seal_set_test_hook (NULL, NULL);
  g_assert_cmpuint (hook.quiesced_seen, ==, 0);
  g_assert_cmpuint (hook.validated_seen, ==, 0);
  guint64 after_bumps = 0;
  g_assert_cmpuint (restore_reconcile_admission_generation (fixture,
      &after_bumps), ==, generation + bumps);
  g_assert_cmpuint (after_bumps, ==, bumps);
  g_assert_false (outcome->validated);
  g_assert_cmpint (outcome->store_rc, ==, WYRELOG_E_OK);
}

/* A pending restore journal is CONFLICT, read before anything is closed;
 * the store transaction never runs. */
static void
test_restore_reconcile_pending_journal (void)
{
  SealFixture fixture = { 0 };
  authority_seal_fixture_init (&fixture,
      "wyl-restore-reconcile-journal-XXXXXX");
  restore_reconcile_degrade (&fixture);
  restore_reconcile_plant_journal (&fixture);
  WylFactGraphReconcileForRestoreOutcome outcome = { 0 };
  restore_reconcile_refused_untouched (&fixture, WYRELOG_E_CONFLICT,
      &outcome);
  g_assert_cmpint (restore_reconcile_admission (&fixture), ==,
      WYL_FACT_GRAPH_ADMISSION_OPEN);
  restore_reconcile_finish (&fixture);
}

/* A SEALED graph holding a real WAL the absorb could fold is CONFLICT too
 * while a restore is pending: the pre-check precedes every state arm, so
 * the WAL stays byte for byte and nothing is absorbed. */
static void
test_restore_reconcile_sealed_wal_pending_journal (void)
{
  SealFixture fixture = { 0 };
  authority_seal_fixture_init (&fixture,
      "wyl-restore-reconcile-sealed-journal-XXXXXX");
  restore_reconcile_write_wal (&fixture);
  restore_reconcile_seal (&fixture);
  restore_reconcile_plant_journal (&fixture);
  WylFactGraphReconcileForRestoreOutcome outcome = { 0 };
  restore_reconcile_refused_untouched (&fixture, WYRELOG_E_CONFLICT,
      &outcome);
  g_assert_false (outcome.absorbed);
  g_autofree gchar *wal = restore_reconcile_graph_file (&fixture,
          "facts.duckdb.wal");
  g_assert_true (g_file_test (wal, G_FILE_TEST_IS_REGULAR));
  restore_reconcile_finish (&fixture);
}

/* Provisioning not exactly one active row naming the store: POLICY, read
 * before anything is closed, so nothing changes. */
static void
test_restore_reconcile_provisioning_not_active (void)
{
  SealFixture fixture = { 0 };
  authority_seal_fixture_init (&fixture,
      "wyl-restore-reconcile-provisioning-XXXXXX");
  restore_reconcile_degrade (&fixture);
  g_assert_cmpint (sqlite3_exec (wyl_policy_store_get_db (fixture.policy),
      "DROP TRIGGER fact_graph_provisioning_immutable;"
      "DROP TRIGGER fact_graph_provisioning_update_guard;"
      "UPDATE fact_graph_provisioning SET phase='verified';", NULL, NULL,
      NULL), ==, SQLITE_OK);
  WylFactGraphReconcileForRestoreOutcome outcome = { 0 };
  restore_reconcile_refused_untouched (&fixture, WYRELOG_E_POLICY, &outcome);
  g_assert_cmpint (restore_reconcile_admission (&fixture), ==,
      WYL_FACT_GRAPH_ADMISSION_OPEN);
  restore_reconcile_finish (&fixture);
}

/* Another owner holding the graph's quiescence is BUSY, nothing changed. */
static void
test_restore_reconcile_quiescence_busy (void)
{
  SealFixture fixture = { 0 };
  authority_seal_fixture_init (&fixture, "wyl-restore-reconcile-busy-XXXXXX");
  restore_reconcile_degrade (&fixture);
  WylFactGraphKey key = { 0 };
  g_assert_cmpint (wyl_fact_graph_key_init (&key, "tenant-a", "orders"), ==,
      WYRELOG_E_OK);
  WylFactGraphQuiescenceToken *token = NULL;
  g_assert_cmpint (wyl_fact_graph_runtime_manager_quiesce (fixture.manager,
      &key, 0, &token), ==, WYRELOG_E_OK);
  WylFactGraphReconcileForRestoreOutcome outcome = { 0 };
  restore_reconcile_refused (&fixture, WYRELOG_E_BUSY, &outcome);
  g_assert_false (outcome.validated);
  wyl_fact_graph_quiescence_token_release (token);
  wyl_fact_graph_key_clear (&key);
  g_assert_cmpint (restore_reconcile_admission (&fixture), ==,
      WYL_FACT_GRAPH_ADMISSION_OPEN);
  restore_reconcile_finish (&fixture);
}

/* A WAL name that appears once the validation closed is POLICY: the graph
 * stays DEGRADED and the store transaction never runs. */
static void
test_restore_reconcile_wal_after_validation (void)
{
  SealFixture fixture = { 0 };
  authority_seal_fixture_init (&fixture,
      "wyl-restore-reconcile-revalidate-XXXXXX");
  restore_reconcile_degrade (&fixture);
  g_autofree gchar *authority = restore_reconcile_authority (&fixture);
  RestoreReconcileHook hook = {
    .fixture = &fixture, .quiesce_rc = WYRELOG_E_INTERNAL, .plant_wal = TRUE,
  };
  wyl_fact_graph_seal_set_test_hook (restore_reconcile_hook, &hook);
  WylFactGraphReconcileForRestoreOutcome outcome = { 0 };
  g_assert_cmpint (restore_reconcile_call (&fixture, &outcome), ==,
      WYRELOG_E_POLICY);
  wyl_fact_graph_seal_set_test_hook (NULL, NULL);
  g_assert_cmpuint (hook.validated_seen, ==, 1);
  g_assert_true (outcome.validated);
  g_assert_false (outcome.durable_applied);
  g_assert_cmpint (outcome.store_rc, ==, WYRELOG_E_OK);
  g_autofree gchar *authority_after = restore_reconcile_authority (&fixture);
  g_assert_cmpstr (authority_after, ==, authority);
  g_assert_cmpint (restore_reconcile_admission (&fixture), ==,
      WYL_FACT_GRAPH_ADMISSION_OPEN);
  restore_reconcile_finish (&fixture);
}

/* Through the handle: the coordinator is taken and released around the
 * call, and the graph ends SEALED. */
static void
test_restore_reconcile_handle_seals (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-restore-reconcile-handle-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *policy_path = g_build_filename (root, "policy.sqlite",
          NULL);
  {
    g_autoptr (wyl_policy_store_t) policy = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &policy), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (policy), ==,
        WYRELOG_E_OK);
    create_provisioned_graph_fixture (policy, root, "tenant-a", "orders");
    append_provisioned_batch (policy, root, "tenant-a", "orders");
    SealFixture view = { .root = root, .policy = policy };
    restore_reconcile_degrade (&view);
  }
  g_autoptr (WylHandle) handle = NULL;
  WylHandleOpenOptions options = {.policy_store_path = policy_path,
                                  .fact_root = root};
  g_assert_cmpint (wyl_handle_open_with_options (&options, &handle), ==,
      WYRELOG_E_OK);
  g_autoptr (WylServiceAuthWriteLease) lease = NULL;
  g_assert_cmpint (wyl_service_auth_authority_acquire_write
        (wyl_handle_get_service_auth_authority (handle), handle, NULL,
      &lease), ==, WYRELOG_E_OK);
  PublicationLockTrace trace = { 0 };
  g_mutex_init (&trace.mutex);
  trace.events = g_array_new (FALSE, FALSE,
          sizeof (WylFactPublicationLockEvent));
  wyl_policy_fact_graph_info_t info = {
    .tenant_id = "tenant-a", .graph_id = "orders",
  };
  WylFactGraphReconcileForRestoreOutcome outcome = { 0 };
  wyl_fact_publication_lock_event_set_hook (publication_lock_trace_event,
      &trace);
  wyrelog_error_t rc = wyl_handle_reconcile_fact_graph_for_restore (handle,
          lease, &info, G_TIME_SPAN_SECOND, &outcome);
  wyl_fact_publication_lock_event_set_hook (NULL, NULL);
  g_assert_cmpint (wyl_service_auth_write_lease_release_terminal (&lease),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (rc, ==, WYRELOG_E_OK);
  g_assert_true (outcome.durable_applied);
  guint acquired = G_MAXUINT, released = G_MAXUINT;
  for (guint i = 0; i < trace.events->len; i++) {
    WylFactPublicationLockEvent event =
        g_array_index (trace.events, WylFactPublicationLockEvent, i);
    if (event.domain != WYL_FACT_PUBLICATION_LOCK_HANDLE_COORDINATOR)
      continue;
    if (event.phase == WYL_FACT_PUBLICATION_LOCK_ACQUIRED)
      acquired = i;
    else if (event.phase == WYL_FACT_PUBLICATION_LOCK_RELEASED)
      released = i;
  }
  g_assert_cmpuint (acquired, !=, G_MAXUINT);
  g_assert_cmpuint (released, !=, G_MAXUINT);
  g_assert_cmpuint (acquired, <, released);
  g_array_free (trace.events, TRUE);
  g_mutex_clear (&trace.mutex);
  g_clear_object (&handle);
  {
    g_autoptr (wyl_policy_store_t) observer = NULL;
    g_assert_cmpint (wyl_policy_store_open (policy_path, &observer), ==,
        WYRELOG_E_OK);
    WylPolicyGraphAuthorityRecord *authority = NULL;
    g_assert_cmpint (wyl_policy_store_read_graph_authority (observer,
        "tenant-a", "orders", &authority), ==, WYRELOG_E_OK);
    g_assert_cmpint (authority->lifecycle_state, ==,
        WYL_POLICY_GRAPH_LIFECYCLE_SEALED);
    wyl_policy_graph_authority_record_free (authority);
  }
  remove_tree (root);
}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/fact-graph-restore-reconcile/degraded-seals",
      test_restore_reconcile_degraded_seals);
  static const gchar *const restore_reconcile_wal[][2] = {
    {"wal", "facts.duckdb.wal"},
    {"wal-checkpoint", "facts.duckdb.wal.checkpoint"},
    {"wal-recovery", "facts.duckdb.wal.recovery"},
  };
  for (gsize i = 0; i < G_N_ELEMENTS (restore_reconcile_wal); i++) {
    g_autofree gchar *name = g_strdup_printf
          ("/fact-graph-restore-reconcile/degraded-%s",
            restore_reconcile_wal[i][0]);
    g_test_add_data_func (name, restore_reconcile_wal[i][1],
        test_restore_reconcile_degraded_wal);
  }
  g_test_add_func ("/fact-graph-restore-reconcile/degraded-missing-main",
      test_restore_reconcile_degraded_missing_main);
  g_test_add_func ("/fact-graph-restore-reconcile/degraded-truncated-main",
      test_restore_reconcile_degraded_truncated_main);
  g_test_add_func ("/fact-graph-restore-reconcile/sealed-wal-absorbed",
      test_restore_reconcile_sealed_wal_absorbed);
  g_test_add_func ("/fact-graph-restore-reconcile/sealed-wal-garbage",
      test_restore_reconcile_sealed_wal_garbage);
  g_test_add_func ("/fact-graph-restore-reconcile/sealed-clean",
      test_restore_reconcile_sealed_clean);
  g_test_add_func ("/fact-graph-restore-reconcile/active-refused",
      test_restore_reconcile_active_refused);
  g_test_add_func ("/fact-graph-restore-reconcile/pending-journal",
      test_restore_reconcile_pending_journal);
  g_test_add_func ("/fact-graph-restore-reconcile/sealed-wal-pending-journal",
      test_restore_reconcile_sealed_wal_pending_journal);
  g_test_add_func ("/fact-graph-restore-reconcile/sealed-wal-partial",
      test_restore_reconcile_sealed_wal_partial);
  g_test_add_data_func ("/fact-graph-restore-reconcile/sealed-close-failed",
      GINT_TO_POINTER (FALSE), test_restore_reconcile_sealed_close_unknown);
  g_test_add_data_func
    ("/fact-graph-restore-reconcile/sealed-close-unreadable",
      GINT_TO_POINTER (TRUE), test_restore_reconcile_sealed_close_unknown);
  g_test_add_func ("/fact-graph-restore-reconcile/sealed-missing-main",
      test_restore_reconcile_sealed_missing_main);
#ifdef __linux__
  g_test_add_func ("/fact-graph-restore-reconcile/sealed-unpaired-main",
      test_restore_reconcile_sealed_unpaired_main);
#endif
  g_test_add_func ("/fact-graph-restore-reconcile/sealed-minted-open",
      test_restore_reconcile_sealed_minted_open);
  g_test_add_data_func
    ("/fact-graph-restore-reconcile/store-fault-after-update",
      GINT_TO_POINTER (WYL_POLICY_GRAPH_AUTHORITY_MUTATION_FAIL_AFTER_UPDATE),
      test_restore_reconcile_store_fault);
  g_test_add_data_func
    ("/fact-graph-restore-reconcile/store-fault-before-finish",
      GINT_TO_POINTER (WYL_POLICY_GRAPH_AUTHORITY_MUTATION_FAIL_BEFORE_FINISH),
      test_restore_reconcile_store_fault);
  g_test_add_func ("/fact-graph-restore-reconcile/authority-raced",
      test_restore_reconcile_authority_raced);
  g_test_add_func ("/fact-graph-restore-reconcile/provisioning-not-active",
      test_restore_reconcile_provisioning_not_active);
  g_test_add_func ("/fact-graph-restore-reconcile/quiescence-busy",
      test_restore_reconcile_quiescence_busy);
  g_test_add_func ("/fact-graph-restore-reconcile/wal-after-validation",
      test_restore_reconcile_wal_after_validation);
  g_test_add_func ("/fact-graph-restore-reconcile/handle-seals",
      test_restore_reconcile_handle_seals);
  return wyl_test_normalize_exit_status (g_test_run ());
}
