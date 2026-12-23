#include "human-user-test-support.h"
/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "test-exit-status.h"

#include <glib.h>
#include <glib/gstdio.h>
#include <sqlite3.h>
#ifndef G_OS_WIN32
#include <errno.h>
#endif

#include "wyrelog/fact/offline-restore-journal-store-private.h"
#include "wyrelog/wyl-keyprovider-file-private.h"

#ifndef G_OS_WIN32
#include <sys/wait.h>
#include <unistd.h>
#endif

#define OP_A "018f22d0-7b6d-7a5b-8c31-123456789abc"
#define OP_B "018f22d0-7b6d-7a5b-8c31-123456789abd"
#define OP_C "018f22d0-7b6d-7a5b-8c31-123456789abe"
#define OP_D "018f22d0-7b6d-7a5b-8c31-123456789abf"
#define OP_E "018f22d0-7b6d-7a5b-8c31-123456789ac0"
#define OP_F "018f22d0-7b6d-7a5b-8c31-123456789ac1"
#define OLD_PROVISION "018f22d0-7b6d-7a5b-8c31-123456789ac2"

static void init_journal (WylFactOfflineRestoreJournal *journal,
    const gchar *operation_uuid);
static void clone_journal (const WylFactOfflineRestoreJournal *source,
    WylFactOfflineRestoreJournal *destination);
static gint row_count (wyl_policy_store_t *store, const gchar *table);

/* Terminal history as it was before #1569 added terminal_lifecycle_state,
 * with its no-update guard; each test adds its own no-delete guard. */
#define LEGACY_TERMINAL_HISTORY_SQL \
  "CREATE TABLE IF NOT EXISTS fact_offline_restore_terminal_history (" \
  "operation_uuid TEXT NOT NULL,tenant_id TEXT NOT NULL,scope TEXT NOT NULL " \
  "CHECK(scope IN ('tenant','graph')) ," \
  "graph_id TEXT NOT NULL,replacement_uuid TEXT NOT NULL," \
  "old_provisioning_uuid TEXT NOT NULL,store_uuid TEXT NOT NULL," \
  "tenant_lifecycle_generation INTEGER NOT NULL," \
  "tenant_reconciliation_generation INTEGER NOT NULL," \
  "graph_lifecycle_generation INTEGER NOT NULL," \
  "graph_reconciliation_generation INTEGER NOT NULL," \
  "journal_revision INTEGER NOT NULL,companion_basename TEXT NOT NULL," \
  "phase TEXT NOT NULL,attempt INTEGER NOT NULL,created_at INTEGER NOT NULL," \
  "updated_at INTEGER NOT NULL,PRIMARY KEY(operation_uuid,graph_id)," \
  "FOREIGN KEY(operation_uuid) REFERENCES fact_offline_restore_receipts(operation_uuid) " \
  "DEFERRABLE INITIALLY DEFERRED);" \
  "CREATE TRIGGER IF NOT EXISTS fact_offline_restore_terminal_history_no_update " \
  "BEFORE UPDATE ON fact_offline_restore_terminal_history BEGIN " \
  "SELECT RAISE(ABORT,'restore terminal history is immutable'); END;"


static gboolean
write_policy_key (const gchar *path)
{
  guint8 key[32];
  for (gsize i = 0; i < sizeof key; i++)
    key[i] = (guint8) (17 + i);
  return g_file_set_contents (path, (const gchar *) key, sizeof key, NULL);
}

static wyrelog_error_t
open_encrypted_store (const gchar *path, const gchar *key_path,
    wyl_policy_store_t **out_store)
{
  wyl_keyprovider_file_t *provider = wyl_keyprovider_file_new (key_path);
  if (provider == NULL)
    return WYRELOG_E_IO;
  wyl_policy_store_open_options_t options = {
    .path = path,
    .keyprovider_vtable = wyl_keyprovider_file_get_vtable (),
    .keyprovider_state = provider,
    .keyprovider_state_free = (void (*)(gpointer)) wyl_keyprovider_file_free,
    .require_encrypted = TRUE,
  };
  return wyl_policy_store_open_with_options (&options, out_store);
}

static void
remove_test_directory (const gchar *path)
{
  GDir *directory = g_dir_open (path, 0, NULL);
  if (directory != NULL) {
    const gchar *entry;
    while ((entry = g_dir_read_name (directory)) != NULL) {
      g_autofree gchar *child = g_build_filename (path, entry, NULL);
      g_assert_cmpint (g_remove (child), ==, 0);
    }
    g_dir_close (directory);
  }
  g_assert_cmpint (g_rmdir (path), ==, 0);
}

#ifndef G_OS_WIN32
typedef enum
{
  ABRUPT_CREATE,
  ABRUPT_CAS,
  ABRUPT_RELEASE,
} AbruptMutation;

static gint
abrupt_mutation_child (const gchar *store_path, const gchar *key_path,
    AbruptMutation mutation)
{
  /* Deliberately leave the SQLite/key-provider handles open: the caller
   * terminates this process immediately after this function returns. */
  wyl_policy_store_t *store = NULL;
  if (open_encrypted_store (store_path, key_path, &store) != WYRELOG_E_OK)
    return 10;
  WylFactOfflineRestoreStoreResult result = 0;
  if (mutation == ABRUPT_CREATE) {
    WylFactOfflineRestoreJournal journal = { 0 };
    WylFactOfflineRestoreJournal committed = { 0 };
    init_journal (&journal, OP_A);
    wyrelog_error_t rc = wyl_fact_offline_restore_journal_store_create
          (store, &journal, &result, &committed);
    wyl_fact_offline_restore_journal_clear (&committed);
    wyl_fact_offline_restore_journal_clear (&journal);
    return rc == WYRELOG_E_OK
           && result == WYL_FACT_OFFLINE_RESTORE_STORE_APPLIED ? 0 : 11;
  }
  WylFactOfflineRestoreJournal current = { 0 };
  wyrelog_error_t rc = wyl_fact_offline_restore_journal_store_load (store,
          OP_A, &current);
  if (rc != WYRELOG_E_OK)
    return 12;
  if (mutation == ABRUPT_CAS) {
    WylFactOfflineRestoreJournal desired = { 0 };
    clone_journal (&current, &desired);
    rc = wyl_fact_offline_restore_journal_decide (&desired,
            WYL_FACT_OFFLINE_RESTORE_DECISION_ROLLBACK);
    WylFactOfflineRestoreJournal committed = { 0 };
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_offline_restore_journal_store_cas (store, 1, &desired,
              &result, &committed);
    wyl_fact_offline_restore_journal_clear (&committed);
    wyl_fact_offline_restore_journal_clear (&desired);
    wyl_fact_offline_restore_journal_clear (&current);
    return rc == WYRELOG_E_OK
           && result == WYL_FACT_OFFLINE_RESTORE_STORE_APPLIED ? 0 : 13;
  }
  rc = wyl_fact_offline_restore_journal_store_release (store,
          current.revision, OP_A, &result);
  wyl_fact_offline_restore_journal_clear (&current);
  return rc == WYRELOG_E_OK
         && result == WYL_FACT_OFFLINE_RESTORE_STORE_APPLIED ? 0 : 14;
}

static void
run_abrupt_mutation (const gchar *store_path, const gchar *key_path,
    AbruptMutation mutation)
{
  pid_t child = fork ();
  g_assert_cmpint (child, >=, 0);
  if (child == 0)
    WYL_TEST__EXIT (abrupt_mutation_child (store_path, key_path, mutation));
  gint status = 0;
  pid_t waited;
  do {
    waited = waitpid (child, &status, 0);
  } while (waited < 0 && errno == EINTR);
  g_assert_cmpint (waited, ==, child);
  g_assert_true (WIFEXITED (status));
  g_assert_cmpint (WEXITSTATUS (status), ==, 0);
}

static void
encrypted_abrupt_exit (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *directory =
      g_dir_make_tmp ("wyl-restore-crash-XXXXXX", &error);
  g_assert_no_error (error);
  g_assert_nonnull (directory);
  g_autofree gchar *store_path =
      g_build_filename (directory, "policy.store", NULL);
  g_autofree gchar *key_path =
      g_build_filename (directory, "policy.key", NULL);
  g_assert_true (write_policy_key (key_path));

  /* Seed the common encrypted database before any child inherits state. */
  g_autoptr (wyl_policy_store_t) store = NULL;
  g_assert_cmpint (open_encrypted_store (store_path, key_path, &store), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  /* Exercise the one-table upgrade path used by stores created before
   * terminal receipts existed. */
  g_assert_cmpint (sqlite3_exec (wyl_policy_store_get_db (store),
      "DROP TABLE fact_offline_restore_receipts;", NULL, NULL, NULL), ==,
      SQLITE_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  gboolean created = FALSE;
  register_test_human (store, "tenant-owner");
  g_assert_cmpint (wyl_policy_store_create_tenant
        (store, "tenant-a", "tenant-owner", &created), ==, WYRELOG_E_OK);
  g_assert_true (created);
  for (guint operation = ABRUPT_CREATE; operation <= ABRUPT_RELEASE;
      operation++) {
    g_clear_pointer (&store, wyl_policy_store_close);
    run_abrupt_mutation (store_path, key_path, (AbruptMutation) operation);
    g_assert_cmpint (open_encrypted_store (store_path, key_path, &store), ==,
        WYRELOG_E_OK);
    g_auto (WylFactOfflineRestoreJournal) recovered = { 0 };
    if (operation == ABRUPT_RELEASE) {
      g_assert_cmpint (wyl_fact_offline_restore_journal_store_load
            (store, OP_A, &recovered), ==, WYRELOG_E_NOT_FOUND);
    } else {
      g_assert_cmpint (wyl_fact_offline_restore_journal_store_load
            (store, OP_A, &recovered), ==, WYRELOG_E_OK);
      g_assert_cmpuint (recovered.revision, ==,
          operation == ABRUPT_CAS ? 2 : 1);
      if (operation == ABRUPT_CAS)
        g_assert_cmpint (recovered.decision, ==,
            WYL_FACT_OFFLINE_RESTORE_DECISION_ROLLBACK);
    }
  }
  g_clear_pointer (&store, wyl_policy_store_close);
  remove_test_directory (directory);
}
#endif

static void
offline_restore_schema_migration_rejects_other_partial_shapes (void)
{
  for (guint malformed_receipt = 0; malformed_receipt < 2;
      malformed_receipt++) {
    g_autoptr (GError) error = NULL;
    g_autofree gchar *directory = g_dir_make_tmp
          ("wyl-restore-schema-shape-XXXXXX", &error);
    g_assert_no_error (error);
    g_assert_nonnull (directory);
    g_autofree gchar *store_path = g_build_filename (directory,
            "policy.store", NULL);
    g_autofree gchar *key_path = g_build_filename (directory,
            "policy.key", NULL);
    g_assert_true (write_policy_key (key_path));
    g_autoptr (wyl_policy_store_t) store = NULL;
    g_assert_cmpint (open_encrypted_store (store_path, key_path, &store), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (store), ==,
        WYRELOG_E_OK);
    const gchar *corruption = malformed_receipt
        ? "DROP TABLE fact_offline_restore_receipts;"
        "CREATE TABLE fact_offline_restore_receipts(operation_uuid TEXT);"
        : "DROP TABLE fact_offline_restore_graph_claims;";
    g_assert_cmpint (sqlite3_exec (wyl_policy_store_get_db (store),
        corruption, NULL, NULL, NULL), ==, SQLITE_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (store), ==,
        WYRELOG_E_POLICY);
    sqlite3_stmt *unchanged = NULL;
    const gchar *unchanged_sql = malformed_receipt
        ? "SELECT count(*) FROM pragma_table_info('fact_offline_restore_receipts');"
        : "SELECT count(*) FROM sqlite_master WHERE name='fact_offline_restore_graph_claims';";
    g_assert_cmpint (sqlite3_prepare_v2 (wyl_policy_store_get_db (store),
        unchanged_sql, -1, &unchanged, NULL), ==, SQLITE_OK);
    g_assert_cmpint (sqlite3_step (unchanged), ==, SQLITE_ROW);
    g_assert_cmpint (sqlite3_column_int (unchanged, 0), ==,
        malformed_receipt ? 1 : 0);
    sqlite3_finalize (unchanged);
    g_clear_pointer (&store, wyl_policy_store_close);
    remove_test_directory (directory);
  }
}

static gchar *schema_object_sql (sqlite3 *db, const gchar *name);

/* Receipts as they were after the graph_count migration and before #1594
 * added terminal_proof. */
#define GRAPH_COUNT_RECEIPTS_SQL \
  "CREATE TABLE fact_offline_restore_receipts (" \
  "operation_uuid TEXT PRIMARY KEY,tenant_id TEXT NOT NULL," \
  "scope TEXT NOT NULL CHECK(scope IN ('tenant','graph'))," \
  "selected_graph_id TEXT,manifest_sha256 BLOB NOT NULL CHECK(" \
  "typeof(manifest_sha256)='blob' AND length(manifest_sha256)=32)," \
  "final_revision INTEGER NOT NULL CHECK(typeof(final_revision)='integer' " \
  "AND final_revision>=1)," \
  "terminal_state TEXT NOT NULL CHECK(terminal_state IN " \
  "('aborted','committed'))," \
  "completed_at INTEGER NOT NULL CHECK(typeof(completed_at)='integer' " \
  "AND completed_at>=0)," \
  "graph_count INTEGER NOT NULL DEFAULT 0 CHECK(typeof(graph_count)=" \
  "'integer' AND graph_count BETWEEN 0 AND 1024)," \
  "CHECK((scope='tenant' AND selected_graph_id IS NULL) OR " \
  "(scope='graph' AND selected_graph_id IS NOT NULL)));"

static gchar *
strip_sql_whitespace (const gchar *sql)
{
  GString *stripped = g_string_new (NULL);
  for (const gchar * cursor = sql; *cursor != '\0'; cursor++) {
    if (!g_ascii_isspace (*cursor))
      g_string_append_c (stripped, *cursor);
  }
  return g_string_free (stripped, FALSE);
}

/* A migrated receipts table stores the same SQL as a fresh store's, apart
 * from whitespace. */
static void
assert_receipts_sql_matches_fresh (sqlite3 *db)
{
  g_autoptr (wyl_policy_store_t) fresh = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &fresh), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (fresh), ==, WYRELOG_E_OK);
  g_autofree gchar *fresh_sql = schema_object_sql (wyl_policy_store_get_db
            (fresh), "fact_offline_restore_receipts");
  g_autofree gchar *migrated_sql = schema_object_sql (db,
          "fact_offline_restore_receipts");
  g_autofree gchar *fresh_stripped = strip_sql_whitespace (fresh_sql);
  g_autofree gchar *migrated_stripped = strip_sql_whitespace (migrated_sql);
  g_assert_cmpstr (migrated_stripped, ==, fresh_stripped);
  g_assert_nonnull (strstr (fresh_stripped, "graph_count"));
  g_assert_nonnull (strstr (fresh_stripped,
      "terminal_proofTEXTNOTNULLDEFAULT'proved'"));
}

static void
offline_restore_receipt_graph_count_migration (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *directory = g_dir_make_tmp
        ("wyl-restore-receipt-count-migration-XXXXXX", &error);
  g_assert_no_error (error);
  g_assert_nonnull (directory);
  g_autofree gchar *store_path = g_build_filename (directory,
          "policy.store", NULL);
  g_autofree gchar *key_path = g_build_filename (directory,
          "policy.key", NULL);
  g_assert_true (write_policy_key (key_path));
  g_autoptr (wyl_policy_store_t) store = NULL;
  g_assert_cmpint (open_encrypted_store (store_path, key_path, &store), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  sqlite3 *db = wyl_policy_store_get_db (store);
  const gchar *legacy_schema =
      "DROP TABLE fact_offline_restore_receipts;"
      "CREATE TABLE fact_offline_restore_receipts ("
      "operation_uuid TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,"
      "scope TEXT NOT NULL CHECK(scope IN ('tenant','graph')),"
      "selected_graph_id TEXT,manifest_sha256 BLOB NOT NULL CHECK("
      "typeof(manifest_sha256)='blob' AND length(manifest_sha256)=32),"
      "final_revision INTEGER NOT NULL CHECK(typeof(final_revision)='integer' AND final_revision>=1),"
      "terminal_state TEXT NOT NULL CHECK(terminal_state IN ('aborted','committed')),"
      "completed_at INTEGER NOT NULL CHECK(typeof(completed_at)='integer' AND completed_at>=0),"
      "CHECK((scope='tenant' AND selected_graph_id IS NULL) OR "
      "(scope='graph' AND selected_graph_id IS NOT NULL)));"
      "INSERT INTO fact_offline_restore_receipts VALUES"
      "('legacy-abort','tenant-a','tenant',NULL,zeroblob(32),1,'aborted',100);"
      "INSERT INTO fact_offline_restore_receipts VALUES"
      "('legacy-graph-abort','tenant-a','graph','alpha',zeroblob(32),1,'aborted',100);"
      "INSERT INTO fact_offline_restore_receipts VALUES"
      "('legacy-commit','tenant-a','tenant',NULL,zeroblob(32),2,'committed',101);"
      "INSERT INTO fact_offline_restore_terminal_history(operation_uuid,"
      "tenant_id,scope,graph_id,replacement_uuid,old_provisioning_uuid,"
      "store_uuid,tenant_lifecycle_generation,"
      "tenant_reconciliation_generation,graph_lifecycle_generation,"
      "graph_reconciliation_generation,journal_revision,companion_basename,"
      "phase,attempt,created_at,updated_at) VALUES"
      "('legacy-commit','tenant-a','tenant','alpha','replacement','old',"
      "'store',1,1,1,1,2,'alpha.db','verified',0,100,101);";
  g_assert_cmpint (sqlite3_exec (db, legacy_schema, NULL, NULL, NULL), ==,
      SQLITE_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  WylPolicyOfflineRestoreReceipt *receipt = NULL;
  g_assert_cmpint (wyl_policy_store_offline_restore_receipt_lookup (store,
      "legacy-abort", &receipt), ==, WYRELOG_E_OK);
  g_assert_cmpuint (receipt->graph_count, ==, 0);
  wyl_policy_offline_restore_receipt_free (receipt);
  receipt = NULL;
  g_assert_cmpint (wyl_policy_store_offline_restore_receipt_lookup (store,
      "legacy-graph-abort", &receipt), ==, WYRELOG_E_OK);
  g_assert_cmpuint (receipt->graph_count, ==, 1);
  wyl_policy_offline_restore_receipt_free (receipt);
  receipt = NULL;
  g_assert_cmpint (wyl_policy_store_offline_restore_receipt_lookup (store,
      "legacy-commit", &receipt), ==, WYRELOG_E_OK);
  g_assert_cmpuint (receipt->graph_count, ==, 1);
  g_assert_false (receipt->terminal_proof_forced);
  wyl_policy_offline_restore_receipt_free (receipt);
  /* One create_schema carries a legacy table through graph_count and then
   * terminal_proof, and every row reads as proved. */
  g_assert_cmpint (row_count (store,
      "fact_offline_restore_receipts WHERE terminal_proof='proved'"), ==, 3);
  assert_receipts_sql_matches_fresh (db);
  g_clear_pointer (&store, wyl_policy_store_close);
  g_assert_cmpint (open_encrypted_store (store_path, key_path, &store), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  receipt = NULL;
  g_assert_cmpint (wyl_policy_store_offline_restore_receipt_lookup (store,
      "legacy-commit", &receipt), ==, WYRELOG_E_OK);
  g_assert_cmpuint (receipt->graph_count, ==, 1);
  g_assert_false (receipt->terminal_proof_forced);
  wyl_policy_offline_restore_receipt_free (receipt);
  g_clear_pointer (&store, wyl_policy_store_close);
  remove_test_directory (directory);
}

/* Terminal history gained terminal_lifecycle_state (#1569): the graph's
 * lifecycle when its restore terminalized.  Every row written before the
 * column existed was written by a terminalize that required the graph to
 * be active and unsealed, so the migration's default 'active' is true for
 * all of them and no backfill is needed. */
static void
offline_restore_terminal_history_lifecycle_migration (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *directory = g_dir_make_tmp
        ("wyl-restore-history-lifecycle-XXXXXX", &error);
  g_assert_no_error (error);
  g_assert_nonnull (directory);
  g_autofree gchar *store_path = g_build_filename (directory,
          "policy.store", NULL);
  g_autofree gchar *key_path = g_build_filename (directory,
          "policy.key", NULL);
  g_assert_true (write_policy_key (key_path));
  g_autoptr (wyl_policy_store_t) store = NULL;
  g_assert_cmpint (open_encrypted_store (store_path, key_path, &store), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  sqlite3 *db = wyl_policy_store_get_db (store);
  g_assert_cmpint (row_count (store,
      "pragma_table_info('fact_offline_restore_terminal_history') "
      "WHERE name='terminal_lifecycle_state'"), ==, 1);
  const gchar *legacy_schema =
      "DROP TABLE fact_offline_restore_terminal_history;"
      LEGACY_TERMINAL_HISTORY_SQL
      "CREATE TRIGGER IF NOT EXISTS fact_offline_restore_terminal_history_no_delete "
      "BEFORE DELETE ON fact_offline_restore_terminal_history BEGIN "
      "SELECT RAISE(ABORT,'restore terminal history is permanent'); END;"
      "INSERT INTO fact_offline_restore_receipts(operation_uuid,tenant_id,"
      "scope,selected_graph_id,manifest_sha256,final_revision,"
      "terminal_state,completed_at,graph_count) VALUES"
      "('legacy-commit','tenant-a','tenant',NULL,zeroblob(32),2,"
      "'committed',101,1);"
      "INSERT INTO fact_offline_restore_terminal_history VALUES"
      "('legacy-commit','tenant-a','tenant','alpha','replacement','old',"
      "'store',1,1,1,1,2,'alpha.db','verified',0,100,101);";
  g_assert_cmpint (sqlite3_exec (db, legacy_schema, NULL, NULL, NULL), ==,
      SQLITE_OK);
  g_assert_cmpint (row_count (store,
      "pragma_table_info('fact_offline_restore_terminal_history') "
      "WHERE name='terminal_lifecycle_state'"), ==, 0);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  g_assert_cmpint (row_count (store,
      "fact_offline_restore_terminal_history WHERE "
      "operation_uuid='legacy-commit' AND terminal_lifecycle_state='active'"),
      ==, 1);
  /* The column admits only the three lifecycles a restore can leave. */
  g_assert_cmpint (sqlite3_exec (db,
      "INSERT INTO fact_offline_restore_terminal_history(operation_uuid,"
      "tenant_id,scope,graph_id,replacement_uuid,old_provisioning_uuid,"
      "store_uuid,tenant_lifecycle_generation,"
      "tenant_reconciliation_generation,graph_lifecycle_generation,"
      "graph_reconciliation_generation,journal_revision,companion_basename,"
      "phase,attempt,created_at,updated_at,terminal_lifecycle_state) VALUES"
      "('legacy-commit','tenant-a','tenant','zeta','replacement-z','old-z',"
      "'store',1,1,1,1,2,'zeta.db','verified',0,100,101,'provisioning');",
      NULL, NULL, NULL) & 0xff, ==, SQLITE_CONSTRAINT);
  g_clear_pointer (&store, wyl_policy_store_close);
  g_assert_cmpint (open_encrypted_store (store_path, key_path, &store), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  g_assert_cmpint (row_count (store,
      "fact_offline_restore_terminal_history WHERE "
      "terminal_lifecycle_state='active'"), ==, 1);
  g_clear_pointer (&store, wyl_policy_store_close);
  remove_test_directory (directory);
}

/* The column is added inside create_schema's offline-restore savepoint.
 * Here every offline-restore object is present, so the DDL step is
 * skipped; the receipts table is canonical, so the graph_count migration
 * is a no-op; the history table matches the legacy form, so the ALTER
 * runs; then validation finds the forged no-delete guard and answers
 * POLICY.  The savepoint rolls the ALTER back and the store is left as it
 * was. */
static void
offline_restore_terminal_history_lifecycle_migration_rolls_back (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  sqlite3 *db = wyl_policy_store_get_db (store);
  const gchar *legacy_schema =
      "DROP TABLE fact_offline_restore_terminal_history;"
      LEGACY_TERMINAL_HISTORY_SQL
      "CREATE TRIGGER IF NOT EXISTS fact_offline_restore_terminal_history_no_delete "
      "BEFORE DELETE ON fact_offline_restore_terminal_history BEGIN "
      "SELECT RAISE(ABORT,'forged'); END;"
      "INSERT INTO fact_offline_restore_receipts(operation_uuid,tenant_id,"
      "scope,selected_graph_id,manifest_sha256,final_revision,"
      "terminal_state,completed_at,graph_count) VALUES"
      "('legacy-commit','tenant-a','tenant',NULL,zeroblob(32),2,"
      "'committed',101,1);"
      "INSERT INTO fact_offline_restore_terminal_history VALUES"
      "('legacy-commit','tenant-a','tenant','alpha','replacement','old',"
      "'store',1,1,1,1,2,'alpha.db','verified',0,100,101);";
  g_assert_cmpint (sqlite3_exec (db, legacy_schema, NULL, NULL, NULL), ==,
      SQLITE_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==,
      WYRELOG_E_POLICY);
  g_assert_cmpint (row_count (store,
      "pragma_table_info('fact_offline_restore_terminal_history') "
      "WHERE name='terminal_lifecycle_state'"), ==, 0);
  g_assert_cmpint (row_count (store,
      "fact_offline_restore_terminal_history WHERE "
      "operation_uuid='legacy-commit'"), ==, 1);
}

static void
offline_restore_receipt_graph_count_migration_rolls_back (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  sqlite3 *db = wyl_policy_store_get_db (store);
  const gchar *legacy_schema =
      "DROP TABLE fact_offline_restore_receipts;"
      "CREATE TABLE fact_offline_restore_receipts ("
      "operation_uuid TEXT PRIMARY KEY,tenant_id TEXT NOT NULL,"
      "scope TEXT NOT NULL CHECK(scope IN ('tenant','graph')),"
      "selected_graph_id TEXT,manifest_sha256 BLOB NOT NULL CHECK("
      "typeof(manifest_sha256)='blob' AND length(manifest_sha256)=32),"
      "final_revision INTEGER NOT NULL CHECK(typeof(final_revision)='integer' AND final_revision>=1),"
      "terminal_state TEXT NOT NULL CHECK(terminal_state IN ('aborted','committed')),"
      "completed_at INTEGER NOT NULL CHECK(typeof(completed_at)='integer' AND completed_at>=0),"
      "CHECK((scope='tenant' AND selected_graph_id IS NULL) OR "
      "(scope='graph' AND selected_graph_id IS NOT NULL)));"
      "INSERT INTO fact_offline_restore_receipts VALUES"
      "('legacy-abort','tenant-a','tenant',NULL,zeroblob(32),1,'aborted',100);"
      "CREATE TRIGGER force_receipt_backfill_failure BEFORE UPDATE ON "
      "fact_offline_restore_receipts BEGIN SELECT RAISE(ABORT,'forced test failure'); END;";
  g_assert_cmpint (sqlite3_exec (db, legacy_schema, NULL, NULL, NULL), ==,
      SQLITE_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), !=, WYRELOG_E_OK);
  sqlite3_stmt *stmt = NULL;
  g_assert_cmpint (sqlite3_prepare_v2 (db,
      "SELECT count(*) FROM pragma_table_info('fact_offline_restore_receipts') "
      "WHERE name='graph_count';", -1, &stmt, NULL), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_step (stmt), ==, SQLITE_ROW);
  g_assert_cmpint (sqlite3_column_int (stmt, 0), ==, 0);
  sqlite3_finalize (stmt);
  g_assert_cmpint (sqlite3_prepare_v2 (db,
      "SELECT count(*) FROM fact_offline_restore_receipts WHERE "
      "operation_uuid='legacy-abort';", -1, &stmt, NULL), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_step (stmt), ==, SQLITE_ROW);
  g_assert_cmpint (sqlite3_column_int (stmt, 0), ==, 1);
  sqlite3_finalize (stmt);
}

/* Receipts gained terminal_proof (#1594): whether the terminal proof was
 * forced.  Every receipt written before the column existed was written by
 * a terminalize or abort that proved its outcome, so the default 'proved'
 * is true for all of them and no backfill is needed. */
static void
offline_restore_receipt_terminal_proof_migration (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *directory = g_dir_make_tmp
        ("wyl-restore-receipt-proof-migration-XXXXXX", &error);
  g_assert_no_error (error);
  g_assert_nonnull (directory);
  g_autofree gchar *store_path = g_build_filename (directory,
          "policy.store", NULL);
  g_autofree gchar *key_path = g_build_filename (directory,
          "policy.key", NULL);
  g_assert_true (write_policy_key (key_path));
  g_autoptr (wyl_policy_store_t) store = NULL;
  g_assert_cmpint (open_encrypted_store (store_path, key_path, &store), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  sqlite3 *db = wyl_policy_store_get_db (store);
  g_assert_cmpint (row_count (store,
      "pragma_table_info('fact_offline_restore_receipts') "
      "WHERE name='terminal_proof'"), ==, 1);
  const gchar *graph_count_schema =
      "DROP TABLE fact_offline_restore_receipts;"
      GRAPH_COUNT_RECEIPTS_SQL
      "INSERT INTO fact_offline_restore_receipts(operation_uuid,tenant_id,"
      "scope,selected_graph_id,manifest_sha256,final_revision,"
      "terminal_state,completed_at,graph_count) VALUES"
      "('old-abort','tenant-a','tenant',NULL,zeroblob(32),1,'aborted',100,0),"
      "('old-graph-abort','tenant-a','graph','alpha',zeroblob(32),1,"
      "'aborted',100,1),"
      "('old-commit','tenant-a','tenant',NULL,zeroblob(32),2,'committed',"
      "101,1);"
      "INSERT INTO fact_offline_restore_terminal_history(operation_uuid,"
      "tenant_id,scope,graph_id,replacement_uuid,old_provisioning_uuid,"
      "store_uuid,tenant_lifecycle_generation,"
      "tenant_reconciliation_generation,graph_lifecycle_generation,"
      "graph_reconciliation_generation,journal_revision,companion_basename,"
      "phase,attempt,created_at,updated_at) VALUES"
      "('old-commit','tenant-a','tenant','alpha','replacement','old',"
      "'store',1,1,1,1,2,'alpha.db','verified',0,100,101);";
  g_assert_cmpint (sqlite3_exec (db, graph_count_schema, NULL, NULL, NULL),
      ==, SQLITE_OK);
  g_assert_cmpint (row_count (store,
      "pragma_table_info('fact_offline_restore_receipts') "
      "WHERE name='terminal_proof'"), ==, 0);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  g_assert_cmpint (row_count (store,
      "fact_offline_restore_receipts WHERE terminal_proof='proved'"), ==, 3);
  static const gchar *const operations[] = {
    "old-abort", "old-graph-abort", "old-commit",
  };
  for (guint i = 0; i < G_N_ELEMENTS (operations); i++) {
    WylPolicyOfflineRestoreReceipt *receipt = NULL;
    g_assert_cmpint (wyl_policy_store_offline_restore_receipt_lookup (store,
        operations[i], &receipt), ==, WYRELOG_E_OK);
    g_assert_false (receipt->terminal_proof_forced);
    wyl_policy_offline_restore_receipt_free (receipt);
  }
  assert_receipts_sql_matches_fresh (db);
  g_clear_pointer (&store, wyl_policy_store_close);
  g_assert_cmpint (open_encrypted_store (store_path, key_path, &store), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  g_assert_cmpint (row_count (store,
      "fact_offline_restore_receipts WHERE terminal_proof='proved'"), ==, 3);
  g_clear_pointer (&store, wyl_policy_store_close);
  remove_test_directory (directory);
}

/* The column is added inside create_schema's offline-restore savepoint.
 * Every offline-restore object is present, so the DDL step is skipped; the
 * receipts table matches the graph_count form, so the ALTER runs; then
 * validation finds the forged no-delete guard and answers POLICY.  The
 * savepoint rolls the ALTER back and the store is left as it was. */
static void
offline_restore_receipt_terminal_proof_migration_rolls_back (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  sqlite3 *db = wyl_policy_store_get_db (store);
  const gchar *graph_count_schema =
      "DROP TABLE fact_offline_restore_receipts;"
      GRAPH_COUNT_RECEIPTS_SQL
      "INSERT INTO fact_offline_restore_receipts(operation_uuid,tenant_id,"
      "scope,selected_graph_id,manifest_sha256,final_revision,"
      "terminal_state,completed_at,graph_count) VALUES"
      "('old-abort','tenant-a','tenant',NULL,zeroblob(32),1,'aborted',100,0);"
      "DROP TRIGGER fact_offline_restore_terminal_history_no_delete;"
      "CREATE TRIGGER fact_offline_restore_terminal_history_no_delete "
      "BEFORE DELETE ON fact_offline_restore_terminal_history BEGIN "
      "SELECT RAISE(ABORT,'forged'); END;";
  g_assert_cmpint (sqlite3_exec (db, graph_count_schema, NULL, NULL, NULL),
      ==, SQLITE_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==,
      WYRELOG_E_POLICY);
  g_assert_cmpint (row_count (store,
      "pragma_table_info('fact_offline_restore_receipts') "
      "WHERE name='terminal_proof'"), ==, 0);
  g_assert_cmpint (row_count (store,
      "fact_offline_restore_receipts WHERE operation_uuid='old-abort'"), ==,
      1);
}

/* Only a committed tenant restore may record a forced proof, both in the
 * column CHECK and in create_schema's content validation. */
static void
offline_restore_receipt_terminal_proof_check (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  sqlite3 *db = wyl_policy_store_get_db (store);
  static const gchar *const refused[] = {
    "('forced-abort','tenant-a','tenant',NULL,zeroblob(32),1,'aborted',100,"
    "0,'forced');",
    "('forced-graph','tenant-a','graph','alpha',zeroblob(32),2,'committed',"
    "100,1,'forced');",
    "('forced-graph-abort','tenant-a','graph','alpha',zeroblob(32),1,"
    "'aborted',100,1,'forced');",
    "('unknown-proof','tenant-a','tenant',NULL,zeroblob(32),1,'aborted',100,"
    "0,'assumed');",
  };
  for (guint i = 0; i < G_N_ELEMENTS (refused); i++) {
    g_autofree gchar *insert = g_strconcat
          ("INSERT INTO fact_offline_restore_receipts(operation_uuid,"
            "tenant_id,scope,selected_graph_id,manifest_sha256,final_revision,"
            "terminal_state,completed_at,graph_count,terminal_proof) VALUES",
            refused[i], NULL);
    g_assert_cmpint (sqlite3_exec (db, insert, NULL, NULL, NULL) & 0xff, ==,
        SQLITE_CONSTRAINT);
  }
  g_assert_cmpint (row_count (store, "fact_offline_restore_receipts"), ==, 0);
  g_assert_cmpint (sqlite3_exec (db,
      "INSERT INTO fact_offline_restore_receipts(operation_uuid,tenant_id,"
      "scope,selected_graph_id,manifest_sha256,final_revision,"
      "terminal_state,completed_at,graph_count,terminal_proof) VALUES"
      "('forced-commit','tenant-a','tenant',NULL,zeroblob(32),2,"
      "'committed',100,1,'forced');"
      "INSERT INTO fact_offline_restore_terminal_history(operation_uuid,"
      "tenant_id,scope,graph_id,replacement_uuid,old_provisioning_uuid,"
      "store_uuid,tenant_lifecycle_generation,"
      "tenant_reconciliation_generation,graph_lifecycle_generation,"
      "graph_reconciliation_generation,journal_revision,companion_basename,"
      "phase,attempt,created_at,updated_at,terminal_lifecycle_state) VALUES"
      "('forced-commit','tenant-a','tenant','alpha','replacement','old',"
      "'store',1,1,1,1,2,'alpha.db','verified',0,100,100,'sealed');",
      NULL, NULL, NULL), ==, SQLITE_OK);
  /* A valid forced committed tenant receipt passes the open-time check and
   * reads back as forced. */
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  WylPolicyOfflineRestoreReceipt *receipt = NULL;
  g_assert_cmpint (wyl_policy_store_offline_restore_receipt_lookup (store,
      "forced-commit", &receipt), ==, WYRELOG_E_OK);
  g_assert_true (receipt->terminal_proof_forced);
  g_assert_cmpstr (receipt->terminal_state, ==, "committed");
  wyl_policy_offline_restore_receipt_free (receipt);
  /* A row that slipped past the CHECK is refused at the next open. */
  g_assert_cmpint (sqlite3_exec (db,
      "PRAGMA ignore_check_constraints=ON;"
      "INSERT INTO fact_offline_restore_receipts(operation_uuid,tenant_id,"
      "scope,selected_graph_id,manifest_sha256,final_revision,"
      "terminal_state,completed_at,graph_count,terminal_proof) VALUES"
      "('forced-abort','tenant-a','tenant',NULL,zeroblob(32),1,'aborted',"
      "100,0,'forced');"
      "INSERT INTO fact_offline_restore_receipts(operation_uuid,tenant_id,"
      "scope,selected_graph_id,manifest_sha256,final_revision,"
      "terminal_state,completed_at,graph_count,terminal_proof) VALUES"
      "('unknown-proof','tenant-a','tenant',NULL,zeroblob(32),1,'aborted',"
      "100,0,'assumed');"
      "PRAGMA ignore_check_constraints=OFF;", NULL, NULL, NULL), ==,
      SQLITE_OK);
  /* The lookup accepts only the two known proofs. */
  receipt = NULL;
  g_assert_cmpint (wyl_policy_store_offline_restore_receipt_lookup (store,
      "unknown-proof", &receipt), ==, WYRELOG_E_POLICY);
  g_assert_null (receipt);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==,
      WYRELOG_E_POLICY);
}

static GBytes *
manifest_bytes (const gchar *graph_id)
{
  WylFactOfflineBackupManifest manifest = { 0 };
  g_assert_cmpint (wyl_fact_offline_backup_manifest_init
        (&manifest, "tenant-a", 7), ==, WYRELOG_E_OK);
  WylFactOfflineBackupArtifact artifact = {
    .graph_id = (gchar *) graph_id, .store_uuid = "store-restore",
    .format_version = 1, .path_encoding_version = 1,
    .schema_digest = "schema-alpha", .logical_bytes = 10,
    .physical_bytes = 4096, .checksum = "sha256:alpha",
  };
  g_assert_cmpint (wyl_fact_offline_backup_manifest_add
        (&manifest, &artifact), ==, WYRELOG_E_OK);
  GBytes *bytes = NULL;
  g_assert_cmpint (wyl_fact_offline_backup_manifest_encode
        (&manifest, &bytes), ==, WYRELOG_E_OK);
  wyl_fact_offline_backup_manifest_clear (&manifest);
  return bytes;
}

static GPtrArray *
target_graphs (const gchar *graph_id)
{
  GPtrArray *targets = g_ptr_array_new_with_free_func
        ((GDestroyNotify) wyl_fact_offline_restore_target_graph_free);
  WylFactOfflineRestoreTargetGraph *target = g_new0
        (WylFactOfflineRestoreTargetGraph, 1);
  target->graph_id = g_strdup (graph_id);
  target->lifecycle_generation = 11;
  target->reconciliation_generation = 12;
  target->expected_main_absent = TRUE;
  g_ptr_array_add (targets, target);
  return targets;
}

static void
init_journal (WylFactOfflineRestoreJournal *journal, const gchar *operation)
{
  g_autoptr (GBytes) manifest = manifest_bytes ("alpha");
  g_autoptr (GPtrArray) targets = target_graphs ("alpha");
  g_assert_cmpint (wyl_fact_offline_restore_journal_init (journal, manifest,
      operation, WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT, NULL, 31, 32,
      targets, WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT,
      WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED), ==, WYRELOG_E_OK);
}

static void
init_graph_journal (WylFactOfflineRestoreJournal *journal,
    const gchar *operation, const gchar *graph_id)
{
  g_autoptr (GBytes) manifest = manifest_bytes (graph_id);
  g_autoptr (GPtrArray) targets = target_graphs (graph_id);
  g_assert_cmpint (wyl_fact_offline_restore_journal_init (journal, manifest,
      operation, WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH, graph_id, 31, 32,
      targets, WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT,
      WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED), ==, WYRELOG_E_OK);
}

static void
clone_journal (const WylFactOfflineRestoreJournal *source,
    WylFactOfflineRestoreJournal *destination)
{
  g_autoptr (GBytes) encoded = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode
        (source, &encoded), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode
        (encoded, destination), ==, WYRELOG_E_OK);
}

static gint
row_count (wyl_policy_store_t *store, const gchar *table)
{
  g_autofree gchar *sql = g_strdup_printf ("SELECT count(*) FROM %s;", table);
  sqlite3_stmt *stmt = NULL;
  g_assert_cmpint (sqlite3_prepare_v2 (wyl_policy_store_get_db (store), sql,
      -1, &stmt, NULL), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_step (stmt), ==, SQLITE_ROW);
  gint count = sqlite3_column_int (stmt, 0);
  sqlite3_finalize (stmt);
  return count;
}

typedef struct
{
  wyl_policy_store_t *store;
  const WylFactOfflineRestoreJournal *journal;
  wyrelog_error_t rc;
  WylFactOfflineRestoreStoreResult result;
  WylFactOfflineRestoreJournal committed;
} CreateThread;

static gpointer
create_thread (gpointer data)
{
  CreateThread *thread = data;
  thread->rc = wyl_fact_offline_restore_journal_store_create (thread->store,
          thread->journal, &thread->result, &thread->committed);
  return NULL;
}

static void
storage_contract (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  gboolean created = FALSE;
  register_test_human (store, "tenant-owner");
  g_assert_cmpint (wyl_policy_store_create_tenant
        (store, "tenant-a", "tenant-owner", &created), ==, WYRELOG_E_OK);
  g_assert_true (created);

  g_auto (WylFactOfflineRestoreJournal) initial = { 0 };
  init_journal (&initial, OP_A);
  g_auto (WylFactOfflineRestoreJournal) committed = { 0 };
  WylFactOfflineRestoreStoreResult result = 0;
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_create
        (store, &initial, &result, &committed), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_FACT_OFFLINE_RESTORE_STORE_APPLIED);

  g_assert_cmpuint (committed.revision, ==, 1);

  g_auto (WylFactOfflineRestoreJournal) replay = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_create
        (store, &initial, &result, &replay), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==,
      WYL_FACT_OFFLINE_RESTORE_STORE_UNCHANGED_REPLAY);

  g_auto (WylFactOfflineRestoreJournal) same_operation_conflict = { 0 };
  clone_journal (&initial, &same_operation_conflict);
  same_operation_conflict.destination_tenant_lifecycle_generation++;
  g_auto (WylFactOfflineRestoreJournal) same_operation_winner = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_create
        (store, &same_operation_conflict, &result, &same_operation_winner),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_FACT_OFFLINE_RESTORE_STORE_CONFLICT);
  g_assert_cmpstr (same_operation_winner.operation_uuid, ==, OP_A);
  g_assert_cmpuint (same_operation_winner.
      destination_tenant_lifecycle_generation, ==,
      initial.destination_tenant_lifecycle_generation);

  g_auto (WylFactOfflineRestoreJournal) conflict = { 0 };
  init_journal (&conflict, OP_B);
  g_auto (WylFactOfflineRestoreJournal) conflict_committed = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_create
        (store, &conflict, &result, &conflict_committed), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_FACT_OFFLINE_RESTORE_STORE_CONFLICT);
  g_assert_cmpstr (conflict_committed.operation_uuid, ==, OP_A);

  g_autoptr (GPtrArray) listed = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_list
        (store, "tenant-a", 2, &listed), ==, WYRELOG_E_OK);
  g_assert_cmpuint (listed->len, ==, 1);

  g_assert_cmpint (wyl_fact_offline_restore_journal_store_release
        (store, 1, OP_A, &result), ==, WYRELOG_E_POLICY);
  g_clear_pointer (&listed, g_ptr_array_unref);
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_list
        (store, "tenant-a", 2, &listed), ==, WYRELOG_E_OK);
  g_assert_cmpuint (listed->len, ==, 1);

  WylFactOfflineRestoreJournal malformed = initial;
  malformed.revision = 2;
  malformed.graphs = g_ptr_array_new ();
  g_ptr_array_add (malformed.graphs, g_ptr_array_index (initial.graphs, 0));
  g_ptr_array_add (malformed.graphs, g_ptr_array_index (initial.graphs, 0));
  g_assert_false (wyl_fact_offline_restore_journal_is_legal_successor
        (&initial, &malformed));
  g_ptr_array_unref (malformed.graphs);

  g_auto (WylFactOfflineRestoreJournal) desired = { 0 };
  clone_journal (&committed, &desired);
  g_assert_cmpint (wyl_fact_offline_restore_journal_decide (&desired,
      WYL_FACT_OFFLINE_RESTORE_DECISION_ROLLBACK), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) updated = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_cas
        (store, 1, &desired, &result, &updated), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_FACT_OFFLINE_RESTORE_STORE_APPLIED);
  g_assert_cmpint (wyl_fact_offline_restore_journal_recovery (&updated), ==,
      WYL_FACT_OFFLINE_RESTORE_RECOVERY_COMPLETE);

  g_auto (WylFactOfflineRestoreJournal) stale_desired = { 0 };
  clone_journal (&initial, &stale_desired);
  g_assert_cmpint (wyl_fact_offline_restore_journal_decide (&stale_desired,
      WYL_FACT_OFFLINE_RESTORE_DECISION_ROLLBACK), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) stale_committed = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_cas
        (store, 1, &stale_desired, &result, &stale_committed), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_FACT_OFFLINE_RESTORE_STORE_STALE);
  g_assert_cmpuint (stale_committed.revision, ==, 2);

  g_assert_cmpint (wyl_fact_offline_restore_journal_store_release
        (store, 2, OP_A, &result), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_FACT_OFFLINE_RESTORE_STORE_APPLIED);
  g_auto (WylFactOfflineRestoreJournal) absent = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_load
        (store, OP_A, &absent), ==, WYRELOG_E_NOT_FOUND);
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_release
        (store, 2, OP_A, &result), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_FACT_OFFLINE_RESTORE_STORE_NOT_FOUND);

  g_auto (WylFactOfflineRestoreJournal) width_16_zero = { 0 };
  init_journal (&width_16_zero, OP_B);
  WylFactOfflineRestoreJournalGraph *width_16_graph =
      g_ptr_array_index (width_16_zero.graphs, 0);
  width_16_graph->staged_main_identity.object_width = 16;
  g_auto (WylFactOfflineRestoreJournal) width_16_committed = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_create
        (store, &width_16_zero, &result, &width_16_committed), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_FACT_OFFLINE_RESTORE_STORE_APPLIED);
  g_assert_cmpuint (((WylFactOfflineRestoreJournalGraph *)
      g_ptr_array_index (width_16_committed.graphs, 0))->
      staged_main_identity.object_width, ==, 16);
}

static void
tenant_bound_generic_writer_denied (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  gboolean created = FALSE;
  register_test_human (store, "tenant-owner");
  g_assert_cmpint (wyl_policy_store_create_tenant
        (store, "tenant-a", "tenant-owner", &created), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) initial = { 0 };
  init_journal (&initial, OP_A);
  WylFactOfflineRestoreStoreResult result = 0;
  g_auto (WylFactOfflineRestoreJournal) committed = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_create
        (store, &initial, &result, &committed), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_FACT_OFFLINE_RESTORE_STORE_APPLIED);

  g_auto (WylFactOfflineRestoreJournal) bound = { 0 };
  clone_journal (&initial, &bound);
  bound.version = WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_BOUND_VERSION;
  bound.revision++;
  WylFactOfflineRestoreJournalGraph *graph = g_ptr_array_index
        (bound.graphs, 0);
  graph->staged_main_identity.domain = 1;
  graph->staged_main_identity.object = 201;
  graph->copied = TRUE;
  graph->checksum_verified = TRUE;
  graph->identity_verified = TRUE;
  graph->schema_verified = TRUE;
  graph->replay_preflighted = TRUE;
  g_autoptr (GBytes) blob = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&bound,
      &blob), ==, WYRELOG_E_OK);
  WylPolicyOfflineRestoreRecord raw = {
    .operation_uuid = bound.operation_uuid,
    .tenant_id = bound.tenant_id,
    .scope = WYL_POLICY_OFFLINE_RESTORE_SCOPE_TENANT,
    .revision = bound.revision,
    .graph_count = bound.graphs->len,
    .journal_blob = blob,
  };
  memcpy (raw.manifest_sha256, bound.manifest_sha256, 32);
  WylPolicyOfflineRestoreStoreResult raw_result =
      WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
  WylPolicyOfflineRestoreRecord *raw_committed = NULL;
  g_assert_cmpint (wyl_policy_store_offline_restore_create (store, &raw,
      &raw_result, &raw_committed), ==, WYRELOG_E_POLICY);
  g_assert_null (raw_committed);
  g_assert_cmpint (wyl_policy_store_offline_restore_cas (store, 1, &raw,
      &raw_result, &raw_committed), ==, WYRELOG_E_POLICY);
  g_assert_null (raw_committed);
  graph->old_provisioning_uuid = g_strdup (OLD_PROVISION);
  graph->expected_main_absent = FALSE;
  graph->expected_main_identity.domain = 1;
  graph->expected_main_identity.object = 101;
  graph->transition_state =
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED_DURABLE;
  graph->next_op = WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE;
  graph->attempt = WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED;
  graph->replacement_provisioning_uuid = g_strdup
        ("018f22d0-7b6d-7a5b-8c31-123456789ac3");
  bound.decision = WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT;
  bound.version =
      WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_REPLACEMENTS_VERSION;
  g_clear_pointer (&blob, g_bytes_unref);
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&bound,
      &blob), ==, WYRELOG_E_OK);
  raw.journal_blob = blob;
  raw.revision = bound.revision;
  g_assert_cmpint (wyl_policy_store_offline_restore_create (store, &raw,
      &raw_result, &raw_committed), ==, WYRELOG_E_POLICY);
  g_assert_null (raw_committed);
  g_assert_cmpint (wyl_policy_store_offline_restore_cas (store, 1, &raw,
      &raw_result, &raw_committed), ==, WYRELOG_E_POLICY);
  g_assert_null (raw_committed);
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_tenant_replacements_selected
        (&bound), ==, WYRELOG_E_OK);
  g_clear_pointer (&blob, g_bytes_unref);
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&bound,
      &blob), ==, WYRELOG_E_OK);
  raw.journal_blob = blob;
  raw.revision = bound.revision;
  g_assert_cmpint (wyl_policy_store_offline_restore_create (store, &raw,
      &raw_result, &raw_committed), ==, WYRELOG_E_POLICY);
  g_assert_null (raw_committed);
  g_assert_cmpint (wyl_policy_store_offline_restore_cas (store,
      bound.revision - 1, &raw,
      &raw_result, &raw_committed), ==, WYRELOG_E_POLICY);
  g_assert_null (raw_committed);
  g_auto (WylFactOfflineRestoreJournal) durable = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_load (store,
      OP_A, &durable), ==, WYRELOG_E_OK);
  g_assert_cmpuint (durable.version, ==, WYL_FACT_OFFLINE_RESTORE_JOURNAL_VERSION);
  g_assert_cmpuint (durable.revision, ==, 1);
}

static void
provisioned_handoff_cas (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  gboolean created = FALSE;
  register_test_human (store, "tenant-owner");
  g_assert_cmpint (wyl_policy_store_create_tenant
        (store, "tenant-a", "tenant-owner", &created), ==, WYRELOG_E_OK);
  g_assert_cmpint (sqlite3_exec (wyl_policy_store_get_db (store),
      "INSERT INTO fact_graphs(tenant_id,graph_id,storage_uri,storage_path,"
      "schema_version,owner_scope,created_at,updated_at) VALUES"
      "('tenant-a','alpha','file:///alpha','/alpha',1,'tenant-a',1,1);",
      NULL, NULL, NULL), ==, SQLITE_OK);
  g_autoptr (GBytes) manifest = manifest_bytes ("alpha");
  g_autoptr (GPtrArray) targets = target_graphs ("alpha");
  WylFactOfflineRestoreTargetGraph *target = g_ptr_array_index (targets, 0);
  target->expected_main_absent = FALSE;
  target->expected_main_identity
    = (WylFactArtifactInventoryIdentity) { .domain = 1, .object = 101 };
  g_auto (WylFactOfflineRestoreJournal) initial = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_init (&initial, manifest,
      OP_A, WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH, "alpha", 31, 32, targets,
      WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT,
      WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED), ==, WYRELOG_E_OK);
  WylFactOfflineRestoreStoreResult result = 0;
  g_auto (WylFactOfflineRestoreJournal) current = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_create (store,
      &initial, &result, &current), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_FACT_OFFLINE_RESTORE_STORE_APPLIED);
  for (guint step = 0; step < 2; step++) {
    g_auto (WylFactOfflineRestoreJournal) desired = { 0 };
    clone_journal (&current, &desired);
    if (step == 0) {
      WylFactArtifactInventoryIdentity stage = { .domain = 1, .object = 201 };
      g_assert_cmpint (wyl_fact_offline_restore_journal_bind_staged_identity
            (&desired, "alpha", &stage), ==, WYRELOG_E_OK);
    } else {
      g_assert_cmpint (wyl_fact_offline_restore_journal_mark_preflight
            (&desired, "alpha"), ==, WYRELOG_E_OK);
    }
    g_auto (WylFactOfflineRestoreJournal) committed = { 0 };
    g_assert_cmpint (wyl_fact_offline_restore_journal_store_cas (store,
        current.revision, &desired, &result, &committed), ==, WYRELOG_E_OK);
    g_assert_cmpint (result, ==, WYL_FACT_OFFLINE_RESTORE_STORE_APPLIED);
    wyl_fact_offline_restore_journal_clear (&current);
    current = committed;
    memset (&committed, 0, sizeof committed);
  }
  g_auto (WylFactOfflineRestoreJournal) desired = { 0 };
  clone_journal (&current, &desired);
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_provisioned_old
        (&desired, "alpha", OLD_PROVISION), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) committed = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_cas (store,
      current.revision, &desired, &result, &committed), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_FACT_OFFLINE_RESTORE_STORE_APPLIED);
  g_assert_cmpuint (committed.version, ==,
      WYL_FACT_OFFLINE_RESTORE_JOURNAL_HANDOFF_VERSION);
  g_auto (WylFactOfflineRestoreJournal) stale = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_cas (store,
      current.revision, &desired, &result, &stale), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, !=, WYL_FACT_OFFLINE_RESTORE_STORE_APPLIED);
  g_auto (WylFactOfflineRestoreJournal) reloaded = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_load (store,
      OP_A, &reloaded), ==, WYRELOG_E_OK);
  g_assert_cmpuint (reloaded.version, ==,
      WYL_FACT_OFFLINE_RESTORE_JOURNAL_HANDOFF_VERSION);
  /* Import a historical COMMIT without a replacement reservation. The
   * journal successor is structurally legal, but policy CAS must refuse it. */
  g_auto (WylFactOfflineRestoreJournal) imported = { 0 };
  clone_journal (&reloaded, &imported);
  imported.decision = WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT;
  imported.revision++;
  g_autoptr (GBytes) imported_blob = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&imported,
      &imported_blob), ==, WYRELOG_E_OK);
  sqlite3_stmt *update = NULL;
  g_assert_cmpint (sqlite3_prepare_v2 (wyl_policy_store_get_db (store),
      "UPDATE fact_offline_restore_journals SET revision=?1,"
      "journal_blob=?2 WHERE operation_uuid=?3;", -1, &update,
      NULL), ==, SQLITE_OK);
  gsize length = 0;
  const guint8 *bytes = g_bytes_get_data (imported_blob, &length);
  g_assert_cmpint (sqlite3_bind_int64 (update, 1, imported.revision), ==,
      SQLITE_OK);
  g_assert_cmpint (sqlite3_bind_blob64 (update, 2, bytes, length,
      SQLITE_TRANSIENT), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_bind_text (update, 3, OP_A, -1,
      SQLITE_TRANSIENT), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_step (update), ==, SQLITE_DONE);
  sqlite3_finalize (update);
  g_auto (WylFactOfflineRestoreJournal) published_for_selection = { 0 };
  clone_journal (&imported, &published_for_selection);
  WylFactOfflineRestoreJournalGraph *selected_graph =
      g_ptr_array_index (published_for_selection.graphs, 0);
  selected_graph->transition_state =
      WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED_DURABLE;
  selected_graph->next_op = WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE;
  selected_graph->attempt = WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED;
  g_autoptr (GBytes) selection_source = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode
        (&published_for_selection, &selection_source), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) selected = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode
        (selection_source, &selected), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_replacement_selected
        (&selected), ==, WYRELOG_E_OK);
  g_assert_true (wyl_fact_offline_restore_journal_is_legal_successor
        (&published_for_selection, &selected));
  g_auto (WylFactOfflineRestoreJournal) refused_selection = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_cas (store,
      published_for_selection.revision, &selected, &result,
      &refused_selection), ==, WYRELOG_E_POLICY);
  g_assert_null (refused_selection.graphs);
  g_autoptr (GBytes) selection_blob = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&selected,
      &selection_blob), ==, WYRELOG_E_OK);
  WylPolicyOfflineRestoreRecord raw_selected = {
    .operation_uuid = selected.operation_uuid,
    .tenant_id = selected.tenant_id,
    .scope = WYL_POLICY_OFFLINE_RESTORE_SCOPE_GRAPH,
    .selected_graph_id = selected.selected_graph_id,
    .revision = selected.revision,
    .graph_count = 1,
    .journal_blob = selection_blob,
  };
  memcpy (raw_selected.manifest_sha256, selected.manifest_sha256, 32);
  WylPolicyOfflineRestoreStoreResult raw_result =
      WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
  WylPolicyOfflineRestoreRecord *raw_committed = NULL;
  g_assert_cmpint (wyl_policy_store_offline_restore_create (store,
      &raw_selected, &raw_result, &raw_committed), ==, WYRELOG_E_POLICY);
  g_assert_null (raw_committed);
  g_assert_cmpint (wyl_policy_store_offline_restore_cas (store,
      published_for_selection.revision, &raw_selected, &raw_result,
      &raw_committed), ==, WYRELOG_E_POLICY);
  g_assert_null (raw_committed);
  g_auto (WylFactOfflineRestoreJournal) begin = { 0 };
  clone_journal (&imported, &begin);
  g_assert_cmpint (wyl_fact_offline_restore_journal_begin_attempt (&begin,
      "alpha", WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_SYNC_STAGED), ==,
      WYRELOG_E_OK);
  g_assert_true (wyl_fact_offline_restore_journal_is_legal_successor
        (&imported, &begin));
  g_auto (WylFactOfflineRestoreJournal) denied = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_cas (store,
      imported.revision, &begin, &result, &denied), ==, WYRELOG_E_POLICY);
  g_assert_null (denied.graphs);
}

static void
not_applied_retry_cas (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  gboolean created = FALSE;
  register_test_human (store, "tenant-owner");
  g_assert_cmpint (wyl_policy_store_create_tenant (store, "tenant-a",
      "tenant-owner",
      &created), ==, WYRELOG_E_OK);
  g_assert_true (created);

  g_auto (WylFactOfflineRestoreJournal) current = { 0 };
  g_auto (WylFactOfflineRestoreJournal) desired = { 0 };
  g_auto (WylFactOfflineRestoreJournal) committed = { 0 };
  WylFactOfflineRestoreStoreResult result = 0;
  init_journal (&current, OP_A);
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_create (store,
      &current, &result, &committed), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_FACT_OFFLINE_RESTORE_STORE_APPLIED);
  wyl_fact_offline_restore_journal_clear (&current);

  for (guint step = 0; step < 3; step++) {
    clone_journal (&committed, &desired);
    wyrelog_error_t rc;
    if (step == 0) {
      WylFactArtifactInventoryIdentity stage = {
        .domain = 1, .object = 201,
      };
      rc = wyl_fact_offline_restore_journal_bind_staged_identity
            (&desired, "alpha", &stage);
    } else if (step == 1)
      rc = wyl_fact_offline_restore_journal_decide (&desired,
              WYL_FACT_OFFLINE_RESTORE_DECISION_ROLLBACK);
    else
      rc = wyl_fact_offline_restore_journal_begin_attempt (&desired,
              "alpha", WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETIRE_STAGE);
    g_assert_cmpint (rc, ==, WYRELOG_E_OK);
    g_auto (WylFactOfflineRestoreJournal) next = { 0 };
    g_assert_cmpint (wyl_fact_offline_restore_journal_store_cas (store,
        committed.revision, &desired, &result, &next), ==, WYRELOG_E_OK);
    g_assert_cmpint (result, ==, WYL_FACT_OFFLINE_RESTORE_STORE_APPLIED);
    wyl_fact_offline_restore_journal_clear (&desired);
    wyl_fact_offline_restore_journal_clear (&committed);
    committed = next;
    memset (&next, 0, sizeof next);
  }

  clone_journal (&committed, &desired);
  g_assert_cmpint (wyl_fact_offline_restore_journal_record_not_applied
        (&desired, "alpha", WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETIRE_STAGE),
      ==, WYRELOG_E_OK);
  g_assert_true (wyl_fact_offline_restore_journal_is_legal_successor
        (&committed, &desired));
  g_auto (WylFactOfflineRestoreJournal) winner = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_cas (store,
      committed.revision, &desired, &result, &winner), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_FACT_OFFLINE_RESTORE_STORE_APPLIED);
  g_assert_cmpuint (winner.revision, ==, committed.revision + 1);
  g_auto (WylFactOfflineRestoreJournal) stale = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_cas (store,
      committed.revision, &desired, &result, &stale), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_FACT_OFFLINE_RESTORE_STORE_STALE);
  g_auto (WylFactOfflineRestoreJournal) reloaded = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_load (store, OP_A,
      &reloaded), ==, WYRELOG_E_OK);
  g_assert_cmpuint (reloaded.revision, ==, winner.revision);
  WylFactOfflineRestoreJournalGraph *graph = g_ptr_array_index
        (reloaded.graphs, 0);
  g_assert_cmpint (graph->attempt, ==, WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED);
  g_assert_cmpint (wyl_fact_offline_restore_journal_begin_attempt (&reloaded,
      "alpha", WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_RETIRE_STAGE), ==,
      WYRELOG_E_OK);
}

static void
claim_matrix_and_schema_tamper (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  gboolean created = FALSE;
  register_test_human (store, "tenant-owner");
  g_assert_cmpint (wyl_policy_store_create_tenant
        (store, "tenant-a", "tenant-owner", &created), ==, WYRELOG_E_OK);
  g_assert_true (created);
  sqlite3 *db = wyl_policy_store_get_db (store);
  g_assert_cmpint (sqlite3_exec (db,
      "INSERT INTO fact_graphs(tenant_id,graph_id,storage_uri,storage_path,"
      "schema_version,owner_scope,created_at,updated_at) VALUES"
      "('tenant-a','alpha','file:///alpha','/alpha',1,'tenant-a',1,1),"
      "('tenant-a','beta','file:///beta','/beta',1,'tenant-a',1,1);",
      NULL, NULL, NULL), ==, SQLITE_OK);

  WylFactOfflineRestoreStoreResult result = 0;
  g_auto (WylFactOfflineRestoreJournal) alpha = { 0 };
  g_auto (WylFactOfflineRestoreJournal) alpha_committed = { 0 };
  init_graph_journal (&alpha, OP_C, "alpha");
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_create
        (store, &alpha, &result, &alpha_committed), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_FACT_OFFLINE_RESTORE_STORE_APPLIED);
  gint invalid_uuid_rc = sqlite3_exec (db,
          "INSERT INTO main.fact_offline_restore_journals SELECT "
          "'-18f22d0-7b6d-7a5b-8c31-123456789abc',tenant_id,scope,"
          "selected_graph_id,revision,manifest_sha256,graph_count,journal_blob,"
          "created_at,updated_at FROM main.fact_offline_restore_journals "
          "WHERE operation_uuid='" OP_C "';", NULL, NULL, NULL);
  g_assert_cmpint (invalid_uuid_rc & 0xff, ==, SQLITE_CONSTRAINT);
  g_assert_cmpint (sqlite3_exec (db,
      "CREATE TEMP VIEW FACT_OFFLINE_RESTORE_JOURNALS AS SELECT * FROM "
      "main.fact_offline_restore_journals;", NULL, NULL, NULL), ==,
      SQLITE_OK);
  g_auto (WylFactOfflineRestoreJournal) main_qualified = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_load
        (store, OP_C, &main_qualified), ==, WYRELOG_E_OK);
  g_assert_cmpint (sqlite3_exec (db,
      "DROP VIEW temp.FACT_OFFLINE_RESTORE_JOURNALS;", NULL, NULL, NULL),
      ==, SQLITE_OK);

  g_auto (WylFactOfflineRestoreJournal) beta = { 0 };
  g_auto (WylFactOfflineRestoreJournal) beta_committed = { 0 };
  init_graph_journal (&beta, OP_D, "beta");
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_create
        (store, &beta, &result, &beta_committed), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_FACT_OFFLINE_RESTORE_STORE_APPLIED);
  GPtrArray *bounded = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_list
        (store, "tenant-a", 1, &bounded), ==, WYRELOG_E_RESOURCE_LIMIT);
  g_assert_null (bounded);
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_list
        (store, "tenant-a", 2, &bounded), ==, WYRELOG_E_OK);
  g_assert_cmpuint (bounded->len, ==, 2);
  g_ptr_array_unref (bounded);

  g_auto (WylFactOfflineRestoreJournal) duplicate_alpha = { 0 };
  g_auto (WylFactOfflineRestoreJournal) alpha_winner = { 0 };
  init_graph_journal (&duplicate_alpha, OP_F, "alpha");
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_create
        (store, &duplicate_alpha, &result, &alpha_winner), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_FACT_OFFLINE_RESTORE_STORE_CONFLICT);
  g_assert_cmpstr (alpha_winner.operation_uuid, ==, OP_C);

  g_auto (WylFactOfflineRestoreJournal) tenant = { 0 };
  g_auto (WylFactOfflineRestoreJournal) tenant_winner = { 0 };
  init_journal (&tenant, OP_E);
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_create
        (store, &tenant, &result, &tenant_winner), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_FACT_OFFLINE_RESTORE_STORE_CONFLICT);
  g_assert_cmpstr (tenant_winner.operation_uuid, ==, OP_C);

  g_assert_cmpint (sqlite3_exec (db,
      "DROP TRIGGER fact_offline_restore_tenant_claim_insert_guard;"
      "INSERT INTO fact_offline_restore_tenant_claims(tenant_id,operation_uuid)"
      "VALUES('tenant-a','" OP_C "');"
      "CREATE TRIGGER fact_offline_restore_tenant_claim_insert_guard "
      "BEFORE INSERT ON fact_offline_restore_tenant_claims BEGIN SELECT CASE "
      "WHEN NOT EXISTS(SELECT 1 FROM fact_offline_restore_journals WHERE "
      "operation_uuid=NEW.operation_uuid AND tenant_id=NEW.tenant_id AND "
      "scope='tenant' AND selected_graph_id IS NULL) OR EXISTS(SELECT 1 FROM "
      "fact_offline_restore_graph_claims WHERE tenant_id=NEW.tenant_id) THEN "
      "RAISE(ABORT,'invalid tenant restore claim') END; END;",
      NULL, NULL, NULL), ==, SQLITE_OK);
  g_auto (WylFactOfflineRestoreJournal) overlapped = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_load
        (store, OP_D, &overlapped), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==,
      WYRELOG_E_POLICY);

  g_autoptr (wyl_policy_store_t) tenant_first = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &tenant_first), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (tenant_first), ==,
      WYRELOG_E_OK);
  created = FALSE;
  register_test_human (tenant_first, "tenant-owner");
  g_assert_cmpint (wyl_policy_store_create_tenant
        (tenant_first, "tenant-a", "tenant-owner", &created), ==, WYRELOG_E_OK);
  g_assert_true (created);
  g_assert_cmpint (sqlite3_exec (wyl_policy_store_get_db (tenant_first),
      "INSERT INTO fact_graphs(tenant_id,graph_id,storage_uri,storage_path,"
      "schema_version,owner_scope,created_at,updated_at) VALUES"
      "('tenant-a','alpha','file:///alpha','/alpha',1,'tenant-a',1,1);",
      NULL, NULL, NULL), ==, SQLITE_OK);
  g_auto (WylFactOfflineRestoreJournal) tenant_first_journal = { 0 };
  g_auto (WylFactOfflineRestoreJournal) tenant_first_committed = { 0 };
  init_journal (&tenant_first_journal, OP_A);
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_create
        (tenant_first, &tenant_first_journal, &result,
      &tenant_first_committed), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_FACT_OFFLINE_RESTORE_STORE_APPLIED);
  g_auto (WylFactOfflineRestoreJournal) graph_after_tenant = { 0 };
  g_auto (WylFactOfflineRestoreJournal) tenant_claim_winner = { 0 };
  init_graph_journal (&graph_after_tenant, OP_C, "alpha");
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_create
        (tenant_first, &graph_after_tenant, &result, &tenant_claim_winner),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_FACT_OFFLINE_RESTORE_STORE_CONFLICT);
  g_assert_cmpstr (tenant_claim_winner.operation_uuid, ==, OP_A);

  g_autoptr (wyl_policy_store_t) temp_shadow = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &temp_shadow), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (sqlite3_exec (wyl_policy_store_get_db (temp_shadow),
      "CREATE TEMP TABLE FACT_OFFLINE_RESTORE_JOURNALS(x);", NULL, NULL,
      NULL), ==, SQLITE_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (temp_shadow), ==,
      WYRELOG_E_POLICY);

  g_autoptr (wyl_policy_store_t) attached_shadow = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &attached_shadow), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (sqlite3_exec (wyl_policy_store_get_db (attached_shadow),
      "ATTACH ':memory:' AS hostile; CREATE TABLE "
      "hostile.fact_offline_restore_journals(x);", NULL, NULL, NULL), ==,
      SQLITE_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (attached_shadow), ==,
      WYRELOG_E_POLICY);
}

static void
rollback_tamper_and_concurrency (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  gboolean created = FALSE;
  register_test_human (store, "tenant-owner");
  g_assert_cmpint (wyl_policy_store_create_tenant
        (store, "tenant-a", "tenant-owner", &created), ==, WYRELOG_E_OK);
  g_assert_true (created);
  sqlite3 *db = wyl_policy_store_get_db (store);
  g_assert_cmpint (sqlite3_exec (db,
      "CREATE TEMP TRIGGER fail_restore_claim BEFORE INSERT ON "
      "fact_offline_restore_tenant_claims BEGIN SELECT RAISE(ABORT,"
      "'injected claim failure'); END;", NULL, NULL, NULL), ==, SQLITE_OK);
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  g_auto (WylFactOfflineRestoreJournal) committed = { 0 };
  init_journal (&journal, OP_A);
  WylFactOfflineRestoreStoreResult result = 0;
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_create
        (store, &journal, &result, &committed), ==, WYRELOG_E_IO);
  g_assert_cmpint (row_count (store, "fact_offline_restore_journals"), ==, 0);
  g_assert_cmpint (row_count (store, "fact_offline_restore_tenant_claims"),
      ==, 0);
  g_assert_cmpint (sqlite3_exec (db, "DROP TRIGGER fail_restore_claim;",
      NULL, NULL, NULL), ==, SQLITE_OK);

  g_assert_cmpint (wyl_fact_offline_restore_journal_store_create
        (store, &journal, &result, &committed), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) complete = { 0 };
  clone_journal (&committed, &complete);
  g_assert_cmpint (wyl_fact_offline_restore_journal_decide (&complete,
      WYL_FACT_OFFLINE_RESTORE_DECISION_ROLLBACK), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) complete_committed = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_cas
        (store, 1, &complete, &result, &complete_committed), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (sqlite3_exec (db,
      "CREATE TEMP TRIGGER fail_restore_delete BEFORE DELETE ON "
      "fact_offline_restore_journals BEGIN SELECT RAISE(ABORT,"
      "'injected delete failure'); END;", NULL, NULL, NULL), ==, SQLITE_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_release
        (store, 2, OP_A, &result), ==, WYRELOG_E_IO);
  g_assert_cmpint (row_count (store, "fact_offline_restore_journals"), ==, 1);
  g_assert_cmpint (row_count (store, "fact_offline_restore_tenant_claims"),
      ==, 1);
  g_assert_cmpint (sqlite3_exec (db, "DROP TRIGGER fail_restore_delete;",
      NULL, NULL, NULL), ==, SQLITE_OK);

  g_assert_cmpint (sqlite3_exec (db,
      "UPDATE fact_offline_restore_journals SET revision=revision+1,"
      "journal_blob=x'00';", NULL, NULL, NULL), ==, SQLITE_OK);
  g_auto (WylFactOfflineRestoreJournal) tampered = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_load
        (store, OP_A, &tampered), ==, WYRELOG_E_POLICY);
  g_autoptr (GPtrArray) listed = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_list
        (store, "tenant-a", 4, &listed), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_validate (store),
      ==, WYRELOG_E_POLICY);

  g_autoptr (wyl_policy_store_t) concurrent = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &concurrent), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (concurrent), ==,
      WYRELOG_E_OK);
  created = FALSE;
  register_test_human (concurrent, "tenant-owner");
  g_assert_cmpint (wyl_policy_store_create_tenant
        (concurrent, "tenant-a", "tenant-owner", &created), ==, WYRELOG_E_OK);
  g_assert_true (created);
  g_assert_cmpint (sqlite3_exec (wyl_policy_store_get_db (concurrent),
      "INSERT INTO fact_graphs(tenant_id,graph_id,storage_uri,storage_path,"
      "schema_version,owner_scope,created_at,updated_at) VALUES"
      "('tenant-a','alpha','file:///alpha','/alpha',1,'tenant-a',1,1);",
      NULL, NULL, NULL), ==, SQLITE_OK);
  g_auto (WylFactOfflineRestoreJournal) contender_a = { 0 };
  g_auto (WylFactOfflineRestoreJournal) contender_b = { 0 };
  init_graph_journal (&contender_a, OP_C, "alpha");
  init_graph_journal (&contender_b, OP_D, "alpha");
  CreateThread first = { .store = concurrent, .journal = &contender_a };
  CreateThread second = { .store = concurrent, .journal = &contender_b };
  GThread *first_thread = g_thread_new ("restore-create-a", create_thread,
          &first);
  GThread *second_thread = g_thread_new ("restore-create-b", create_thread,
          &second);
  g_thread_join (first_thread);
  g_thread_join (second_thread);
  g_assert_cmpint (first.rc, ==, WYRELOG_E_OK);
  g_assert_cmpint (second.rc, ==, WYRELOG_E_OK);
  g_assert_cmpint ((first.result == WYL_FACT_OFFLINE_RESTORE_STORE_APPLIED)
      + (second.result == WYL_FACT_OFFLINE_RESTORE_STORE_APPLIED), ==, 1);
  g_assert_cmpint ((first.result == WYL_FACT_OFFLINE_RESTORE_STORE_CONFLICT)
      + (second.result == WYL_FACT_OFFLINE_RESTORE_STORE_CONFLICT), ==, 1);
  g_assert_cmpuint (first.committed.revision, ==, 1);
  g_assert_cmpuint (second.committed.revision, ==, 1);
  g_assert_cmpstr (first.committed.operation_uuid, ==,
      second.committed.operation_uuid);
  wyl_fact_offline_restore_journal_clear (&first.committed);
  wyl_fact_offline_restore_journal_clear (&second.committed);
}

static void
encrypted_publication_and_reopen (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *directory =
      g_dir_make_tmp ("wyl-restore-store-XXXXXX", &error);
  g_assert_no_error (error);
  g_assert_nonnull (directory);
  g_autofree gchar *store_path =
      g_build_filename (directory, "policy.store", NULL);
  g_autofree gchar *key_path = g_build_filename (directory, "policy.key", NULL);
  g_assert_true (write_policy_key (key_path));

  g_autoptr (wyl_policy_store_t) store = NULL;
  g_assert_cmpint (open_encrypted_store (store_path, key_path, &store), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  gboolean created = FALSE;
  register_test_human (store, "tenant-owner");
  g_assert_cmpint (wyl_policy_store_create_tenant
        (store, "tenant-a", "tenant-owner", &created), ==, WYRELOG_E_OK);
  g_assert_true (created);
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  g_auto (WylFactOfflineRestoreJournal) committed = { 0 };
  init_journal (&journal, OP_A);
  WylFactOfflineRestoreStoreResult result = 0;
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_create
        (store, &journal, &result, &committed), ==, WYRELOG_E_OK);
  g_clear_pointer (&store, wyl_policy_store_close);

  g_assert_cmpint (open_encrypted_store (store_path, key_path, &store), ==,
      WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) reopened = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_load
        (store, OP_A, &reopened), ==, WYRELOG_E_OK);
  g_assert_cmpuint (reopened.revision, ==, 1);
  g_auto (WylFactOfflineRestoreJournal) desired = { 0 };
  clone_journal (&reopened, &desired);
  g_assert_cmpint (wyl_fact_offline_restore_journal_decide (&desired,
      WYL_FACT_OFFLINE_RESTORE_DECISION_ROLLBACK), ==, WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) updated = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_cas
        (store, 1, &desired, &result, &updated), ==, WYRELOG_E_OK);
  g_clear_pointer (&store, wyl_policy_store_close);

  g_assert_cmpint (open_encrypted_store (store_path, key_path, &store), ==,
      WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) reopened_updated = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_load
        (store, OP_A, &reopened_updated), ==, WYRELOG_E_OK);
  g_assert_cmpuint (reopened_updated.revision, ==, 2);
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_release
        (store, 2, OP_A, &result), ==, WYRELOG_E_OK);
  g_clear_pointer (&store, wyl_policy_store_close);

  g_assert_cmpint (open_encrypted_store (store_path, key_path, &store), ==,
      WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) released = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_load
        (store, OP_A, &released), ==, WYRELOG_E_NOT_FOUND);
  WylPolicyOfflineRestoreReceipt *receipt = NULL;
  g_assert_cmpint (wyl_policy_store_offline_restore_receipt_lookup
        (store, OP_A, &receipt), ==, WYRELOG_E_OK);
  g_assert_nonnull (receipt);
  g_assert_cmpstr (receipt->terminal_state, ==, "aborted");
  g_assert_cmpstr (receipt->tenant_id, ==, "tenant-a");
  g_assert_cmpuint (receipt->final_revision, ==, 2);
  wyl_policy_offline_restore_receipt_free (receipt);
  g_auto (WylFactOfflineRestoreJournal) reused_uuid = { 0 };
  init_journal (&reused_uuid, OP_A);
  g_auto (WylFactOfflineRestoreJournal) reused_result = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_create
        (store, &reused_uuid, &result, &reused_result), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_FACT_OFFLINE_RESTORE_STORE_CONFLICT);
  g_auto (WylFactOfflineRestoreJournal) unpublished = { 0 };
  init_journal (&unpublished, OP_B);
  g_auto (WylFactOfflineRestoreJournal) unpublished_result = { 0 };
  wyl_policy_store_graph_authority_migration_fail_once (store,
      WYL_POLICY_GRAPH_AUTHORITY_MIGRATION_FAIL_COORDINATOR_PUBLICATION);
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_create
        (store, &unpublished, &result, &unpublished_result), ==,
      WYRELOG_E_IO);
  g_assert_cmpint (wyl_policy_store_terminal_result (store), ==,
      WYRELOG_E_IO);
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_load
        (store, OP_B, &released), ==, WYRELOG_E_IO);
  g_autoptr (GPtrArray) poisoned_list = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_list
        (store, NULL, 4, &poisoned_list), ==, WYRELOG_E_IO);
  g_clear_pointer (&store, wyl_policy_store_close);

  g_assert_cmpint (open_encrypted_store (store_path, key_path, &store), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_load
        (store, OP_B, &released), ==, WYRELOG_E_NOT_FOUND);
  g_clear_pointer (&store, wyl_policy_store_close);
  remove_test_directory (directory);
}

#ifdef WYL_TEST_HANDLE_SEAMS
static void
encrypted_commit_response_lost (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *directory =
      g_dir_make_tmp ("wyl-restore-commit-ambiguous-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *path = g_build_filename (directory, "policy.store", NULL);
  g_autofree gchar *key_path = g_build_filename (directory, "policy.key", NULL);
  g_assert_true (write_policy_key (key_path));
  g_autoptr (wyl_policy_store_t) store = NULL;
  g_assert_cmpint (open_encrypted_store (path, key_path, &store), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  gboolean created = FALSE;
  register_test_human (store, "tenant-owner");
  g_assert_cmpint (wyl_policy_store_create_tenant
        (store, "tenant-a", "tenant-owner", &created), ==, WYRELOG_E_OK);
  g_clear_pointer (&store, wyl_policy_store_close);
  g_assert_cmpint (open_encrypted_store (path, key_path, &store), ==,
      WYRELOG_E_OK);
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  g_auto (WylFactOfflineRestoreJournal) committed = { 0 };
  init_journal (&journal, OP_F);
  WylFactOfflineRestoreStoreResult result = 0;
  wyl_policy_store_offline_restore_fail_once (store,
      WYL_POLICY_OFFLINE_RESTORE_FAIL_COMMIT_RESPONSE);
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_create
        (store, &journal, &result, &committed), ==, WYRELOG_E_IO);
  g_assert_cmpint (wyl_policy_store_terminal_result (store), ==, WYRELOG_E_IO);
  g_auto (WylFactOfflineRestoreJournal) refused = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_load
        (store, OP_F, &refused), ==, WYRELOG_E_IO);
  g_clear_pointer (&store, wyl_policy_store_close);
  g_assert_cmpint (open_encrypted_store (path, key_path, &store), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_load
        (store, OP_F, &refused), ==, WYRELOG_E_NOT_FOUND);
  g_clear_pointer (&store, wyl_policy_store_close);
  remove_test_directory (directory);
}

static void
encrypted_rollback_failure (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *directory =
      g_dir_make_tmp ("wyl-restore-rollback-fail-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *path = g_build_filename (directory, "policy.store", NULL);
  g_autofree gchar *key_path = g_build_filename (directory, "policy.key", NULL);
  g_assert_true (write_policy_key (key_path));
  g_autoptr (wyl_policy_store_t) store = NULL;
  g_assert_cmpint (open_encrypted_store (path, key_path, &store), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  gboolean created = FALSE;
  register_test_human (store, "tenant-owner");
  g_assert_cmpint (wyl_policy_store_create_tenant
        (store, "tenant-a", "tenant-owner", &created), ==, WYRELOG_E_OK);
  g_clear_pointer (&store, wyl_policy_store_close);
  g_assert_cmpint (open_encrypted_store (path, key_path, &store), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (sqlite3_exec (wyl_policy_store_get_db (store),
      "CREATE TEMP TRIGGER fail_restore_claim BEFORE INSERT ON "
      "fact_offline_restore_tenant_claims BEGIN SELECT RAISE(ABORT,"
      "'injected claim failure'); END;", NULL, NULL, NULL), ==, SQLITE_OK);
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  g_auto (WylFactOfflineRestoreJournal) committed = { 0 };
  init_journal (&journal, OP_F);
  WylFactOfflineRestoreStoreResult result = 0;
  wyl_policy_store_offline_restore_fail_once (store,
      WYL_POLICY_OFFLINE_RESTORE_FAIL_ROLLBACK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_create
        (store, &journal, &result, &committed), ==, WYRELOG_E_IO);
  g_assert_cmpint (wyl_policy_store_terminal_result (store), ==, WYRELOG_E_IO);
  g_auto (WylFactOfflineRestoreJournal) refused = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_load
        (store, OP_F, &refused), ==, WYRELOG_E_IO);
  g_clear_pointer (&store, wyl_policy_store_close);
  g_assert_cmpint (open_encrypted_store (path, key_path, &store), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_load
        (store, OP_F, &refused), ==, WYRELOG_E_NOT_FOUND);
  g_assert_cmpint (row_count (store, "fact_offline_restore_tenant_claims"),
      ==, 0);
  g_clear_pointer (&store, wyl_policy_store_close);
  remove_test_directory (directory);
}
#endif

static gchar *
schema_object_sql (sqlite3 *db, const gchar *name)
{
  sqlite3_stmt *stmt = NULL;
  g_assert_cmpint (sqlite3_prepare_v2 (db,
      "SELECT sql FROM main.sqlite_master WHERE name=?1;", -1, &stmt, NULL),
      ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_bind_text (stmt, 1, name, -1, SQLITE_TRANSIENT),
      ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_step (stmt), ==, SQLITE_ROW);
  gchar *sql = g_strdup ((const gchar *) sqlite3_column_text (stmt, 0));
  g_assert_cmpint (sqlite3_step (stmt), ==, SQLITE_DONE);
  sqlite3_finalize (stmt);
  g_assert_nonnull (sql);
  return sql;
}

/* The tenant replacement rebuild renames the table, and SQLite rewrites every
 * trigger that names it.  The provisioning guards name it, so they must come
 * through the rebuild unchanged and still compile (#1429). */
static void
assert_provisioning_guards_intact (sqlite3 *db, const gchar *insert_guard,
    const gchar *update_guard)
{
  g_autofree gchar *insert_now = schema_object_sql (db,
          "fact_graph_provisioning_insert_guard");
  g_autofree gchar *update_now = schema_object_sql (db,
          "fact_graph_provisioning_update_guard");
  g_assert_cmpstr (insert_now, ==, insert_guard);
  g_assert_cmpstr (update_now, ==, update_guard);
  sqlite3_stmt *stmt = NULL;
  g_assert_cmpint (sqlite3_prepare_v2 (db,
      "SELECT count(*) FROM main.sqlite_master WHERE "
      "instr(sql,'fact_tenant_restore_replacements_pre_companion')>0;",
      -1, &stmt, NULL), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_step (stmt), ==, SQLITE_ROW);
  g_assert_cmpint (sqlite3_column_int (stmt, 0), ==, 0);
  sqlite3_finalize (stmt);
  /* A later RENAME re-parses every trigger, so a guard naming a dropped table
   * would fail it. */
  g_assert_cmpint (sqlite3_exec (db,
      "CREATE TABLE issue_1429_probe(x);"
      "ALTER TABLE issue_1429_probe RENAME TO issue_1429_probe_renamed;"
      "DROP TABLE issue_1429_probe_renamed;", NULL, NULL, NULL), ==,
      SQLITE_OK);
  /* Preparing an INSERT compiles the insert guard's whole program, including
   * its tenant replacement subquery; the guard then refuses the unowned row
   * before the row's own constraints are checked. */
  g_assert_cmpint (sqlite3_exec (db,
      "INSERT INTO fact_graph_provisioning(op_uuid,tenant_id,graph_id,"
      "store_uuid,phase,expected_lifecycle_generation,"
      "expected_reconciliation_generation,attempt) VALUES "
      "('x','t','g','s','restore_selected',1,0,0);", NULL, NULL, NULL) & 0xff,
      ==, SQLITE_CONSTRAINT);
  g_assert_cmpstr (sqlite3_errmsg (db), ==, "provisioning authority mismatch");
  /* Preparing an UPDATE compiles the update guard's program. */
  g_assert_cmpint (sqlite3_exec (db,
      "UPDATE fact_graph_provisioning SET phase=phase WHERE 0;", NULL, NULL,
      NULL), ==, SQLITE_OK);
}

/* The update guard every shipped tenant replacement table was paired with
 * before Darwin evidence made the row write-once. */
#define TENANT_IMMUTABLE_UPDATE_GUARD_SQL \
  "CREATE TRIGGER fact_tenant_restore_replacement_update_guard " \
  "BEFORE UPDATE ON fact_tenant_restore_replacements BEGIN " \
  "SELECT RAISE(ABORT,'tenant restore replacement is immutable'); END;"

/* The live tenant replacement table without its Darwin evidence column. */
static gchar *
tenant_table_without_evidence (const gchar *table_sql)
{
  const gchar *column = strstr (table_sql, "darwin_operation_evidence BLOB");
  g_assert_nonnull (column);
  const gchar *end = strstr (column, "length(darwin_operation_evidence)=56)),");
  g_assert_nonnull (end);
  g_autofree gchar *head = g_strndup (table_sql, column - table_sql);
  return g_strconcat (head,
             end + strlen ("length(darwin_operation_evidence)=56)),"), NULL);
}

static void
tenant_replacement_schema_variant (const gchar *old_phase)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  g_assert_cmpint (row_count (store, "fact_tenant_restore_replacements"),
      ==, 0);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  sqlite3 *db = wyl_policy_store_get_db (store);
  g_autofree gchar *insert_guard = schema_object_sql (db,
          "fact_graph_provisioning_insert_guard");
  g_autofree gchar *update_guard = schema_object_sql (db,
          "fact_graph_provisioning_update_guard");
  sqlite3_stmt *definitions = NULL;
  g_assert_cmpint (sqlite3_prepare_v2 (db,
      "SELECT name,sql FROM sqlite_master WHERE name IN ("
      "'fact_tenant_restore_replacements',"
      "'fact_tenant_restore_replacement_insert_guard',"
      "'fact_tenant_restore_replacement_delete_guard');",
      -1, &definitions, NULL), ==, SQLITE_OK);
  g_autofree gchar *table_sql = NULL;
  g_autofree gchar *insert_sql = NULL;
  g_autofree gchar *delete_sql = NULL;
  while (sqlite3_step (definitions) == SQLITE_ROW) {
    const gchar *name = (const gchar *) sqlite3_column_text (definitions, 0);
    gchar *copy = g_strdup ((const gchar *) sqlite3_column_text
              (definitions, 1));
    if (g_strcmp0 (name, "fact_tenant_restore_replacements") == 0)
      table_sql = copy;
    else if (g_strcmp0 (name,
        "fact_tenant_restore_replacement_insert_guard") == 0)
      insert_sql = copy;
    else
      delete_sql = copy;
  }
  sqlite3_finalize (definitions);
  g_assert_nonnull (table_sql);
  g_assert_nonnull (insert_sql);
  g_assert_nonnull (delete_sql);
  /* Every shipped predecessor predates the Darwin evidence column. */
  g_autofree gchar *pre_evidence = tenant_table_without_evidence (table_sql);
  g_auto (GStrv) parts = g_strsplit (pre_evidence,
          "phase TEXT NOT NULL CHECK(phase IN ('reserved','companion_synced','selected_pending_cleanup','verified')) ,",
          2);
  g_assert_nonnull (parts[1]);
  g_autofree gchar *predecessor = g_strdup_printf
        ("%s%s%s", parts[0], old_phase, parts[1]);
  g_assert_cmpint (sqlite3_exec (db,
      "DROP TABLE fact_tenant_restore_replacements;", NULL, NULL, NULL),
      ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_exec (db, predecessor, NULL, NULL, NULL), ==,
      SQLITE_OK);
  g_assert_cmpint (sqlite3_exec (db, insert_sql, NULL, NULL, NULL), ==,
      SQLITE_OK);
  g_assert_cmpint (sqlite3_exec (db, TENANT_IMMUTABLE_UPDATE_GUARD_SQL,
      NULL, NULL, NULL), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_exec (db, delete_sql, NULL, NULL, NULL), ==,
      SQLITE_OK);
  /* Apple's system SQLite defaults legacy_alter_table to on, which keeps
   * triggers unrewritten by RENAME; most other builds default it off and
   * rewrite every trigger naming the renamed table.  Pin the rewriting mode
   * so the hazard is exercised on every host. */
  g_assert_cmpint (sqlite3_exec (db, "PRAGMA legacy_alter_table=OFF;", NULL,
      NULL, NULL), ==, SQLITE_OK);
  /* The open that rebuilds the predecessor succeeds, and so does the next
   * one: the rebuild must not leave anything the next preflight refuses. */
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  assert_provisioning_guards_intact (db, insert_guard, update_guard);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  assert_provisioning_guards_intact (db, insert_guard, update_guard);
  /* A partial tenant object set is refused, and the refusal rolls back
   * without disturbing the provisioning guards. */
  g_assert_cmpint (sqlite3_exec (db,
      "DROP TRIGGER fact_tenant_restore_replacement_delete_guard;",
      NULL, NULL, NULL), ==, SQLITE_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==,
      WYRELOG_E_POLICY);
  assert_provisioning_guards_intact (db, insert_guard, update_guard);
}

static void
tenant_replacement_schema_is_atomic (void)
{
  tenant_replacement_schema_variant
    ("phase TEXT NOT NULL CHECK(phase IN ('reserved','companion_synced','selected_pending_cleanup')),");
  tenant_replacement_schema_variant
    ("phase TEXT NOT NULL CHECK(phase IN ('reserved','companion_synced')),");
  tenant_replacement_schema_variant
    ("phase TEXT NOT NULL CHECK(phase='reserved'),");
  tenant_replacement_schema_variant
    ("phase TEXT NOT NULL CHECK(phase IN ('reserved','companion_synced','selected_pending_cleanup','verified')) ,");
}

static void
tenant_selected_insert_guard_migration (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  sqlite3 *db = wyl_policy_store_get_db (store);
  sqlite3_stmt *stmt = NULL;
  g_assert_cmpint (sqlite3_prepare_v2 (db,
      "SELECT sql FROM sqlite_master WHERE "
      "name='fact_graph_provisioning_insert_guard';",
      -1, &stmt, NULL), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_step (stmt), ==, SQLITE_ROW);
  g_autofree gchar *current = g_strdup
        ((const gchar *) sqlite3_column_text (stmt, 0));
  sqlite3_finalize (stmt);
  const gchar *tenant_branch = strstr (current,
          " OR (NEW.phase='restore_selected' AND NEW.attempt=0");
  g_assert_nonnull (tenant_branch);
  const gchar *ending = strstr (tenant_branch, "THEN RAISE(ABORT,");
  g_assert_nonnull (ending);
  g_autofree gchar *prefix = g_strndup (current, tenant_branch - current);
  /* The shipped tenant predecessor also predates the restore evidence
   * carry, so its first statement refused all inserted evidence. */
  const gchar *carry = strstr (prefix,
          " AND NOT (NEW.phase='restore_selected' AND EXISTS(");
  g_assert_nonnull (carry);
  const gchar *carry_end = strstr (carry,
          " THEN RAISE(ABORT,'Darwin provisioning evidence");
  g_assert_nonnull (carry_end);
  g_autofree gchar *carry_head = g_strndup (prefix, carry - prefix);
  g_autofree gchar *predecessor = g_strconcat
        (carry_head, carry_end, ")) ", ending, NULL);
  g_assert_cmpint (sqlite3_exec (db,
      "DROP TRIGGER fact_graph_provisioning_insert_guard;",
      NULL, NULL, NULL), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_exec (db, predecessor,
      NULL, NULL, NULL), ==, SQLITE_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  g_assert_cmpint (sqlite3_exec (db,
      "DROP TRIGGER fact_graph_provisioning_insert_guard;",
      NULL, NULL, NULL), ==, SQLITE_OK);
  g_autofree gchar *forged = g_strdup (predecessor);
  gchar *word = strstr (forged, "provisioning authority mismatch");
  g_assert_nonnull (word);
  word[0] = 'x';
  g_assert_cmpint (sqlite3_exec (db, forged,
      NULL, NULL, NULL), ==, SQLITE_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==,
      WYRELOG_E_POLICY);
}

static void
tenant_promotion_update_guard_migration (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  sqlite3 *db = wyl_policy_store_get_db (store);
  sqlite3_stmt *stmt = NULL;
  g_assert_cmpint (sqlite3_prepare_v2 (db,
      "SELECT sql FROM sqlite_master WHERE "
      "name='fact_graph_provisioning_update_guard';",
      -1, &stmt, NULL), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_step (stmt), ==, SQLITE_ROW);
  g_autofree gchar *current = g_strdup
        ((const gchar *) sqlite3_column_text (stmt, 0));
  sqlite3_finalize (stmt);
  const gchar *tenant_branch = strstr (current,
          " OR (OLD.phase='restore_selected' AND NEW.phase='active' "
          "AND EXISTS(SELECT 1 FROM fact_tenant_restore_replacements");
  g_assert_nonnull (tenant_branch);
  const gchar *ending = strstr (tenant_branch, "THEN RAISE(ABORT,");
  g_assert_nonnull (ending);
  g_autofree gchar *prefix = g_strndup (current, tenant_branch - current);
  g_autofree gchar *predecessor = g_strconcat (prefix, ") ", ending, NULL);
  g_assert_cmpint (sqlite3_exec (db,
      "DROP TRIGGER fact_graph_provisioning_update_guard;",
      NULL, NULL, NULL), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_exec (db, predecessor,
      NULL, NULL, NULL), ==, SQLITE_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  g_assert_cmpint (sqlite3_exec (db,
      "DROP TRIGGER fact_graph_provisioning_update_guard;",
      NULL, NULL, NULL), ==, SQLITE_OK);
  g_autofree gchar *forged = g_strdup (predecessor);
  gchar *word = strstr (forged, "provisioning authority mismatch");
  g_assert_nonnull (word);
  word[0] = 'x';
  g_assert_cmpint (sqlite3_exec (db, forged,
      NULL, NULL, NULL), ==, SQLITE_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==,
      WYRELOG_E_POLICY);
}

/* A published (v8) tenant restore planted directly in policy (#1569), so
 * the store predicate is covered on every platform.  Tenant D=31/R=32 is
 * ACTIVE at 33/32 with sealed_generation 1 and no claim.  alpha (D=11/R=12)
 * and zeta (D=21/R=22) are ACTIVE at D+1/R, each backed by its ACTIVE
 * attempt-0 replacement provisioning row and a verified replacement row;
 * the old provisioning rows are absent.  Every trigger on a planted table is
 * dropped for the plant and reinstalled from its own stored text. */
#define PUBLISHED_OLD_ZETA "018f22d0-7b6d-7a5b-8c31-123456789ac3"
#define PUBLISHED_NEW_ALPHA "018f22d0-7b6d-7a5b-8c31-123456789ac4"
#define PUBLISHED_NEW_ZETA "018f22d0-7b6d-7a5b-8c31-123456789ac5"
#define PUBLISHED_FOREIGN "018f22d0-7b6d-7a5b-8c31-123456789ac6"
#define PUBLISHED_STORE_ALPHA "018f22d0-7b6d-7a5b-8c31-1234567890a1"
#define PUBLISHED_STORE_ZETA "018f22d0-7b6d-7a5b-8c31-1234567890a2"

static void
exec_unguarded (sqlite3 *db, const gchar *sql)
{
  g_autoptr (GPtrArray) names = g_ptr_array_new_with_free_func (g_free);
  g_autoptr (GPtrArray) bodies = g_ptr_array_new_with_free_func (g_free);
  sqlite3_stmt *stmt = NULL;
  g_assert_cmpint (sqlite3_exec (db, "BEGIN IMMEDIATE;", NULL, NULL,
      NULL), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_prepare_v2 (db,
      "SELECT name,sql FROM sqlite_master WHERE type='trigger' AND "
      "tbl_name IN ('tenants','fact_graphs','fact_graph_provisioning',"
      "'fact_offline_restore_journals','fact_offline_restore_tenant_claims',"
      "'fact_tenant_restore_replacements');", -1, &stmt, NULL), ==,
      SQLITE_OK);
  int step;
  while ((step = sqlite3_step (stmt)) == SQLITE_ROW) {
    g_ptr_array_add (names,
        g_strdup ((const gchar *) sqlite3_column_text (stmt, 0)));
    g_ptr_array_add (bodies,
        g_strdup ((const gchar *) sqlite3_column_text (stmt, 1)));
  }
  g_assert_cmpint (step, ==, SQLITE_DONE);
  sqlite3_finalize (stmt);
  for (guint i = 0; i < names->len; i++) {
    gchar *drop = sqlite3_mprintf ("DROP TRIGGER \"%w\";",
            (const gchar *) g_ptr_array_index (names, i));
    g_assert_cmpint (sqlite3_exec (db, drop, NULL, NULL, NULL), ==,
        SQLITE_OK);
    sqlite3_free (drop);
  }
  if (sqlite3_exec (db, sql, NULL, NULL, NULL) != SQLITE_OK)
    g_error ("unguarded plant: %s", sqlite3_errmsg (db));
  for (guint i = 0; i < bodies->len; i++)
    g_assert_cmpint (sqlite3_exec (db, g_ptr_array_index (bodies, i), NULL,
        NULL, NULL), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_exec (db, "COMMIT;", NULL, NULL, NULL), ==,
      SQLITE_OK);
}

static gchar *
published_schema_digest (wyl_policy_store_t *store, const gchar *graph_id)
{
  WylPolicyFactBackupSnapshot *snapshot = NULL;
  g_assert_cmpint (wyl_policy_store_read_fact_graph_backup_snapshot (store,
      "tenant-a", graph_id, &snapshot), ==, WYRELOG_E_OK);
  g_assert_cmpuint (snapshot->graphs->len, ==, 1);
  const WylPolicyFactBackupGraphSnapshot *graph =
      g_ptr_array_index (snapshot->graphs, 0);
  gchar *digest = g_strdup (graph->active_schema_digest);
  wyl_policy_fact_backup_snapshot_free (snapshot);
  g_assert_nonnull (digest);
  return digest;
}

/* The tenant journal up to the v6 replacement reservation. */
static void
reserved_tenant_journal (wyl_policy_store_t *store,
    WylFactOfflineRestoreJournal *journal)
{
  g_autofree gchar *alpha_digest = published_schema_digest (store, "alpha");
  g_autofree gchar *zeta_digest = published_schema_digest (store, "zeta");
  WylFactOfflineBackupManifest manifest = { 0 };
  g_assert_cmpint (wyl_fact_offline_backup_manifest_init
        (&manifest, "tenant-a", 7), ==, WYRELOG_E_OK);
  WylFactOfflineBackupArtifact alpha = {
    .graph_id = "alpha", .store_uuid = PUBLISHED_STORE_ALPHA,
    .format_version = 1, .path_encoding_version = 1,
    .schema_digest = alpha_digest, .logical_bytes = 10,
    .physical_bytes = 4096, .checksum = "sha256:alpha",
  };
  WylFactOfflineBackupArtifact zeta = {
    .graph_id = "zeta", .store_uuid = PUBLISHED_STORE_ZETA,
    .format_version = 1, .path_encoding_version = 1,
    .schema_digest = zeta_digest, .logical_bytes = 20,
    .physical_bytes = 8192, .checksum = "sha256:zeta",
  };
  g_assert_cmpint (wyl_fact_offline_backup_manifest_add
        (&manifest, &alpha), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_backup_manifest_add
        (&manifest, &zeta), ==, WYRELOG_E_OK);
  g_autoptr (GBytes) manifest_blob = NULL;
  g_assert_cmpint (wyl_fact_offline_backup_manifest_encode
        (&manifest, &manifest_blob), ==, WYRELOG_E_OK);
  wyl_fact_offline_backup_manifest_clear (&manifest);

  g_autoptr (GPtrArray) targets = g_ptr_array_new_with_free_func
        ((GDestroyNotify) wyl_fact_offline_restore_target_graph_free);
  for (guint i = 0; i < 2; i++) {
    WylFactOfflineRestoreTargetGraph *target = g_new0
          (WylFactOfflineRestoreTargetGraph, 1);
    target->graph_id = g_strdup (i == 0 ? "alpha" : "zeta");
    target->lifecycle_generation = i == 0 ? 11 : 21;
    target->reconciliation_generation = i == 0 ? 12 : 22;
    target->expected_main_identity.domain = 1;
    target->expected_main_identity.object = 101 + i;
    g_ptr_array_add (targets, target);
  }
  g_assert_cmpint (wyl_fact_offline_restore_journal_init (journal,
      manifest_blob, OP_A, WYL_FACT_OFFLINE_RESTORE_SCOPE_TENANT, NULL, 31,
      32, targets, WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT,
      WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED), ==, WYRELOG_E_OK);
  for (guint i = 0; i < 2; i++) {
    const gchar *id = i == 0 ? "alpha" : "zeta";
    WylFactArtifactInventoryIdentity staged = {
      .domain = 1, .object = 201 + i, .object_width = 0,
    };
    g_assert_cmpint (wyl_fact_offline_restore_journal_bind_staged_identity
          (journal, id, &staged), ==, WYRELOG_E_OK);
    g_assert_cmpint (wyl_fact_offline_restore_journal_mark_preflight
          (journal, id), ==, WYRELOG_E_OK);
  }
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_tenant_provisioned_old
        (journal, "alpha", OLD_PROVISION), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_tenant_provisioned_old
        (journal, "zeta", PUBLISHED_OLD_ZETA), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_journal_decide (journal,
      WYL_FACT_OFFLINE_RESTORE_DECISION_COMMIT), ==, WYRELOG_E_OK);
  for (guint i = 0; i < 2; i++) {
    WylFactOfflineRestoreJournalGraph *graph = g_ptr_array_index
          (journal->graphs, i);
    graph->transition_state =
        WYL_FACT_ARTIFACT_MAIN_TRANSITION_STATE_PUBLISHED_DURABLE;
    graph->next_op = WYL_FACT_ARTIFACT_MAIN_TRANSITION_OP_FINALIZE;
    graph->attempt = WYL_FACT_OFFLINE_RESTORE_ATTEMPT_COMPLETED;
  }
  WylFactOfflineRestoreTenantReplacementBinding bindings_data[] = {
    { "alpha", PUBLISHED_NEW_ALPHA },
    { "zeta", PUBLISHED_NEW_ZETA },
  };
  g_autoptr (GPtrArray) bindings = g_ptr_array_new ();
  g_ptr_array_add (bindings, &bindings_data[0]);
  g_ptr_array_add (bindings, &bindings_data[1]);
  g_assert_cmpint (wyl_fact_offline_restore_journal_bind_tenant_replacements
        (journal, bindings), ==, WYRELOG_E_OK);
  g_assert_cmpuint (journal->version, ==,
      WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_REPLACEMENTS_VERSION);
}

static void
published_tenant_journal (wyl_policy_store_t *store,
    WylFactOfflineRestoreJournal *journal)
{
  reserved_tenant_journal (store, journal);
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_tenant_replacements_selected
        (journal), ==, WYRELOG_E_OK);
  for (guint i = 0; i < 2; i++) {
    const gchar *id = i == 0 ? "alpha" : "zeta";
    g_assert_cmpint (wyl_fact_offline_restore_journal_begin_tenant_selected_finalize
          (journal, id), ==, WYRELOG_E_OK);
    g_assert_cmpint (wyl_fact_offline_restore_journal_complete_tenant_selected_finalize
          (journal, id), ==, WYRELOG_E_OK);
  }
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_tenant_selected_published
        (journal), ==, WYRELOG_E_OK);
  g_assert_cmpuint (journal->version, ==,
      WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_PUBLISHED_VERSION);
  g_assert_cmpuint (journal->revision, >, 6);
}

/* Plants the published (v8) tenant restore into a freshly created schema. */
static void
published_tenant_plant (wyl_policy_store_t *store,
    WylPolicyOfflineRestoreRecord **out_record)
{
  gboolean created = FALSE;
  register_test_human (store, "tenant-owner");
  g_assert_cmpint (wyl_policy_store_create_tenant
        (store, "tenant-a", "tenant-owner", &created), ==, WYRELOG_E_OK);
  sqlite3 *db = wyl_policy_store_get_db (store);
  exec_unguarded (db,
      "UPDATE tenants SET lifecycle_state='active',sealed=0,"
      "lifecycle_generation=33,reconciliation_generation=32,"
      "sealed_generation=1 WHERE tenant_id='tenant-a';"
      "INSERT INTO fact_graphs(tenant_id,graph_id,storage_uri,storage_path,"
      "schema_version,owner_scope,sealed,lifecycle_state,store_uuid,"
      "format_version,path_encoding_version,lifecycle_generation,"
      "reconciliation_generation,materialization_state,created_at,"
      "updated_at) VALUES('tenant-a','alpha','wyl-fact://alpha','alpha',1,"
      "'tenant-a',0,'active','" PUBLISHED_STORE_ALPHA "',1,1,12,12,"
      "'materialized',unixepoch(),unixepoch()),('tenant-a','zeta',"
      "'wyl-fact://zeta','zeta',1,'tenant-a',0,'active','"
      PUBLISHED_STORE_ZETA "',1,1,22,22,'materialized',unixepoch(),"
      "unixepoch());");

  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  published_tenant_journal (store, &journal);
  g_autoptr (GBytes) blob = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&journal,
      &blob), ==, WYRELOG_E_OK);
  g_autofree gchar *blob_hex = NULL;
  {
    gsize length = 0;
    const guint8 *bytes = g_bytes_get_data (blob, &length);
    GString *hex = g_string_sized_new (length * 2);
    for (gsize i = 0; i < length; i++)
      g_string_append_printf (hex, "%02x", bytes[i]);
    blob_hex = g_string_free (hex, FALSE);
  }
  g_autofree gchar *manifest_hex = NULL;
  {
    GString *hex = g_string_sized_new (64);
    for (gsize i = 0; i < 32; i++)
      g_string_append_printf (hex, "%02x", journal.manifest_sha256[i]);
    manifest_hex = g_string_free (hex, FALSE);
  }
  gchar *plant = sqlite3_mprintf
        ("INSERT INTO fact_offline_restore_journals(operation_uuid,"
          "tenant_id,scope,selected_graph_id,revision,manifest_sha256,"
          "graph_count,journal_blob,created_at,updated_at) VALUES("
          "'%q','tenant-a','tenant',NULL,%lld,x'%q',2,x'%q',unixepoch(),"
          "unixepoch());"
          "INSERT INTO fact_graph_provisioning(op_uuid,tenant_id,graph_id,"
          "store_uuid,stage_basename,expected_lifecycle_generation,"
          "expected_reconciliation_generation,phase,attempt,created_at,"
          "updated_at) VALUES('%q','tenant-a','alpha','%q',"
          "'provision-%q.sqlite',11,12,'active',0,unixepoch(),unixepoch()),"
          "('%q','tenant-a','zeta','%q','provision-%q.sqlite',21,22,"
          "'active',0,unixepoch(),unixepoch());"
          "INSERT INTO fact_tenant_restore_replacements("
          "restore_operation_uuid,tenant_id,graph_id,replacement_uuid,"
          "old_provisioning_uuid,store_uuid,tenant_lifecycle_generation,"
          "tenant_reconciliation_generation,graph_lifecycle_generation,"
          "graph_reconciliation_generation,journal_revision,"
          "companion_basename,phase,created_at,updated_at) VALUES"
          "('%q','tenant-a','alpha','%q','%q','%q',31,32,11,12,%lld,"
          "'provision-%q.sqlite','verified',unixepoch(),unixepoch()),"
          "('%q','tenant-a','zeta','%q','%q','%q',31,32,21,22,%lld,"
          "'provision-%q.sqlite','verified',unixepoch(),unixepoch());",
          OP_A, (long long) journal.revision, manifest_hex, blob_hex,
          PUBLISHED_NEW_ALPHA, PUBLISHED_STORE_ALPHA, PUBLISHED_NEW_ALPHA,
          PUBLISHED_NEW_ZETA, PUBLISHED_STORE_ZETA, PUBLISHED_NEW_ZETA,
          OP_A, PUBLISHED_NEW_ALPHA, OLD_PROVISION, PUBLISHED_STORE_ALPHA,
          (long long) journal.revision - 6, PUBLISHED_NEW_ALPHA,
          OP_A, PUBLISHED_NEW_ZETA, PUBLISHED_OLD_ZETA, PUBLISHED_STORE_ZETA,
          (long long) journal.revision - 6, PUBLISHED_NEW_ZETA);
  exec_unguarded (db, plant);
  sqlite3_free (plant);
  g_assert_cmpint (wyl_policy_store_offline_restore_load (store, OP_A,
      out_record), ==, WYRELOG_E_OK);
}

static void
published_tenant_fixture (wyl_policy_store_t **out_store,
    WylPolicyOfflineRestoreRecord **out_record)
{
  wyl_policy_store_t *store = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  published_tenant_plant (store, out_record);
  *out_store = store;
}

static gchar *
published_history_state (wyl_policy_store_t *store, const gchar *graph_id)
{
  sqlite3_stmt *stmt = NULL;
  g_assert_cmpint (sqlite3_prepare_v2 (wyl_policy_store_get_db (store),
      "SELECT terminal_lifecycle_state FROM "
      "fact_offline_restore_terminal_history WHERE operation_uuid=?1 "
      "AND graph_id=?2;", -1, &stmt, NULL), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_bind_text (stmt, 1, OP_A, -1, SQLITE_STATIC), ==,
      SQLITE_OK);
  g_assert_cmpint (sqlite3_bind_text (stmt, 2, graph_id, -1,
      SQLITE_STATIC), ==, SQLITE_OK);
  gchar *state = NULL;
  if (sqlite3_step (stmt) == SQLITE_ROW)
    state = g_strdup ((const gchar *) sqlite3_column_text (stmt, 0));
  sqlite3_finalize (stmt);
  return state;
}

typedef struct
{
  /* Legal steps on alpha through the store's own lifecycle API, triggers
   * live: s = seal, u = unseal, d = ACTIVE/SEALED -> DEGRADED, r =
   * reconcile DEGRADED -> ACTIVE. */
  const gchar *steps;
  /* alpha's "state/generation/reconciliation" once the steps have run. */
  const gchar *alpha_after;
  /* A state no legal step reaches, written with the guards dropped. */
  const gchar *tamper;
  wyrelog_error_t prove_rc;
  gboolean check_terminalize;
  wyrelog_error_t terminalize_rc;
  const gchar *alpha_history;
} PublishedTenantCase;

/* Forward lifecycle movement after publication is accepted (D = 11, R = 12
 * for alpha); states no legal path reaches, and any tenant or provisioning
 * drift, stay POLICY.  zeta is left unmoved and must record 'active'. */
static const PublishedTenantCase published_unmoved = {
  .alpha_after = "active/12/12", .prove_rc = WYRELOG_E_OK,
  .check_terminalize = TRUE, .terminalize_rc = WYRELOG_E_OK,
  .alpha_history = "active",
};
static const PublishedTenantCase published_sealed = {
  .steps = "s", .alpha_after = "sealed/13/12", .prove_rc = WYRELOG_E_OK,
  .check_terminalize = TRUE, .terminalize_rc = WYRELOG_E_OK,
  .alpha_history = "sealed",
};
static const PublishedTenantCase published_seal_unseal = {
  .steps = "su", .alpha_after = "active/14/12", .prove_rc = WYRELOG_E_OK,
  .check_terminalize = TRUE, .terminalize_rc = WYRELOG_E_OK,
  .alpha_history = "active",
};
static const PublishedTenantCase published_degraded = {
  .steps = "d", .alpha_after = "degraded/13/12", .prove_rc = WYRELOG_E_OK,
  .check_terminalize = TRUE, .terminalize_rc = WYRELOG_E_OK,
  .alpha_history = "degraded",
};
static const PublishedTenantCase published_sealed_degraded = {
  .steps = "sd", .alpha_after = "degraded/14/12", .prove_rc = WYRELOG_E_OK,
  .check_terminalize = TRUE, .terminalize_rc = WYRELOG_E_OK,
  .alpha_history = "degraded",
};
static const PublishedTenantCase published_reconciled = {
  .steps = "dr", .alpha_after = "active/14/13", .prove_rc = WYRELOG_E_OK,
  .check_terminalize = TRUE, .terminalize_rc = WYRELOG_E_OK,
  .alpha_history = "active",
};
static const PublishedTenantCase published_reconciled_sealed = {
  .steps = "drs", .alpha_after = "sealed/15/13", .prove_rc = WYRELOG_E_OK,
  .check_terminalize = TRUE, .terminalize_rc = WYRELOG_E_OK,
  .alpha_history = "sealed",
};

#define PUBLISHED_TAMPER(sql) \
  .tamper = (sql), .prove_rc = WYRELOG_E_POLICY, \
  .check_terminalize = TRUE, .terminalize_rc = WYRELOG_E_POLICY
static const PublishedTenantCase published_tamper_active_d2 = {
  PUBLISHED_TAMPER ("UPDATE fact_graphs SET lifecycle_generation=13 "
      "WHERE graph_id='alpha';"),
};
/* Parity without a reconciliation: SEALED needs k odd, ACTIVE k even. */
static const PublishedTenantCase published_tamper_sealed_d3 = {
  PUBLISHED_TAMPER ("UPDATE fact_graphs SET lifecycle_state='sealed',"
      "sealed=1,lifecycle_generation=14 WHERE graph_id='alpha';"),
};
static const PublishedTenantCase published_tamper_active_d4 = {
  PUBLISHED_TAMPER ("UPDATE fact_graphs SET lifecycle_generation=15 "
      "WHERE graph_id='alpha';"),
};
/* One reconciliation leaves DEGRADED no sooner than k = 3. */
static const PublishedTenantCase published_tamper_degraded_d3_reconciled = {
  PUBLISHED_TAMPER ("UPDATE fact_graphs SET lifecycle_state='degraded',"
      "last_error_class='internal',lifecycle_generation=14,"
      "reconciliation_generation=13 WHERE graph_id='alpha';"),
};
static const PublishedTenantCase published_tamper_generation = {
  PUBLISHED_TAMPER ("UPDATE fact_graphs SET lifecycle_generation=11 "
      "WHERE graph_id='alpha';"),
};
static const PublishedTenantCase published_tamper_sealed_flag = {
  PUBLISHED_TAMPER ("UPDATE fact_graphs SET lifecycle_state='sealed',"
      "sealed=0,lifecycle_generation=13 WHERE graph_id='alpha';"),
};
static const PublishedTenantCase published_tamper_degraded_sealed_flag = {
  PUBLISHED_TAMPER ("UPDATE fact_graphs SET lifecycle_state='degraded',"
      "sealed=1,last_error_class='internal',lifecycle_generation=13 "
      "WHERE graph_id='alpha';"),
};
static const PublishedTenantCase published_tamper_reconciliation = {
  PUBLISHED_TAMPER ("UPDATE fact_graphs SET reconciliation_generation=13 "
      "WHERE graph_id='alpha';"),
};
static const PublishedTenantCase published_tamper_reconciliation_bound = {
  PUBLISHED_TAMPER ("UPDATE fact_graphs SET lifecycle_generation=14,"
      "reconciliation_generation=14 WHERE graph_id='alpha';"),
};
static const PublishedTenantCase published_tamper_foreign_provisioning = {
  PUBLISHED_TAMPER ("UPDATE fact_graph_provisioning SET op_uuid='"
      PUBLISHED_FOREIGN "',stage_basename='provision-" PUBLISHED_FOREIGN
      ".sqlite' WHERE graph_id='alpha';"),
};
static const PublishedTenantCase published_tamper_provisioning_attempt = {
  PUBLISHED_TAMPER ("UPDATE fact_graph_provisioning SET attempt=1 "
      "WHERE graph_id='alpha';"),
};
static const PublishedTenantCase published_tamper_provisioning_store = {
  PUBLISHED_TAMPER ("UPDATE fact_graph_provisioning SET store_uuid='"
      PUBLISHED_STORE_ZETA "' WHERE graph_id='alpha';"),
};
static const PublishedTenantCase published_tamper_provisioning_generation = {
  PUBLISHED_TAMPER ("UPDATE fact_graph_provisioning SET "
      "expected_lifecycle_generation=10 WHERE graph_id='alpha';"),
};
static const PublishedTenantCase
    published_tamper_provisioning_reconciliation = {
  PUBLISHED_TAMPER ("UPDATE fact_graph_provisioning SET "
      "expected_reconciliation_generation=11 WHERE graph_id='alpha';"),
};
/* The predecessor's provisioning row reappears.  It cannot share alpha's
 * (tenant, graph) key, so it is planted under another tenant's graph. */
static const PublishedTenantCase published_tamper_old_provisioning = {
  PUBLISHED_TAMPER ("INSERT INTO tenants(tenant_id,sealed,lifecycle_state,"
      "lifecycle_generation,sealed_generation,reconciliation_generation,"
      "created_at,updated_at,owner_subject_id) VALUES('tenant-b',0,"
      "'active',1,0,1,unixepoch(),unixepoch(),'tenant-owner');"
      "INSERT INTO fact_graphs(tenant_id,graph_id,storage_uri,"
      "storage_path,schema_version,owner_scope,created_at,updated_at) "
      "VALUES('tenant-b','other','wyl-fact://other','other',1,'tenant-b',"
      "unixepoch(),unixepoch());"
      "INSERT INTO fact_graph_provisioning(op_uuid,tenant_id,graph_id,"
      "store_uuid,stage_basename,expected_lifecycle_generation,"
      "expected_reconciliation_generation,phase,attempt,created_at,"
      "updated_at) VALUES('" OLD_PROVISION "','tenant-b','other','"
      PUBLISHED_STORE_ALPHA "','provision-" OLD_PROVISION ".sqlite',1,0,"
      "'active',0,unixepoch(),unixepoch());"),
};
/* The prove refuses a restore claim.  Terminalize deletes the claim as part
 * of its own work, so its outcome is not asserted here. */
static const PublishedTenantCase published_tamper_claim = {
  .tamper = "INSERT INTO fact_offline_restore_tenant_claims(tenant_id,"
      "operation_uuid) VALUES('tenant-a','" OP_A "');",
  .prove_rc = WYRELOG_E_POLICY,
};
/* Only the prove re-reads the tenant.  Terminalize is not asserted: it does
 * not re-check the tenant today, and this test must not pin that gap as a
 * contract. */
static const PublishedTenantCase published_tamper_tenant_moved = {
  .tamper = "UPDATE tenants SET lifecycle_state='sealing',"
      "lifecycle_generation=34 WHERE tenant_id='tenant-a';",
  .prove_rc = WYRELOG_E_POLICY,
};

static void
published_tenant_steps (wyl_policy_store_t *store, const gchar *steps)
{
  WylPolicyGraphLifecycleState state = WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE;
  guint64 generation = 12;
  guint64 reconciliation = 12;
  for (const gchar *step = steps; step != NULL && *step != '\0'; step++) {
    WylPolicyAuthorityMutationResult result =
        WYL_POLICY_AUTHORITY_MUTATION_STALE;
    switch (*step) {
      case 's':
        g_assert_cmpint (wyl_policy_store_seal_fact_graph (store, "tenant-a",
            "alpha"), ==, WYRELOG_E_OK);
        state = WYL_POLICY_GRAPH_LIFECYCLE_SEALED;
        result = WYL_POLICY_AUTHORITY_MUTATION_APPLIED;
        break;
      case 'u':
        g_assert_cmpint (wyl_policy_store_unseal_fact_graph_with_result
              (store, "tenant-a", "alpha", &result), ==, WYRELOG_E_OK);
        state = WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE;
        break;
      case 'd':
        g_assert_cmpint (wyl_policy_store_transition_graph_authority (store,
            "tenant-a", "alpha", state, WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED,
            WYL_POLICY_GRAPH_ERROR_INTERNAL, generation, reconciliation,
            &result), ==, WYRELOG_E_OK);
        state = WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED;
        break;
      case 'r':
        g_assert_cmpint (wyl_policy_store_reconcile_graph_authority (store,
            "tenant-a", "alpha", generation, reconciliation, &result), ==,
            WYRELOG_E_OK);
        state = WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE;
        reconciliation++;
        break;
      default:
        g_assert_not_reached ();
    }
    g_assert_cmpint (result, ==, WYL_POLICY_AUTHORITY_MUTATION_APPLIED);
    generation++;
  }
}

static gchar *
published_alpha_authority (wyl_policy_store_t *store)
{
  sqlite3_stmt *stmt = NULL;
  g_assert_cmpint (sqlite3_prepare_v2 (wyl_policy_store_get_db (store),
      "SELECT lifecycle_state||'/'||lifecycle_generation||'/'||"
      "reconciliation_generation FROM fact_graphs WHERE "
      "tenant_id='tenant-a' AND graph_id='alpha';", -1, &stmt, NULL), ==,
      SQLITE_OK);
  g_assert_cmpint (sqlite3_step (stmt), ==, SQLITE_ROW);
  gchar *value = g_strdup ((const gchar *) sqlite3_column_text (stmt, 0));
  sqlite3_finalize (stmt);
  return value;
}

static void
tenant_published_forward_movement (gconstpointer data)
{
  const PublishedTenantCase *test_case = data;
  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  published_tenant_fixture (&store, &record);
  published_tenant_steps (store, test_case->steps);
  if (test_case->alpha_after != NULL) {
    g_autofree gchar *alpha = published_alpha_authority (store);
    g_assert_cmpstr (alpha, ==, test_case->alpha_after);
  }
  if (test_case->tamper != NULL)
    exec_unguarded (wyl_policy_store_get_db (store), test_case->tamper);
  g_assert_cmpint (wyl_policy_store_tenant_restore_reacquire_v8_prove
        (store, record), ==, test_case->prove_rc);
  if (!test_case->check_terminalize) {
    wyl_policy_offline_restore_record_free (record);
    return;
  }
  g_assert_cmpint (wyl_policy_store_offline_restore_commit_terminalize
        (store, record), ==, test_case->terminalize_rc);
  if (test_case->terminalize_rc == WYRELOG_E_OK) {
    g_autofree gchar *alpha = published_history_state (store, "alpha");
    g_autofree gchar *zeta = published_history_state (store, "zeta");
    g_assert_cmpstr (alpha, ==, test_case->alpha_history);
    g_assert_cmpstr (zeta, ==, "active");
    g_assert_cmpint (row_count (store, "fact_offline_restore_receipts"), ==,
        1);
    g_assert_cmpint (row_count (store, "fact_offline_restore_receipts WHERE "
        "terminal_proof='proved'"), ==, 1);
    WylPolicyOfflineRestoreReceipt *receipt = NULL;
    g_assert_cmpint (wyl_policy_store_offline_restore_receipt_lookup (store,
        record->operation_uuid, &receipt), ==, WYRELOG_E_OK);
    g_assert_false (receipt->terminal_proof_forced);
    wyl_policy_offline_restore_receipt_free (receipt);
    g_assert_cmpint (row_count (store, "fact_offline_restore_journals"), ==,
        0);
    g_assert_cmpint (row_count (store, "fact_tenant_restore_replacements"),
        ==, 0);
  } else {
    g_assert_cmpint (row_count (store, "fact_offline_restore_receipts"), ==,
        0);
    g_assert_cmpint (row_count (store,
        "fact_offline_restore_terminal_history"), ==, 0);
    g_assert_cmpint (row_count (store, "fact_offline_restore_journals"), ==,
        1);
  }
  wyl_policy_offline_restore_record_free (record);
}

static gchar *
sql_blob_literal (GBytes *bytes)
{
  if (bytes == NULL)
    return g_strdup ("NULL");
  gsize length = 0;
  const guint8 *data = g_bytes_get_data (bytes, &length);
  GString *literal = g_string_new ("x'");
  for (gsize i = 0; i < length; i++)
    g_string_append_printf (literal, "%02x", data[i]);
  g_string_append_c (literal, '\'');
  return g_string_free (literal, FALSE);
}

static GBytes *
tenant_evidence (guint8 fill, gsize length)
{
  guint8 *data = g_malloc (length);
  memset (data, fill, length);
  return g_bytes_new_take (data, length);
}

/* A reserved (v6) tenant restore planted directly in policy, so the tenant
 * replacement evidence contract is covered on every platform.  Tenant
 * D=31/R=32 and graphs alpha (D=11/R=12) and zeta (D=21/R=22) are sealed at
 * their destination generations; each graph keeps its old ACTIVE attempt-0
 * provisioning row, and each replacement row sits at the journal's revision
 * with the given phase and evidence. */
static void
reserved_tenant_fixture (const gchar *alpha_phase, GBytes *alpha_evidence,
    const gchar *zeta_phase, GBytes *zeta_evidence,
    wyl_policy_store_t **out_store, WylPolicyOfflineRestoreRecord **out_record)
{
  wyl_policy_store_t *store = NULL;
  g_assert_cmpint (wyl_policy_store_open (NULL, &store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  gboolean created = FALSE;
  register_test_human (store, "tenant-owner");
  g_assert_cmpint (wyl_policy_store_create_tenant
        (store, "tenant-a", "tenant-owner", &created), ==, WYRELOG_E_OK);
  sqlite3 *db = wyl_policy_store_get_db (store);
  exec_unguarded (db,
      "INSERT INTO fact_graphs(tenant_id,graph_id,storage_uri,storage_path,"
      "schema_version,owner_scope,sealed,lifecycle_state,store_uuid,"
      "format_version,path_encoding_version,lifecycle_generation,"
      "reconciliation_generation,materialization_state,created_at,"
      "updated_at) VALUES('tenant-a','alpha','wyl-fact://alpha','alpha',1,"
      "'tenant-a',1,'sealed','" PUBLISHED_STORE_ALPHA "',1,1,11,12,"
      "'materialized',unixepoch(),unixepoch()),('tenant-a','zeta',"
      "'wyl-fact://zeta','zeta',1,'tenant-a',1,'sealed','"
      PUBLISHED_STORE_ZETA "',1,1,21,22,'materialized',unixepoch(),"
      "unixepoch());");

  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  reserved_tenant_journal (store, &journal);
  g_autoptr (GBytes) blob = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&journal,
      &blob), ==, WYRELOG_E_OK);
  g_autofree gchar *blob_literal = sql_blob_literal (blob);
  g_autoptr (GBytes) manifest = g_bytes_new (journal.manifest_sha256, 32);
  g_autofree gchar *manifest_literal = sql_blob_literal (manifest);
  g_autofree gchar *alpha_literal = sql_blob_literal (alpha_evidence);
  g_autofree gchar *zeta_literal = sql_blob_literal (zeta_evidence);
  gchar *plant = sqlite3_mprintf
        ("UPDATE tenants SET lifecycle_state='sealed',sealed=1,"
          "lifecycle_generation=31,reconciliation_generation=32,"
          "sealed_generation=1 WHERE tenant_id='tenant-a';"
          "INSERT INTO fact_offline_restore_journals(operation_uuid,"
          "tenant_id,scope,selected_graph_id,revision,manifest_sha256,"
          "graph_count,journal_blob,created_at,updated_at) VALUES("
          "'%q','tenant-a','tenant',NULL,%lld,%s,2,%s,unixepoch(),"
          "unixepoch());"
          "INSERT INTO fact_offline_restore_tenant_claims(tenant_id,"
          "operation_uuid) VALUES('tenant-a','%q');"
          "INSERT INTO fact_graph_provisioning(op_uuid,tenant_id,graph_id,"
          "store_uuid,stage_basename,expected_lifecycle_generation,"
          "expected_reconciliation_generation,phase,attempt,created_at,"
          "updated_at) VALUES('%q','tenant-a','alpha','%q',"
          "'provision-%q.sqlite',10,12,'active',0,unixepoch(),unixepoch()),"
          "('%q','tenant-a','zeta','%q','provision-%q.sqlite',20,22,"
          "'active',0,unixepoch(),unixepoch());"
          "INSERT INTO fact_tenant_restore_replacements("
          "restore_operation_uuid,tenant_id,graph_id,replacement_uuid,"
          "old_provisioning_uuid,store_uuid,tenant_lifecycle_generation,"
          "tenant_reconciliation_generation,graph_lifecycle_generation,"
          "graph_reconciliation_generation,journal_revision,"
          "companion_basename,phase,created_at,updated_at,"
          "darwin_operation_evidence) VALUES"
          "('%q','tenant-a','alpha','%q','%q','%q',31,32,11,12,%lld,"
          "'provision-%q.sqlite','%q',unixepoch(),unixepoch(),%s),"
          "('%q','tenant-a','zeta','%q','%q','%q',31,32,21,22,%lld,"
          "'provision-%q.sqlite','%q',unixepoch(),unixepoch(),%s);",
          OP_A, (long long) journal.revision, manifest_literal, blob_literal,
          OP_A,
          OLD_PROVISION, PUBLISHED_STORE_ALPHA, OLD_PROVISION,
          PUBLISHED_OLD_ZETA, PUBLISHED_STORE_ZETA, PUBLISHED_OLD_ZETA,
          OP_A, PUBLISHED_NEW_ALPHA, OLD_PROVISION, PUBLISHED_STORE_ALPHA,
          (long long) journal.revision, PUBLISHED_NEW_ALPHA, alpha_phase,
          alpha_literal,
          OP_A, PUBLISHED_NEW_ZETA, PUBLISHED_OLD_ZETA, PUBLISHED_STORE_ZETA,
          (long long) journal.revision, PUBLISHED_NEW_ZETA, zeta_phase,
          zeta_literal);
  exec_unguarded (db, plant);
  sqlite3_free (plant);
  g_assert_cmpint (wyl_policy_store_offline_restore_load (store, OP_A,
      out_record), ==, WYRELOG_E_OK);
  *out_store = store;
}

static void
assert_tenant_rows (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *record, const gchar *alpha_phase,
    GBytes *alpha_evidence, const gchar *zeta_phase, GBytes *zeta_evidence)
{
  g_autoptr (GPtrArray) rows = NULL;
  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_rows_load
        (store, record, &rows), ==, WYRELOG_E_OK);
  g_assert_cmpuint (rows->len, ==, 2);
  for (guint i = 0; i < rows->len; i++) {
    const WylPolicyTenantRestoreReplacementRow *row =
        g_ptr_array_index (rows, i);
    GBytes *evidence = i == 0 ? alpha_evidence : zeta_evidence;
    g_assert_cmpstr (row->graph_id, ==, i == 0 ? "alpha" : "zeta");
    g_assert_cmpstr (row->phase, ==, i == 0 ? alpha_phase : zeta_phase);
    if (evidence == NULL)
      g_assert_null (row->darwin_operation_evidence);
    else {
      g_assert_nonnull (row->darwin_operation_evidence);
      g_assert_true (g_bytes_equal (row->darwin_operation_evidence,
          evidence));
    }
  }
}

static void
assert_tenant_journal_unchanged (wyl_policy_store_t *store,
    const WylPolicyOfflineRestoreRecord *record)
{
  WylPolicyOfflineRestoreRecord *now = NULL;
  g_assert_cmpint (wyl_policy_store_offline_restore_load (store, OP_A,
      &now), ==, WYRELOG_E_OK);
  g_assert_cmpuint (now->revision, ==, record->revision);
  g_assert_true (g_bytes_equal (now->journal_blob, record->journal_blob));
  wyl_policy_offline_restore_record_free (now);
}

static void
tenant_evidence_set (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  reserved_tenant_fixture ("reserved", NULL, "reserved", NULL, &store,
      &record);
  g_autoptr (GBytes) alpha = tenant_evidence (0xa1, 56);
  g_autoptr (GBytes) zeta = tenant_evidence (0x2e, 56);
  assert_tenant_rows (store, record, "reserved", NULL, "reserved", NULL);
  WylPolicyOfflineRestoreStoreResult result = 0;
  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_set_darwin_evidence
        (store, record, "alpha", alpha, &result), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED);
  assert_tenant_rows (store, record, "reserved", alpha, "reserved", NULL);
  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_set_darwin_evidence
        (store, record, "zeta", zeta, &result), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED);
  assert_tenant_rows (store, record, "reserved", alpha, "reserved", zeta);
  /* The phase view its fact callers read is unchanged. */
  g_autoptr (GPtrArray) phases = NULL;
  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_phases_load
        (store, record, &phases), ==, WYRELOG_E_OK);
  g_assert_cmpuint (phases->len, ==, 2);
  g_assert_cmpstr (g_ptr_array_index (phases, 0), ==, "reserved");
  g_assert_cmpstr (g_ptr_array_index (phases, 1), ==, "reserved");
  assert_tenant_journal_unchanged (store, record);
  /* The written rows still pass every open. */
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  wyl_policy_offline_restore_record_free (record);
}

static void
tenant_evidence_replay (void)
{
  g_autoptr (GBytes) alpha = tenant_evidence (0xa1, 56);
  g_autoptr (GBytes) zeta = tenant_evidence (0x2e, 56);
  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  reserved_tenant_fixture ("reserved", alpha, "companion_synced", zeta,
      &store, &record);
  WylPolicyOfflineRestoreStoreResult result = 0;
  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_set_darwin_evidence
        (store, record, "alpha", alpha, &result), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==,
      WYL_POLICY_OFFLINE_RESTORE_STORE_UNCHANGED_REPLAY);
  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_set_darwin_evidence
        (store, record, "zeta", zeta, &result), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==,
      WYL_POLICY_OFFLINE_RESTORE_STORE_UNCHANGED_REPLAY);
  assert_tenant_rows (store, record, "reserved", alpha, "companion_synced",
      zeta);
  assert_tenant_journal_unchanged (store, record);
  wyl_policy_offline_restore_record_free (record);
}

static void
tenant_evidence_conflict (void)
{
  g_autoptr (GBytes) alpha = tenant_evidence (0xa1, 56);
  g_autoptr (GBytes) other = tenant_evidence (0x5c, 56);
  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  reserved_tenant_fixture ("reserved", alpha, "companion_synced", NULL,
      &store, &record);
  WylPolicyOfflineRestoreStoreResult result = 0;
  /* Other bytes on an evidenced row, and any bytes on a synced row that
   * advanced without evidence. */
  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_set_darwin_evidence
        (store, record, "alpha", other, &result), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT);
  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_set_darwin_evidence
        (store, record, "zeta", other, &result), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT);
  assert_tenant_rows (store, record, "reserved", alpha, "companion_synced",
      NULL);
  assert_tenant_journal_unchanged (store, record);
  wyl_policy_offline_restore_record_free (record);
}

static void
tenant_evidence_invalid (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  reserved_tenant_fixture ("reserved", NULL, "reserved", NULL, &store,
      &record);
  g_autoptr (GBytes) alpha = tenant_evidence (0xa1, 56);
  g_autoptr (GBytes) short_evidence = tenant_evidence (0xa1, 55);
  g_autoptr (GBytes) long_evidence = tenant_evidence (0xa1, 57);
  WylPolicyOfflineRestoreRecord graph_scope = *record;
  graph_scope.scope = WYL_POLICY_OFFLINE_RESTORE_SCOPE_GRAPH;
  graph_scope.selected_graph_id = (gchar *) "alpha";
  WylPolicyOfflineRestoreStoreResult result = 0;
  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_set_darwin_evidence
        (NULL, record, "alpha", alpha, &result), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_set_darwin_evidence
        (store, NULL, "alpha", alpha, &result), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_set_darwin_evidence
        (store, &graph_scope, "alpha", alpha, &result), ==,
      WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_set_darwin_evidence
        (store, record, NULL, alpha, &result), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_set_darwin_evidence
        (store, record, "alpha", NULL, &result), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_set_darwin_evidence
        (store, record, "alpha", short_evidence, &result), ==,
      WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_set_darwin_evidence
        (store, record, "alpha", long_evidence, &result), ==,
      WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_set_darwin_evidence
        (store, record, "alpha", alpha, NULL), ==, WYRELOG_E_INVALID);
  g_autoptr (GPtrArray) rows = NULL;
  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_rows_load
        (store, &graph_scope, &rows), ==, WYRELOG_E_INVALID);
  g_assert_null (rows);
  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_rows_load
        (store, record, NULL), ==, WYRELOG_E_INVALID);
  /* A graph outside the journal is not this restore's to write. */
  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_set_darwin_evidence
        (store, record, "omega", alpha, &result), ==, WYRELOG_E_POLICY);
  assert_tenant_rows (store, record, "reserved", NULL, "reserved", NULL);
  assert_tenant_journal_unchanged (store, record);
  wyl_policy_offline_restore_record_free (record);
}

static void
tenant_evidence_stale_not_found (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  reserved_tenant_fixture ("reserved", NULL, "reserved", NULL, &store,
      &record);
  g_autoptr (GBytes) alpha = tenant_evidence (0xa1, 56);
  WylPolicyOfflineRestoreRecord stale = *record;
  stale.revision++;
  WylPolicyOfflineRestoreRecord absent = *record;
  absent.operation_uuid = (gchar *) OP_B;
  WylPolicyOfflineRestoreStoreResult result = 0;
  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_set_darwin_evidence
        (store, &stale, "alpha", alpha, &result), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_POLICY_OFFLINE_RESTORE_STORE_STALE);
  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_set_darwin_evidence
        (store, &absent, "alpha", alpha, &result), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_POLICY_OFFLINE_RESTORE_STORE_NOT_FOUND);
  /* The row load refuses a stale journal as the phase load does. */
  g_autoptr (GPtrArray) rows = NULL;
  g_autoptr (GPtrArray) phases = NULL;
  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_rows_load
        (store, &stale, &rows), ==, WYRELOG_E_BUSY);
  g_assert_null (rows);
  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_phases_load
        (store, &stale, &phases), ==, WYRELOG_E_BUSY);
  assert_tenant_rows (store, record, "reserved", NULL, "reserved", NULL);
  assert_tenant_journal_unchanged (store, record);
  wyl_policy_offline_restore_record_free (record);
}

static gint
tenant_evidence_rows_written (wyl_policy_store_t *store)
{
  sqlite3_stmt *stmt = NULL;
  g_assert_cmpint (sqlite3_prepare_v2 (wyl_policy_store_get_db (store),
      "SELECT count(*) FROM fact_tenant_restore_replacements WHERE "
      "darwin_operation_evidence IS NOT NULL OR phase!=(CASE graph_id "
      "WHEN 'alpha' THEN 'reserved' ELSE 'companion_synced' END);", -1,
      &stmt, NULL), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_step (stmt), ==, SQLITE_ROW);
  gint count = sqlite3_column_int (stmt, 0);
  sqlite3_finalize (stmt);
  return count;
}

/* Replace the stored journal with a changed copy, bypassing its guards, and
 * return the record now stored. */
static WylPolicyOfflineRestoreRecord *
replant_tenant_journal (wyl_policy_store_t *store,
    WylPolicyOfflineRestoreRecord *record,
    void (*change) (WylFactOfflineRestoreJournal *journal))
{
  g_auto (WylFactOfflineRestoreJournal) journal = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_decode
        (record->journal_blob, &journal), ==, WYRELOG_E_OK);
  change (&journal);
  g_autoptr (GBytes) blob = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&journal,
      &blob), ==, WYRELOG_E_OK);
  g_autofree gchar *literal = sql_blob_literal (blob);
  gchar *sql = sqlite3_mprintf ("UPDATE fact_offline_restore_journals SET "
          "revision=%lld,journal_blob=%s WHERE operation_uuid='%q';",
          (long long) journal.revision, literal, OP_A);
  exec_unguarded (wyl_policy_store_get_db (store), sql);
  sqlite3_free (sql);
  wyl_policy_offline_restore_record_free (record);
  WylPolicyOfflineRestoreRecord *now = NULL;
  g_assert_cmpint (wyl_policy_store_offline_restore_load (store, OP_A,
      &now), ==, WYRELOG_E_OK);
  return now;
}

static void
journal_selected (WylFactOfflineRestoreJournal *journal)
{
  g_assert_cmpint (wyl_fact_offline_restore_journal_mark_tenant_replacements_selected
        (journal), ==, WYRELOG_E_OK);
  g_assert_cmpuint (journal->version, ==,
      WYL_FACT_OFFLINE_RESTORE_JOURNAL_TENANT_SELECTED_VERSION);
}

/* The setter runs only at the exact post-PUBLISH v6 COMMIT journal and under
 * the canonical write-once guard; anything else is POLICY and writes
 * nothing.  (A v6 journal with policy published or a graph short of
 * PUBLISHED_DURABLE cannot be encoded, so it cannot be planted.) */
static void
tenant_evidence_policy (void)
{
  g_autoptr (GBytes) alpha = tenant_evidence (0xa1, 56);
  WylPolicyOfflineRestoreStoreResult result = 0;
  {
    g_autoptr (wyl_policy_store_t) store = NULL;
    WylPolicyOfflineRestoreRecord *record = NULL;
    reserved_tenant_fixture ("reserved", NULL, "companion_synced", NULL,
        &store, &record);
    record = replant_tenant_journal (store, record, journal_selected);
    g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_set_darwin_evidence
          (store, record, "alpha", alpha, &result), ==, WYRELOG_E_POLICY);
    g_assert_cmpint (tenant_evidence_rows_written (store), ==, 0);
    wyl_policy_offline_restore_record_free (record);
  }

  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  reserved_tenant_fixture ("reserved", NULL, "companion_synced", NULL,
      &store, &record);
  sqlite3 *db = wyl_policy_store_get_db (store);
  g_autofree gchar *guard = schema_object_sql (db,
          "fact_tenant_restore_replacement_update_guard");
  g_autofree gchar *restore_guard = g_strconcat
        ("DROP TRIGGER fact_tenant_restore_replacement_update_guard;", guard,
          ";", NULL);
  /* The immutable predecessor, and a guard that would admit any write. */
  const gchar *swapped[] = {
    TENANT_IMMUTABLE_UPDATE_GUARD_SQL,
    "CREATE TRIGGER fact_tenant_restore_replacement_update_guard "
    "BEFORE UPDATE ON fact_tenant_restore_replacements WHEN 0 BEGIN "
    "SELECT RAISE(ABORT,'tenant restore replacement is immutable'); END;",
  };
  for (guint i = 0; i < G_N_ELEMENTS (swapped); i++) {
    g_autofree gchar *swap = g_strconcat
          ("DROP TRIGGER fact_tenant_restore_replacement_update_guard;",
            swapped[i], NULL);
    g_assert_cmpint (sqlite3_exec (db, swap, NULL, NULL, NULL), ==,
        SQLITE_OK);
    g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_set_darwin_evidence
          (store, record, "alpha", alpha, &result), ==, WYRELOG_E_POLICY);
    g_assert_cmpint (tenant_evidence_rows_written (store), ==, 0);
    g_assert_cmpint (sqlite3_exec (db, restore_guard, NULL, NULL, NULL), ==,
        SQLITE_OK);
  }
  assert_tenant_rows (store, record, "reserved", NULL, "companion_synced",
      NULL);
  wyl_policy_offline_restore_record_free (record);
}

typedef struct
{
  GBytes *canonical_journal;
  guint selected_index;
  const gchar *alpha_phase;
  GBytes *alpha_evidence;
  const gchar *zeta_phase;
  GBytes *zeta_evidence;
  guint calls;
} CompanionRowsProbe;

static void
assert_companion_row (const GPtrArray *rows, guint index,
    const gchar *graph_id, const gchar *phase, GBytes *evidence)
{
  const WylPolicyTenantRestoreReplacementRow *row =
      g_ptr_array_index ((GPtrArray *) rows, index);
  g_assert_cmpstr (row->graph_id, ==, graph_id);
  g_assert_cmpstr (row->phase, ==, phase);
  if (evidence == NULL)
    g_assert_null (row->darwin_operation_evidence);
  else {
    g_assert_nonnull (row->darwin_operation_evidence);
    g_assert_true (g_bytes_equal (row->darwin_operation_evidence, evidence));
  }
}

/* The companion effect sees the store's rows, evidence included, in journal
 * graph order inside the companion transaction. */
static wyrelog_error_t
companion_rows_probe (GBytes *canonical_journal, const GPtrArray *rows,
    guint selected_index, gpointer user_data)
{
  CompanionRowsProbe *probe = user_data;
  probe->calls++;
  g_assert_true (g_bytes_equal (canonical_journal, probe->canonical_journal));
  g_assert_cmpuint (selected_index, ==, probe->selected_index);
  g_assert_nonnull (rows);
  g_assert_cmpuint (rows->len, ==, 2);
  assert_companion_row (rows, 0, "alpha", probe->alpha_phase,
      probe->alpha_evidence);
  assert_companion_row (rows, 1, "zeta", probe->zeta_phase,
      probe->zeta_evidence);
  return WYRELOG_E_OK;
}

/* Two companion steps.  The first syncs alpha while only alpha carries
 * evidence; the second syncs zeta once it has its own, while the already
 * synced alpha still carries its bytes. */
static void
tenant_evidence_companion_rows (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  reserved_tenant_fixture ("reserved", NULL, "reserved", NULL, &store,
      &record);
  g_autoptr (GBytes) alpha = tenant_evidence (0xa1, 56);
  g_autoptr (GBytes) zeta = tenant_evidence (0x2e, 56);
  WylPolicyOfflineRestoreStoreResult result = 0;
  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_set_darwin_evidence
        (store, record, "alpha", alpha, &result), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED);
  CompanionRowsProbe probe = {
    .canonical_journal = record->journal_blob,
    .selected_index = 0,
    .alpha_phase = "reserved", .alpha_evidence = alpha,
    .zeta_phase = "reserved", .zeta_evidence = NULL,
  };
  g_assert_cmpint (wyl_policy_store_tenant_restore_companion_sync_with_effect
        (store, record, "alpha", companion_rows_probe, &probe, &result), ==,
      WYRELOG_E_OK);
  g_assert_cmpuint (probe.calls, ==, 1);
  g_assert_cmpint (result, ==, WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED);
  /* The phase change carries the evidence forward unchanged. */
  assert_tenant_rows (store, record, "companion_synced", alpha, "reserved",
      NULL);

  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_set_darwin_evidence
        (store, record, "zeta", zeta, &result), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED);
  probe = (CompanionRowsProbe) {
    .canonical_journal = record->journal_blob,
    .selected_index = 1,
    .alpha_phase = "companion_synced", .alpha_evidence = alpha,
    .zeta_phase = "reserved", .zeta_evidence = zeta,
  };
  g_assert_cmpint (wyl_policy_store_tenant_restore_companion_sync_with_effect
        (store, record, "zeta", companion_rows_probe, &probe, &result), ==,
      WYRELOG_E_OK);
  g_assert_cmpuint (probe.calls, ==, 1);
  g_assert_cmpint (result, ==, WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED);
  assert_tenant_rows (store, record, "companion_synced", alpha,
      "companion_synced", zeta);
  g_autoptr (GPtrArray) phases = NULL;
  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_phases_load
        (store, record, &phases), ==, WYRELOG_E_OK);
  g_assert_cmpuint (phases->len, ==, 2);
  g_assert_cmpstr (g_ptr_array_index (phases, 0), ==, "companion_synced");
  g_assert_cmpstr (g_ptr_array_index (phases, 1), ==, "companion_synced");
  assert_tenant_journal_unchanged (store, record);
  wyl_policy_offline_restore_record_free (record);
}

/* The provisioning row selection wrote for one replacement: its phase and
 * evidence, or NULL phase when there is none. */
static void
selected_provisioning (wyl_policy_store_t *store, const gchar *op_uuid,
    gchar **out_phase, GBytes **out_evidence)
{
  sqlite3_stmt *stmt = NULL;
  *out_phase = NULL;
  *out_evidence = NULL;
  g_assert_cmpint (sqlite3_prepare_v2 (wyl_policy_store_get_db (store),
      "SELECT phase,darwin_operation_evidence FROM fact_graph_provisioning "
      "WHERE op_uuid=?1;", -1, &stmt, NULL), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_bind_text (stmt, 1, op_uuid, -1, SQLITE_STATIC),
      ==, SQLITE_OK);
  if (sqlite3_step (stmt) == SQLITE_ROW) {
    *out_phase = g_strdup ((const gchar *) sqlite3_column_text (stmt, 0));
    if (sqlite3_column_type (stmt, 1) == SQLITE_BLOB)
      *out_evidence = g_bytes_new (sqlite3_column_blob (stmt, 1),
              sqlite3_column_bytes (stmt, 1));
  }
  sqlite3_finalize (stmt);
}

static void
assert_selected_evidence (wyl_policy_store_t *store, const gchar *op_uuid,
    GBytes *expected)
{
  g_autofree gchar *phase = NULL;
  g_autoptr (GBytes) evidence = NULL;
  selected_provisioning (store, op_uuid, &phase, &evidence);
  g_assert_cmpstr (phase, ==, "restore_selected");
  if (expected == NULL)
    g_assert_null (evidence);
  else {
    g_assert_nonnull (evidence);
    g_assert_true (g_bytes_equal (evidence, expected));
  }
}

typedef struct
{
  GBytes *canonical_journal;
  GBytes *alpha_evidence;
  GBytes *zeta_evidence;
  guint calls;
} SelectRowsProbe;

static void
assert_probe_row (const GPtrArray *rows, guint index, const gchar *graph_id,
    GBytes *evidence)
{
  const WylPolicyTenantRestoreReplacementRow *row =
      g_ptr_array_index ((GPtrArray *) rows, index);
  g_assert_cmpstr (row->graph_id, ==, graph_id);
  g_assert_cmpstr (row->phase, ==, "companion_synced");
  if (evidence == NULL)
    g_assert_null (row->darwin_operation_evidence);
  else {
    g_assert_nonnull (row->darwin_operation_evidence);
    g_assert_true (g_bytes_equal (row->darwin_operation_evidence, evidence));
  }
}

/* The select effect sees the store's companion_synced rows, evidence
 * included, in journal graph order inside the select transaction. */
static wyrelog_error_t
select_rows_probe (GBytes *canonical_journal, const GPtrArray *rows,
    gpointer user_data)
{
  SelectRowsProbe *probe = user_data;
  probe->calls++;
  g_assert_true (g_bytes_equal (canonical_journal, probe->canonical_journal));
  g_assert_nonnull (rows);
  g_assert_cmpuint (rows->len, ==, 2);
  assert_probe_row (rows, 0, "alpha", probe->alpha_evidence);
  assert_probe_row (rows, 1, "zeta", probe->zeta_evidence);
  return WYRELOG_E_OK;
}

/* Select both synced replacements of the planted v6 journal. */
static wyrelog_error_t
select_synced_fixture (GBytes *alpha, GBytes *zeta,
    wyl_policy_store_t **out_store, WylPolicyOfflineRestoreRecord **out_record,
    SelectRowsProbe *probe, WylPolicyOfflineRestoreStoreResult *out_result,
    WylPolicyOfflineRestoreRecord **out_committed)
{
  reserved_tenant_fixture ("companion_synced", alpha, "companion_synced",
      zeta, out_store, out_record);
  *probe = (SelectRowsProbe) {
    .canonical_journal = (*out_record)->journal_blob,
    .alpha_evidence = alpha,
    .zeta_evidence = zeta,
  };
  return wyl_policy_store_tenant_restore_select_with_effect (*out_store,
             *out_record, select_rows_probe, probe, out_result,
             out_committed);
}

static void
tenant_evidence_select_carries (void)
{
  g_autoptr (GBytes) alpha = tenant_evidence (0xa1, 56);
  g_autoptr (GBytes) zeta = tenant_evidence (0x2e, 56);
  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  WylPolicyOfflineRestoreRecord *committed = NULL;
  SelectRowsProbe probe;
  WylPolicyOfflineRestoreStoreResult result = 0;
  g_assert_cmpint (select_synced_fixture (alpha, zeta, &store, &record,
      &probe, &result, &committed), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED);
  g_assert_cmpuint (probe.calls, ==, 1);
  /* Each selected row carries its own replacement's bytes. */
  assert_selected_evidence (store, PUBLISHED_NEW_ALPHA, alpha);
  assert_selected_evidence (store, PUBLISHED_NEW_ZETA, zeta);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  WylPolicyOfflineRestoreRecord *begun = NULL;
  g_assert_cmpint (wyl_policy_store_tenant_restore_selected_finalize_step
        (store, committed, "alpha",
      WYL_POLICY_TENANT_RESTORE_SELECTED_FINALIZE_BEGIN, NULL, NULL,
      &result, &begun), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED);
  wyl_policy_offline_restore_record_free (begun);

  /* The provisioning identity trigger keeps the evidence across a raw
   * restore_selected -> active UPDATE and refuses any change to it.  This
   * probes the trigger only, not the promotion code. */
  sqlite3 *db = wyl_policy_store_get_db (store);
  g_autofree gchar *update_guard = schema_object_sql (db,
          "fact_graph_provisioning_update_guard");
  g_assert_cmpint (sqlite3_exec (db,
      "DROP TRIGGER fact_graph_provisioning_update_guard;"
      "UPDATE fact_graph_provisioning SET phase='active' WHERE op_uuid='"
      PUBLISHED_NEW_ALPHA "';", NULL, NULL, NULL), ==, SQLITE_OK);
  g_autofree gchar *phase = NULL;
  g_autoptr (GBytes) evidence = NULL;
  selected_provisioning (store, PUBLISHED_NEW_ALPHA, &phase, &evidence);
  g_assert_cmpstr (phase, ==, "active");
  g_assert_nonnull (evidence);
  g_assert_true (g_bytes_equal (evidence, alpha));
  g_assert_cmpint (sqlite3_exec (db,
      "UPDATE fact_graph_provisioning SET darwin_operation_evidence="
      "zeroblob(56) WHERE op_uuid='" PUBLISHED_NEW_ALPHA "';", NULL, NULL,
      NULL) & 0xff, ==, SQLITE_CONSTRAINT);
  g_assert_cmpstr (sqlite3_errmsg (db), ==,
      "immutable graph provisioning identity");
  g_assert_cmpint (sqlite3_exec (db,
      "UPDATE fact_graph_provisioning SET darwin_operation_evidence=NULL "
      "WHERE op_uuid='" PUBLISHED_NEW_ALPHA "';", NULL, NULL, NULL) & 0xff,
      ==, SQLITE_CONSTRAINT);
  g_assert_cmpstr (sqlite3_errmsg (db), ==,
      "immutable graph provisioning identity");
  g_assert_cmpint (sqlite3_exec (db, update_guard, NULL, NULL, NULL), ==,
      SQLITE_OK);
  wyl_policy_offline_restore_record_free (committed);
  wyl_policy_offline_restore_record_free (record);
}

/* A selected row whose bytes are not exactly its replacement's is refused
 * at open and by the next tenant step: other bytes, no bytes while the
 * replacement has some, and bytes while the replacement has none.  The last
 * is planted by clearing the replacement's evidence after selection, since a
 * macOS selection never carries an unevidenced row. */
static void
tenant_evidence_select_tamper (void)
{
  static const gchar *tampers[] = {
    ("UPDATE fact_graph_provisioning SET darwin_operation_evidence="
    "zeroblob(56) WHERE op_uuid='" PUBLISHED_NEW_ALPHA "';"),
    ("UPDATE fact_graph_provisioning SET darwin_operation_evidence=NULL "
    "WHERE op_uuid='" PUBLISHED_NEW_ALPHA "';"),
    ("UPDATE fact_tenant_restore_replacements SET "
    "darwin_operation_evidence=NULL WHERE graph_id='zeta';"),
  };
  g_autoptr (GBytes) alpha = tenant_evidence (0xa1, 56);
  g_autoptr (GBytes) zeta = tenant_evidence (0x2e, 56);
  for (guint i = 0; i < G_N_ELEMENTS (tampers); i++) {
    g_autoptr (wyl_policy_store_t) store = NULL;
    WylPolicyOfflineRestoreRecord *record = NULL;
    WylPolicyOfflineRestoreRecord *committed = NULL;
    SelectRowsProbe probe;
    WylPolicyOfflineRestoreStoreResult result = 0;
    g_assert_cmpint (select_synced_fixture (alpha, zeta, &store, &record,
        &probe, &result, &committed), ==, WYRELOG_E_OK);
    g_assert_cmpint (result, ==, WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED);
    exec_unguarded (wyl_policy_store_get_db (store), tampers[i]);
    g_assert_cmpint (wyl_policy_store_create_schema (store), ==,
        WYRELOG_E_POLICY);
    WylPolicyOfflineRestoreRecord *begun = NULL;
    g_assert_cmpint (wyl_policy_store_tenant_restore_selected_finalize_step
          (store, committed, "alpha",
        WYL_POLICY_TENANT_RESTORE_SELECTED_FINALIZE_BEGIN, NULL, NULL,
        &result, &begun), ==, WYRELOG_E_POLICY);
    g_assert_null (begun);
    wyl_policy_offline_restore_record_free (committed);
    wyl_policy_offline_restore_record_free (record);
  }
}

#ifdef __APPLE__
static gint
provisioning_count (wyl_policy_store_t *store, const gchar *phase)
{
  sqlite3_stmt *stmt = NULL;
  g_assert_cmpint (sqlite3_prepare_v2 (wyl_policy_store_get_db (store),
      "SELECT count(*) FROM fact_graph_provisioning WHERE phase=?1;", -1,
      &stmt, NULL), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_bind_text (stmt, 1, phase, -1, SQLITE_STATIC),
      ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_step (stmt), ==, SQLITE_ROW);
  gint count = sqlite3_column_int (stmt, 0);
  sqlite3_finalize (stmt);
  return count;
}
#endif

/* On macOS a selected ACTIVE row without evidence could never be opened, so
 * selection refuses before its effect and writes nothing; elsewhere the
 * evidence is optional and selection carries each row's evidence, NULL for a
 * row that has none. */
static void
tenant_evidence_select_unevidenced (void)
{
  g_autoptr (GBytes) alpha = tenant_evidence (0xa1, 56);
  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  WylPolicyOfflineRestoreRecord *committed = NULL;
  SelectRowsProbe probe;
  WylPolicyOfflineRestoreStoreResult result = 0;
  wyrelog_error_t rc = select_synced_fixture (alpha, NULL, &store, &record,
          &probe, &result, &committed);
#ifdef __APPLE__
  g_assert_cmpint (rc, ==, WYRELOG_E_POLICY);
  g_assert_cmpuint (probe.calls, ==, 0);
  g_assert_null (committed);
  assert_tenant_journal_unchanged (store, record);
  g_assert_cmpint (provisioning_count (store, "restore_selected"), ==, 0);
  g_assert_cmpint (provisioning_count (store, "active"), ==, 2);
  assert_tenant_rows (store, record, "companion_synced", alpha,
      "companion_synced", NULL);
#else
  g_assert_cmpint (rc, ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED);
  g_assert_cmpuint (probe.calls, ==, 1);
  assert_selected_evidence (store, PUBLISHED_NEW_ALPHA, alpha);
  assert_selected_evidence (store, PUBLISHED_NEW_ZETA, NULL);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
#endif
  wyl_policy_offline_restore_record_free (committed);
  wyl_policy_offline_restore_record_free (record);
}

static wyrelog_error_t
companion_count_probe (GBytes *canonical_journal, const GPtrArray *rows,
    guint selected_index, gpointer user_data)
{
  (void) canonical_journal;
  (void) rows;
  (void) selected_index;
  (*(guint *) user_data)++;
  return WYRELOG_E_OK;
}

/* On macOS a companion step, first run or replay, refuses a selected row
 * without evidence before its effect. */
static void
tenant_evidence_companion_unevidenced (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  reserved_tenant_fixture ("reserved", NULL, "companion_synced", NULL,
      &store, &record);
  guint calls = 0;
  WylPolicyOfflineRestoreStoreResult result = 0;
  wyrelog_error_t first;
  first = wyl_policy_store_tenant_restore_companion_sync_with_effect (store,
          record, "alpha", companion_count_probe, &calls, &result);
#ifdef __APPLE__
  g_assert_cmpint (first, ==, WYRELOG_E_POLICY);
#else
  g_assert_cmpint (first, ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED);
#endif
  wyrelog_error_t replay;
  replay = wyl_policy_store_tenant_restore_companion_sync_with_effect (store,
          record, "zeta", companion_count_probe, &calls, &result);
#ifdef __APPLE__
  g_assert_cmpint (replay, ==, WYRELOG_E_POLICY);
  g_assert_cmpuint (calls, ==, 0);
  assert_tenant_rows (store, record, "reserved", NULL, "companion_synced",
      NULL);
#else
  g_assert_cmpint (replay, ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==,
      WYL_POLICY_OFFLINE_RESTORE_STORE_UNCHANGED_REPLAY);
  g_assert_cmpuint (calls, ==, 2);
  assert_tenant_rows (store, record, "companion_synced", NULL,
      "companion_synced", NULL);
#endif
  assert_tenant_journal_unchanged (store, record);
  wyl_policy_offline_restore_record_free (record);
}

static void
exec_expect_tenant_immutable (sqlite3 *db, const gchar *sql)
{
  g_assert_cmpint (sqlite3_exec (db, sql, NULL, NULL, NULL) & 0xff, ==,
      SQLITE_CONSTRAINT);
  g_assert_cmpstr (sqlite3_errmsg (db), ==,
      "tenant restore replacement is immutable");
}

static void
tenant_evidence_trigger_write_once (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  reserved_tenant_fixture ("reserved", NULL, "companion_synced", NULL,
      &store, &record);
  sqlite3 *db = wyl_policy_store_get_db (store);
  /* Evidence may only arrive alone, on a reserved row that stays reserved. */
  exec_expect_tenant_immutable (db,
      "UPDATE fact_tenant_restore_replacements SET "
      "darwin_operation_evidence=zeroblob(56),phase='companion_synced' "
      "WHERE graph_id='alpha';");
  exec_expect_tenant_immutable (db,
      "UPDATE fact_tenant_restore_replacements SET "
      "darwin_operation_evidence=zeroblob(56),"
      "journal_revision=journal_revision+1 WHERE graph_id='alpha';");
  exec_expect_tenant_immutable (db,
      "UPDATE fact_tenant_restore_replacements SET "
      "darwin_operation_evidence=zeroblob(56),updated_at=updated_at-1 "
      "WHERE graph_id='alpha';");
  exec_expect_tenant_immutable (db,
      "UPDATE fact_tenant_restore_replacements SET phase=phase "
      "WHERE graph_id='alpha';");
  exec_expect_tenant_immutable (db,
      "UPDATE fact_tenant_restore_replacements SET "
      "darwin_operation_evidence=zeroblob(56) WHERE graph_id='zeta';");
  g_assert_cmpint (sqlite3_exec (db,
      "UPDATE fact_tenant_restore_replacements SET "
      "darwin_operation_evidence=zeroblob(56) WHERE graph_id='alpha';",
      NULL, NULL, NULL), ==, SQLITE_OK);
  /* Once written it never changes, not even back to NULL. */
  exec_expect_tenant_immutable (db,
      "UPDATE fact_tenant_restore_replacements SET "
      "darwin_operation_evidence=randomblob(56) WHERE graph_id='alpha';");
  exec_expect_tenant_immutable (db,
      "UPDATE fact_tenant_restore_replacements SET "
      "darwin_operation_evidence=NULL WHERE graph_id='alpha';");
  g_autoptr (GBytes) zero = tenant_evidence (0, 56);
  assert_tenant_rows (store, record, "reserved", zero, "companion_synced",
      NULL);
  wyl_policy_offline_restore_record_free (record);
}

static void
exec_expect_provisioning_refusal (sqlite3 *db, const gchar *op_uuid,
    const gchar *graph_id, const gchar *phase, const gchar *message)
{
  gchar *sql = sqlite3_mprintf
        ("INSERT INTO fact_graph_provisioning(op_uuid,tenant_id,graph_id,"
          "store_uuid,stage_basename,expected_lifecycle_generation,"
          "expected_reconciliation_generation,phase,attempt,created_at,"
          "updated_at,darwin_operation_evidence) VALUES('%q','tenant-a',"
          "'%q','%q','provision-%q.sqlite',11,12,'%q',0,unixepoch(),"
          "unixepoch(),zeroblob(56));", op_uuid, graph_id,
          PUBLISHED_STORE_ALPHA, op_uuid, phase);
  g_assert_cmpint (sqlite3_exec (db, sql, NULL, NULL, NULL) & 0xff, ==,
      SQLITE_CONSTRAINT);
  g_assert_cmpstr (sqlite3_errmsg (db), ==, message);
  sqlite3_free (sql);
}

static void
tenant_evidence_provisioning_insert_guard (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  reserved_tenant_fixture ("reserved", NULL, "reserved", NULL, &store,
      &record);
  sqlite3 *db = wyl_policy_store_get_db (store);
  /* Evidence on a restore_selected INSERT for a tenant replacement passes
   * the first statement; this v6 journal then fails the authority check. */
  exec_expect_provisioning_refusal (db, PUBLISHED_NEW_ALPHA, "alpha",
      "restore_selected", "provisioning authority mismatch");
  exec_expect_provisioning_refusal (db, PUBLISHED_FOREIGN, "alpha",
      "restore_selected", "Darwin provisioning evidence requires reservation");
  exec_expect_provisioning_refusal (db, PUBLISHED_NEW_ALPHA, "zeta",
      "restore_selected", "Darwin provisioning evidence requires reservation");
  exec_expect_provisioning_refusal (db, PUBLISHED_NEW_ALPHA, "alpha",
      "active", "Darwin provisioning evidence requires reservation");
  g_assert_cmpint (row_count (store, "fact_graph_provisioning"), ==, 2);
  wyl_policy_offline_restore_record_free (record);
}

static void
tenant_evidence_migration_rows (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  reserved_tenant_fixture ("reserved", NULL, "companion_synced", NULL,
      &store, &record);
  sqlite3 *db = wyl_policy_store_get_db (store);
  g_autofree gchar *table_sql = schema_object_sql (db,
          "fact_tenant_restore_replacements");
  g_autofree gchar *insert_sql = schema_object_sql (db,
          "fact_tenant_restore_replacement_insert_guard");
  g_autofree gchar *delete_sql = schema_object_sql (db,
          "fact_tenant_restore_replacement_delete_guard");
  g_autofree gchar *provisioning_sql = schema_object_sql (db,
          "fact_graph_provisioning_insert_guard");
  g_autofree gchar *predecessor = tenant_table_without_evidence (table_sql);
  /* The shipped provisioning insert guard admitted evidence only for a
   * graph replacement. */
  const gchar *arm = strstr (provisioning_sql,
          " UNION ALL SELECT 1 FROM fact_tenant_restore_replacements");
  g_assert_nonnull (arm);
  const gchar *arm_end = strstr (arm,
          ")) THEN RAISE(ABORT,'Darwin provisioning evidence");
  g_assert_nonnull (arm_end);
  g_autofree gchar *arm_head = g_strndup (provisioning_sql,
          arm - provisioning_sql);
  g_autofree gchar *provisioning_predecessor = g_strconcat (arm_head,
          arm_end, NULL);
  g_autofree gchar *rebuild = g_strconcat ("BEGIN IMMEDIATE;"
          "CREATE TEMP TABLE tenant_rows_keep AS SELECT "
          "restore_operation_uuid,tenant_id,graph_id,replacement_uuid,"
          "old_provisioning_uuid,store_uuid,tenant_lifecycle_generation,"
          "tenant_reconciliation_generation,graph_lifecycle_generation,"
          "graph_reconciliation_generation,journal_revision,"
          "companion_basename,phase,created_at,updated_at FROM "
          "fact_tenant_restore_replacements;"
          "DROP TRIGGER fact_graph_provisioning_insert_guard;"
          "DROP TRIGGER fact_tenant_restore_replacement_insert_guard;"
          "DROP TRIGGER fact_tenant_restore_replacement_update_guard;"
          "DROP TRIGGER fact_tenant_restore_replacement_delete_guard;"
          "DROP TABLE fact_tenant_restore_replacements;",
          predecessor,
          ";INSERT INTO fact_tenant_restore_replacements SELECT * FROM "
          "temp.tenant_rows_keep;DROP TABLE temp.tenant_rows_keep;",
          insert_sql, ";", TENANT_IMMUTABLE_UPDATE_GUARD_SQL, delete_sql,
          ";", provisioning_predecessor, ";COMMIT;", NULL);
  if (sqlite3_exec (db, rebuild, NULL, NULL, NULL) != SQLITE_OK)
    g_error ("pre-evidence rebuild: %s", sqlite3_errmsg (db));
  g_assert_cmpint (sqlite3_exec (db, "PRAGMA legacy_alter_table=OFF;", NULL,
      NULL, NULL), ==, SQLITE_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  g_autofree gchar *migrated = schema_object_sql (db,
          "fact_tenant_restore_replacements");
  g_assert_cmpstr (migrated, ==, table_sql);
  g_autofree gchar *provisioning_now = schema_object_sql (db,
          "fact_graph_provisioning_insert_guard");
  g_assert_cmpstr (provisioning_now, ==, provisioning_sql);
  assert_tenant_rows (store, record, "reserved", NULL, "companion_synced",
      NULL);
  g_autoptr (GBytes) alpha = tenant_evidence (0xa1, 56);
  WylPolicyOfflineRestoreStoreResult result = 0;
  g_assert_cmpint (wyl_policy_store_tenant_restore_replacement_set_darwin_evidence
        (store, record, "alpha", alpha, &result), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED);
  assert_tenant_rows (store, record, "reserved", alpha, "companion_synced",
      NULL);
  wyl_policy_offline_restore_record_free (record);
}

static gchar *
published_graph_authority (wyl_policy_store_t *store, const gchar *graph_id)
{
  sqlite3_stmt *stmt = NULL;
  g_assert_cmpint (sqlite3_prepare_v2 (wyl_policy_store_get_db (store),
      "SELECT lifecycle_state||'/'||lifecycle_generation||'/'||"
      "reconciliation_generation FROM fact_graphs WHERE "
      "tenant_id='tenant-a' AND graph_id=?1;", -1, &stmt, NULL), ==,
      SQLITE_OK);
  g_assert_cmpint (sqlite3_bind_text (stmt, 1, graph_id, -1,
      SQLITE_STATIC), ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_step (stmt), ==, SQLITE_ROW);
  gchar *value = g_strdup ((const gchar *) sqlite3_column_text (stmt, 0));
  sqlite3_finalize (stmt);
  return value;
}

typedef struct
{
  /* As PublishedTenantCase: legal steps on alpha, then a guarded tamper. */
  const gchar *steps;
  const gchar *tamper;
  wyrelog_error_t prove_rc;
  wyrelog_error_t force_rc;
  /* Each graph's "state/generation/reconciliation" after the force. */
  const gchar *alpha_after;
  const gchar *zeta_after;
  const gchar *alpha_history;
  const gchar *zeta_history;
  /* Run with the guards dropped after a refusal; the force must then
   * succeed. */
  const gchar *control;
} PublishedForceCase;

/* A force seals every graph still ACTIVE under its own replacement (alpha
 * D = 11, zeta D = 21), leaves DEGRADED and SEALED as they are, and leaves
 * alone a graph whose provisioning another operation now owns (#1594). */
static const PublishedForceCase force_unmoved = {
  .prove_rc = WYRELOG_E_OK, .force_rc = WYRELOG_E_OK,
  .alpha_after = "sealed/13/12", .zeta_after = "sealed/23/22",
  .alpha_history = "sealed", .zeta_history = "sealed",
};
static const PublishedForceCase force_degraded = {
  .steps = "d", .prove_rc = WYRELOG_E_OK, .force_rc = WYRELOG_E_OK,
  .alpha_after = "degraded/13/12", .zeta_after = "sealed/23/22",
  .alpha_history = "degraded", .zeta_history = "sealed",
};
static const PublishedForceCase force_sealed = {
  .steps = "s", .prove_rc = WYRELOG_E_OK, .force_rc = WYRELOG_E_OK,
  .alpha_after = "sealed/13/12", .zeta_after = "sealed/23/22",
  .alpha_history = "sealed", .zeta_history = "sealed",
};
/* The proof refuses a foreign ACTIVE op on alpha; the force does not seal
 * a graph that operation owns, and records it as it stands. */
static const PublishedForceCase force_foreign_provisioning = {
  .tamper = "UPDATE fact_graph_provisioning SET op_uuid='"
      PUBLISHED_FOREIGN "',stage_basename='provision-" PUBLISHED_FOREIGN
      ".sqlite' WHERE graph_id='alpha';",
  .prove_rc = WYRELOG_E_POLICY, .force_rc = WYRELOG_E_OK,
  .alpha_after = "active/12/12", .zeta_after = "sealed/23/22",
  .alpha_history = "active", .zeta_history = "sealed",
};
static const PublishedForceCase force_old_provisioning = {
  .tamper = "INSERT INTO tenants(tenant_id,sealed,lifecycle_state,"
      "lifecycle_generation,sealed_generation,reconciliation_generation,"
      "created_at,updated_at,owner_subject_id) VALUES('tenant-b',0,"
      "'active',1,0,1,unixepoch(),unixepoch(),'tenant-owner');"
      "INSERT INTO fact_graphs(tenant_id,graph_id,storage_uri,"
      "storage_path,schema_version,owner_scope,created_at,updated_at) "
      "VALUES('tenant-b','other','wyl-fact://other','other',1,'tenant-b',"
      "unixepoch(),unixepoch());"
      "INSERT INTO fact_graph_provisioning(op_uuid,tenant_id,graph_id,"
      "store_uuid,stage_basename,expected_lifecycle_generation,"
      "expected_reconciliation_generation,phase,attempt,created_at,"
      "updated_at) VALUES('" OLD_PROVISION "','tenant-b','other','"
      PUBLISHED_STORE_ALPHA "','provision-" OLD_PROVISION ".sqlite',1,0,"
      "'active',0,unixepoch(),unixepoch());",
  .prove_rc = WYRELOG_E_POLICY, .force_rc = WYRELOG_E_OK,
  .alpha_after = "sealed/13/12", .zeta_after = "sealed/23/22",
  .alpha_history = "sealed", .zeta_history = "sealed",
};
/* A later graph-scoped operation took alpha over and moved it on: its
 * ACTIVE op is swapped and its generation advanced.  alpha is not sealed;
 * zeta, still pinned to its replacement, is. */
static const PublishedForceCase force_interloped_graph = {
  .tamper = "UPDATE fact_graph_provisioning SET op_uuid='"
      PUBLISHED_FOREIGN "',stage_basename='provision-" PUBLISHED_FOREIGN
      ".sqlite',expected_lifecycle_generation=13 WHERE graph_id='alpha';"
      "UPDATE fact_graphs SET lifecycle_generation=14 "
      "WHERE graph_id='alpha';",
  .prove_rc = WYRELOG_E_POLICY, .force_rc = WYRELOG_E_OK,
  .alpha_after = "active/14/12", .zeta_after = "sealed/23/22",
  .alpha_history = "active", .zeta_history = "sealed",
};
/* A later tenant restore owns both graphs: neither is sealed. */
static const PublishedForceCase force_successor_style = {
  .tamper = "UPDATE fact_graph_provisioning SET op_uuid='"
      PUBLISHED_FOREIGN "',stage_basename='provision-" PUBLISHED_FOREIGN
      ".sqlite' WHERE graph_id='alpha';"
      "UPDATE fact_graph_provisioning SET op_uuid='" OP_F
      "',stage_basename='provision-" OP_F ".sqlite' WHERE graph_id='zeta';",
  .prove_rc = WYRELOG_E_POLICY, .force_rc = WYRELOG_E_OK,
  .alpha_after = "active/12/12", .zeta_after = "active/22/22",
  .alpha_history = "active", .zeta_history = "active",
};
/* The claim check runs before any other database check.  Both graphs are
 * already sealed so the force makes no graph UPDATE, and once the claim is
 * gone the same force succeeds. */
static const PublishedForceCase force_claim = {
  .steps = "s",
  .tamper = "UPDATE fact_graphs SET lifecycle_state='sealed',sealed=1,"
      "lifecycle_generation=23 WHERE graph_id='zeta';"
      "INSERT INTO fact_offline_restore_tenant_claims(tenant_id,"
      "operation_uuid) VALUES('tenant-a','" OP_A "');",
  .prove_rc = WYRELOG_E_POLICY, .force_rc = WYRELOG_E_POLICY,
  .control = "DELETE FROM fact_offline_restore_tenant_claims;",
};
/* alpha's state is outside (active,0), (sealed,1) and (degraded,0). */
static const PublishedForceCase force_graph_state = {
  .tamper = "UPDATE fact_graphs SET sealed=1 WHERE graph_id='alpha';",
  .prove_rc = WYRELOG_E_POLICY, .force_rc = WYRELOG_E_POLICY,
};
/* The total row count still matches, but zeta's row names another graph
 * of the tenant, so zeta has none. */
static const PublishedForceCase force_row_graph = {
  .tamper = "INSERT INTO fact_graphs(tenant_id,graph_id,storage_uri,"
      "storage_path,schema_version,owner_scope,sealed,lifecycle_state,"
      "store_uuid,format_version,path_encoding_version,"
      "lifecycle_generation,reconciliation_generation,"
      "materialization_state,created_at,updated_at) VALUES('tenant-a',"
      "'omega','wyl-fact://omega','omega',1,'tenant-a',0,'active',"
      "'018f22d0-7b6d-7a5b-8c31-1234567890a3',1,1,1,0,'materialized',"
      "unixepoch(),unixepoch());"
      "UPDATE fact_tenant_restore_replacements SET graph_id='omega' "
      "WHERE graph_id='zeta';",
  .prove_rc = WYRELOG_E_POLICY, .force_rc = WYRELOG_E_POLICY,
};
/* alpha's provisioning still belongs to its replacement but has left
 * 'active'.  Only SQL that drops the triggers reaches this state
 * (provisioning-phase-unreachable); the force fails closed and seals it. */
static const PublishedForceCase force_provisioning_phase = {
  .tamper = "UPDATE fact_graph_provisioning SET phase='published' "
      "WHERE graph_id='alpha';",
  .prove_rc = WYRELOG_E_POLICY, .force_rc = WYRELOG_E_OK,
  .alpha_after = "sealed/13/12", .zeta_after = "sealed/23/22",
  .alpha_history = "sealed", .zeta_history = "sealed",
};
static const PublishedForceCase force_missing_row = {
  .tamper = "DELETE FROM fact_tenant_restore_replacements WHERE "
      "graph_id='zeta';",
  .prove_rc = WYRELOG_E_POLICY, .force_rc = WYRELOG_E_POLICY,
};

#define FORCE_REQUEST "0ujtsYcgvSTl8PAuAdqWYSMnLOv"
static const WylPolicyTenantForceAudit force_audit = {
  .actor_subject_id = "force-admin", .request_id = FORCE_REQUEST,
};

/* The store's restore_force_clear audit rows: none, or with forced TRUE one
 * pending intention and one event under the same id for each graph, naming
 * the actor, the request and the operation (#1622). */
static void
assert_force_audits (wyl_policy_store_t *store, gboolean forced)
{
  const gint want = forced ? 2 : 0;
  g_assert_cmpint (row_count (store, "audit_intentions WHERE "
      "action='restore_force_clear'"), ==, want);
  g_assert_cmpint (row_count (store, "audit_events WHERE "
      "action='restore_force_clear'"), ==, want);
  if (!forced)
    return;
  const gchar *graphs[] = { "alpha", "zeta" };
  for (guint i = 0; i < G_N_ELEMENTS (graphs); i++) {
    g_autofree gchar *row = g_strdup_printf ("audit_intentions i JOIN "
            "audit_events e ON e.id=i.audit_id AND "
            "e.created_at_us=i.created_at_us AND e.subject_id=i.subject_id "
            "AND e.action=i.action AND e.resource_id=i.resource_id AND "
            "e.deny_reason=i.deny_reason AND e.deny_origin=i.deny_origin AND "
            "e.request_id=i.request_id AND e.decision=i.decision WHERE "
            "i.subject_id='force-admin' AND i.action='restore_force_clear' "
            "AND i.resource_id='tenant-a/%s' AND i.deny_reason='" OP_A
            "' AND i.deny_origin='forced' AND i.request_id='" FORCE_REQUEST
            "' AND i.decision=%d AND i.state='pending'", graphs[i],
            (int) WYL_DECISION_ALLOW);
    g_assert_cmpint (row_count (store, row), ==, 1);
  }
}

static void
assert_forced_receipt (wyl_policy_store_t *store)
{
  assert_force_audits (store, TRUE);
  g_assert_cmpint (row_count (store, "fact_offline_restore_receipts"), ==,
      1);
  g_assert_cmpint (row_count (store, "fact_offline_restore_receipts WHERE "
      "terminal_state='committed' AND terminal_proof='forced'"), ==, 1);
  WylPolicyOfflineRestoreReceipt *receipt = NULL;
  g_assert_cmpint (wyl_policy_store_offline_restore_receipt_lookup (store,
      OP_A, &receipt), ==, WYRELOG_E_OK);
  g_assert_true (receipt->terminal_proof_forced);
  g_assert_cmpstr (receipt->terminal_state, ==, "committed");
  wyl_policy_offline_restore_receipt_free (receipt);
  g_assert_cmpint (row_count (store, "fact_offline_restore_journals"), ==,
      0);
  g_assert_cmpint (row_count (store, "fact_tenant_restore_replacements"),
      ==, 0);
  g_assert_cmpint (row_count (store, "fact_offline_restore_terminal_guard"),
      ==, 0);
}

static void
tenant_published_force (gconstpointer data)
{
  const PublishedForceCase *test_case = data;
  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  published_tenant_fixture (&store, &record);
  published_tenant_steps (store, test_case->steps);
  if (test_case->tamper != NULL)
    exec_unguarded (wyl_policy_store_get_db (store), test_case->tamper);
  g_autofree gchar *alpha_before = published_graph_authority (store, "alpha");
  g_autofree gchar *zeta_before = published_graph_authority (store, "zeta");
  g_assert_cmpint (wyl_policy_store_tenant_restore_reacquire_v8_prove
        (store, record), ==, test_case->prove_rc);
  g_assert_cmpint (wyl_policy_store_tenant_restore_v8_force_terminalize
        (store, record, &force_audit), ==, test_case->force_rc);
  g_autofree gchar *alpha = published_graph_authority (store, "alpha");
  g_autofree gchar *zeta = published_graph_authority (store, "zeta");
  if (test_case->force_rc == WYRELOG_E_OK) {
    g_assert_cmpstr (alpha, ==, test_case->alpha_after);
    g_assert_cmpstr (zeta, ==, test_case->zeta_after);
    g_autofree gchar *alpha_history = published_history_state (store,
            "alpha");
    g_autofree gchar *zeta_history = published_history_state (store, "zeta");
    g_assert_cmpstr (alpha_history, ==, test_case->alpha_history);
    g_assert_cmpstr (zeta_history, ==, test_case->zeta_history);
    assert_forced_receipt (store);
  } else {
    g_assert_cmpstr (alpha, ==, alpha_before);
    g_assert_cmpstr (zeta, ==, zeta_before);
    g_assert_cmpint (row_count (store, "fact_offline_restore_receipts"), ==,
        0);
    g_assert_cmpint (row_count (store,
        "fact_offline_restore_terminal_history"), ==, 0);
    g_assert_cmpint (row_count (store, "fact_offline_restore_journals "
        "WHERE operation_uuid='" OP_A "'"), ==, 1);
    assert_force_audits (store, FALSE);
    if (test_case->control != NULL) {
      exec_unguarded (wyl_policy_store_get_db (store), test_case->control);
      g_assert_cmpint (wyl_policy_store_tenant_restore_v8_force_terminalize
            (store, record, &force_audit), ==, WYRELOG_E_OK);
      assert_forced_receipt (store);
    }
  }
  wyl_policy_offline_restore_record_free (record);
}

/* Any other unfinished restore of the tenant must finish first: here a
 * graph-scoped one, which the proof itself does not look for. */
static void
tenant_published_force_other_journal (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  published_tenant_fixture (&store, &record);
  g_auto (WylFactOfflineRestoreJournal) other = { 0 };
  init_graph_journal (&other, OP_B, "alpha");
  g_autoptr (GBytes) blob = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&other, &blob),
      ==, WYRELOG_E_OK);
  g_autofree gchar *blob_literal = sql_blob_literal (blob);
  g_autoptr (GBytes) manifest = g_bytes_new (other.manifest_sha256, 32);
  g_autofree gchar *manifest_literal = sql_blob_literal (manifest);
  gchar *plant = sqlite3_mprintf
        ("INSERT INTO fact_offline_restore_journals(operation_uuid,"
          "tenant_id,scope,selected_graph_id,revision,manifest_sha256,"
          "graph_count,journal_blob,created_at,updated_at) VALUES('%q',"
          "'tenant-a','graph','alpha',%lld,%s,1,%s,unixepoch(),"
          "unixepoch());", OP_B, (long long) other.revision,
          manifest_literal, blob_literal);
  exec_unguarded (wyl_policy_store_get_db (store), plant);
  sqlite3_free (plant);
  g_assert_cmpint (wyl_policy_store_tenant_restore_v8_force_terminalize
        (store, record, &force_audit), ==, WYRELOG_E_POLICY);
  g_autofree gchar *alpha = published_graph_authority (store, "alpha");
  g_assert_cmpstr (alpha, ==, "active/12/12");
  g_assert_cmpint (row_count (store, "fact_offline_restore_receipts"), ==, 0);
  g_assert_cmpint (row_count (store, "fact_offline_restore_journals"), ==, 2);
  assert_force_audits (store, FALSE);
  wyl_policy_offline_restore_record_free (record);
}

/* The caller's record must be current: a stale one is BUSY. */
static void
tenant_published_force_stale (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  published_tenant_fixture (&store, &record);
  record->revision++;
  g_assert_cmpint (wyl_policy_store_tenant_restore_v8_force_terminalize
        (store, record, &force_audit), ==, WYRELOG_E_BUSY);
  record->revision--;
  g_autofree gchar *alpha = published_graph_authority (store, "alpha");
  g_assert_cmpstr (alpha, ==, "active/12/12");
  g_assert_cmpint (row_count (store, "fact_offline_restore_receipts"), ==, 0);
  g_assert_cmpint (row_count (store, "fact_offline_restore_journals"), ==, 1);
  assert_force_audits (store, FALSE);
  wyl_policy_offline_restore_record_free (record);
}

/* Only a published (v8) tenant COMMIT may be forced.  A v6 reservation
 * whose claim is gone would pass every other check. */
static void
tenant_published_force_not_v8 (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  reserved_tenant_fixture ("reserved", NULL, "reserved", NULL, &store,
      &record);
  exec_unguarded (wyl_policy_store_get_db (store),
      "DELETE FROM fact_offline_restore_tenant_claims;");
  g_assert_cmpint (wyl_policy_store_tenant_restore_v8_force_terminalize
        (store, record, &force_audit), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (row_count (store, "fact_offline_restore_receipts"), ==, 0);
  g_assert_cmpint (row_count (store, "fact_offline_restore_journals"), ==, 1);
  g_assert_cmpint (row_count (store, "fact_graphs WHERE sealed=1"), ==, 2);
  assert_force_audits (store, FALSE);
  wyl_policy_offline_restore_record_free (record);
}

/* A forced restore has no journal left: a second force is NOT_FOUND and the
 * receipt stays forced. */
static void
tenant_published_force_replay (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  published_tenant_fixture (&store, &record);
  g_assert_cmpint (wyl_policy_store_tenant_restore_v8_force_terminalize
        (store, record, &force_audit), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_tenant_restore_v8_force_terminalize
        (store, record, &force_audit), ==, WYRELOG_E_NOT_FOUND);
  g_autofree gchar *alpha = published_graph_authority (store, "alpha");
  g_assert_cmpstr (alpha, ==, "sealed/13/12");
  assert_forced_receipt (store);
  wyl_policy_offline_restore_record_free (record);
}

/* A force must name who made it: without an actor or a canonical request id
 * it is INVALID and changes nothing (#1622). */
static void
tenant_published_force_audit_identity (void)
{
  static const WylPolicyTenantForceAudit invalid[] = {
    { .request_id = FORCE_REQUEST },
    { .actor_subject_id = "", .request_id = FORCE_REQUEST },
    { .actor_subject_id = "force-admin" },
    { .actor_subject_id = "force-admin", .request_id = "not-a-request" },
  };
  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  published_tenant_fixture (&store, &record);
  for (guint i = 0; i <= G_N_ELEMENTS (invalid); i++)
    g_assert_cmpint (wyl_policy_store_tenant_restore_v8_force_terminalize
          (store, record, i < G_N_ELEMENTS (invalid) ? &invalid[i] : NULL),
        ==, WYRELOG_E_INVALID);
  g_autofree gchar *alpha = published_graph_authority (store, "alpha");
  g_assert_cmpstr (alpha, ==, "active/12/12");
  g_assert_cmpint (row_count (store, "fact_offline_restore_receipts"), ==, 0);
  g_assert_cmpint (row_count (store, "fact_offline_restore_journals"), ==, 1);
  assert_force_audits (store, FALSE);
  wyl_policy_offline_restore_record_free (record);
}

/* The audit rows commit with the force or not at all: the second graph's
 * event refused leaves the restore at P with neither graph sealed and no
 * row of the first, and the retry then records both (#1622). */
static void
tenant_published_force_audit_rollback (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  published_tenant_fixture (&store, &record);
  sqlite3 *db = wyl_policy_store_get_db (store);
  g_assert_cmpint (sqlite3_exec (db, "CREATE TEMP TRIGGER refuse_force_audit "
      "BEFORE INSERT ON main.audit_events WHEN "
      "NEW.resource_id='tenant-a/zeta' BEGIN "
      "SELECT RAISE(ABORT,'audit refused'); END;", NULL, NULL, NULL), ==,
      SQLITE_OK);
  g_assert_cmpint (wyl_policy_store_tenant_restore_v8_force_terminalize
        (store, record, &force_audit), ==, WYRELOG_E_IO);
  assert_force_audits (store, FALSE);
  g_autofree gchar *alpha = published_graph_authority (store, "alpha");
  g_autofree gchar *zeta = published_graph_authority (store, "zeta");
  g_assert_cmpstr (alpha, ==, "active/12/12");
  g_assert_cmpstr (zeta, ==, "active/22/22");
  g_assert_cmpint (row_count (store, "fact_offline_restore_receipts"), ==, 0);
  g_assert_cmpint (row_count (store, "fact_offline_restore_terminal_history"),
      ==, 0);
  g_assert_cmpint (row_count (store, "fact_offline_restore_journals"), ==, 1);
  g_assert_cmpint (sqlite3_exec (db, "DROP TRIGGER temp.refuse_force_audit;",
      NULL, NULL, NULL), ==, SQLITE_OK);
  g_assert_cmpint (wyl_policy_store_tenant_restore_v8_force_terminalize
        (store, record, &force_audit), ==, WYRELOG_E_OK);
  assert_forced_receipt (store);
  wyl_policy_offline_restore_record_free (record);
}

/* The force's answer lost at its commit: the caller sees an error and the
 * store is terminal, and the reopened store holds the forced receipt with
 * its audit rows or neither, never one without the other (#1622).  A plain
 * file holds both, the commit being its last step; an encrypted store,
 * whose image is published only after a commit that answered, still has the
 * restore at P. */
static void
tenant_published_force_audit_commit_response_lost (gconstpointer data)
{
  const gboolean encrypted = GPOINTER_TO_INT (data);
  g_autoptr (GError) error = NULL;
  g_autofree gchar *directory =
      g_dir_make_tmp ("wyl-restore-force-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *store_path =
      g_build_filename (directory, "policy.store", NULL);
  g_autofree gchar *key_path = g_build_filename (directory, "policy.key", NULL);
  g_assert_true (write_policy_key (key_path));
  WylPolicyOfflineRestoreRecord *record = NULL;
  for (guint reopened = 0; reopened < 2; reopened++) {
    g_autoptr (wyl_policy_store_t) store = NULL;
    g_assert_cmpint (encrypted
        ? open_encrypted_store (store_path, key_path, &store)
        : wyl_policy_store_open (store_path, &store), ==, WYRELOG_E_OK);
    g_assert_cmpint (wyl_policy_store_create_schema (store), ==,
        WYRELOG_E_OK);
    if (reopened == 0) {
      published_tenant_plant (store, &record);
      wyl_policy_store_offline_restore_fail_once (store,
          WYL_POLICY_OFFLINE_RESTORE_FAIL_COMMIT_RESPONSE);
      g_assert_cmpint (wyl_policy_store_tenant_restore_v8_force_terminalize
            (store, record, &force_audit), ==, WYRELOG_E_IO);
      g_assert_cmpint (wyl_policy_store_terminal_result (store), ==,
          WYRELOG_E_IO);
    } else if (encrypted) {
      assert_force_audits (store, FALSE);
      g_assert_cmpint (row_count (store, "fact_offline_restore_receipts"),
          ==, 0);
    } else {
      assert_forced_receipt (store);
    }
  }
  wyl_policy_offline_restore_record_free (record);
  remove_test_directory (directory);
}

/* A replacement row whose phase moved off 'verified' makes the proof refuse
 * in this connection; the force copies the row into history as it stands.
 * The store must still open once the force has removed the row (#1594). */
static void
tenant_published_force_row_diverged (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *directory =
      g_dir_make_tmp ("wyl-restore-force-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *store_path =
      g_build_filename (directory, "policy.store", NULL);
  g_autofree gchar *key_path = g_build_filename (directory, "policy.key", NULL);
  g_assert_true (write_policy_key (key_path));
  g_autoptr (wyl_policy_store_t) store = NULL;
  g_assert_cmpint (open_encrypted_store (store_path, key_path, &store), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  WylPolicyOfflineRestoreRecord *record = NULL;
  published_tenant_plant (store, &record);
  exec_unguarded (wyl_policy_store_get_db (store),
      "UPDATE fact_tenant_restore_replacements SET phase='companion_synced' "
      "WHERE graph_id='alpha';");
  g_assert_cmpint (wyl_policy_store_tenant_restore_reacquire_v8_prove
        (store, record), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_policy_store_tenant_restore_v8_force_terminalize
        (store, record, &force_audit), ==, WYRELOG_E_OK);
  assert_forced_receipt (store);
  g_assert_cmpint (row_count (store, "fact_offline_restore_terminal_history "
      "WHERE graph_id='alpha' AND phase='companion_synced' AND "
      "terminal_lifecycle_state='sealed'"), ==, 1);
  g_clear_pointer (&store, wyl_policy_store_close);

  g_assert_cmpint (open_encrypted_store (store_path, key_path, &store), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  g_autofree gchar *alpha = published_graph_authority (store, "alpha");
  g_assert_cmpstr (alpha, ==, "sealed/13/12");
  assert_forced_receipt (store);
  g_clear_pointer (&store, wyl_policy_store_close);
  wyl_policy_offline_restore_record_free (record);
  remove_test_directory (directory);
}

/* Only SQL that drops the triggers can take a promoted replacement's
 * provisioning row off 'active' (#1619).  Before and after the force, every
 * guarded UPDATE to another phase aborts, with or without an attempt bump.
 * The table has no DELETE trigger, so a DELETE goes through; that is the
 * one gap.  A re-INSERT in any other phase then aborts. */
static void
tenant_published_force_provisioning_phase_unreachable (void)
{
  static const gchar *const phases[] = {
    "reserved", "staged", "published", "verified", "degraded",
    "restore_selected",
  };
  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  published_tenant_fixture (&store, &record);
  sqlite3 *db = wyl_policy_store_get_db (store);
  for (guint forced = 0; forced < 2; forced++) {
    if (forced == 1)
      g_assert_cmpint (wyl_policy_store_tenant_restore_v8_force_terminalize
            (store, record, &force_audit), ==, WYRELOG_E_OK);
    for (guint i = 0; i < G_N_ELEMENTS (phases); i++) {
      for (guint bump = 0; bump < 2; bump++) {
        gchar *sql = sqlite3_mprintf ("UPDATE fact_graph_provisioning SET "
                "phase='%q',attempt=attempt+%u,updated_at=unixepoch() "
                "WHERE op_uuid='%q';", phases[i], bump, PUBLISHED_NEW_ALPHA);
        g_assert_cmpint (sqlite3_exec (db, sql, NULL, NULL, NULL), ==,
            SQLITE_CONSTRAINT_TRIGGER);
        const gchar *message = "illegal provisioning phase transition";
        if (g_str_equal (phases[i], "restore_selected"))
          message = "restore selection is recovery owned";
        else if (bump == 1)
          message = "invalid provisioning retry attempt";
        g_assert_cmpstr (sqlite3_errmsg (db), ==, message);
        sqlite3_free (sql);
      }
    }
    g_assert_cmpint (row_count (store, "fact_graph_provisioning WHERE "
        "op_uuid='" PUBLISHED_NEW_ALPHA "' AND phase='active' AND "
        "attempt=0"), ==, 1);
  }
  g_autofree gchar *alpha = published_graph_authority (store, "alpha");
  g_assert_cmpstr (alpha, ==, "sealed/13/12");

  g_assert_cmpint (sqlite3_exec (db, "BEGIN IMMEDIATE;", NULL, NULL, NULL),
      ==, SQLITE_OK);
  g_assert_cmpint (sqlite3_exec (db, "DELETE FROM fact_graph_provisioning "
      "WHERE op_uuid='" PUBLISHED_NEW_ALPHA "';", NULL, NULL, NULL), ==,
      SQLITE_OK);
  g_assert_cmpint (sqlite3_changes (db), ==, 1);
  /* The last insert is 'restore_selected' at the sealed graph's own 13/12,
   * so only the missing companion_synced replacement refuses it. */
  for (guint i = 0; i <= G_N_ELEMENTS (phases); i++) {
    gboolean sealed = i == G_N_ELEMENTS (phases);
    gchar *sql = sqlite3_mprintf ("INSERT INTO fact_graph_provisioning("
            "op_uuid,tenant_id,graph_id,store_uuid,stage_basename,"
            "expected_lifecycle_generation,expected_reconciliation_generation,"
            "phase,attempt,created_at,updated_at) VALUES('%q','tenant-a',"
            "'alpha','%q','provision-%q.sqlite',%d,12,'%q',0,unixepoch(),"
            "unixepoch());", PUBLISHED_NEW_ALPHA, PUBLISHED_STORE_ALPHA,
            PUBLISHED_NEW_ALPHA, sealed ? 13 : 11,
            sealed ? "restore_selected" : phases[i]);
    g_assert_cmpint (sqlite3_exec (db, sql, NULL, NULL, NULL), ==,
        SQLITE_CONSTRAINT_TRIGGER);
    g_assert_cmpstr (sqlite3_errmsg (db), ==,
        "provisioning authority mismatch");
    sqlite3_free (sql);
  }
  g_assert_cmpint (row_count (store, "fact_graph_provisioning WHERE "
      "graph_id='alpha'"), ==, 0);
  g_assert_cmpint (sqlite3_exec (db, "ROLLBACK;", NULL, NULL, NULL), ==,
      SQLITE_OK);
  g_assert_cmpint (row_count (store, "fact_graph_provisioning WHERE "
      "op_uuid='" PUBLISHED_NEW_ALPHA "' AND phase='active'"), ==, 1);
  wyl_policy_offline_restore_record_free (record);
}

#define PUBLISHED_STORE_FOREIGN "018f22d0-7b6d-7a5b-8c31-1234567890a4"

/* Forces the published restore, re-seals the tenant when asked, then takes
 * a graph restore of alpha whose manifest names store_uuid up to its
 * replacement reservation.  Answers the reservation's rc and result. */
static wyrelog_error_t
forced_alpha_graph_restore_reserve (wyl_policy_store_t *store,
    const gchar *store_uuid, gboolean reseal,
    WylPolicyOfflineRestoreStoreResult *out_result)
{
  WylPolicyOfflineRestoreRecord *record = NULL;
  g_assert_cmpint (wyl_policy_store_offline_restore_load (store, OP_A,
      &record), ==, WYRELOG_E_OK);
  g_autofree gchar *digest = published_schema_digest (store, "alpha");
  g_assert_cmpint (wyl_policy_store_tenant_restore_v8_force_terminalize
        (store, record, &force_audit), ==, WYRELOG_E_OK);
  wyl_policy_offline_restore_record_free (record);
  gint64 tenant_generation = 33;
  if (reseal) {
    exec_unguarded (wyl_policy_store_get_db (store),
        "UPDATE tenants SET lifecycle_state='sealed',sealed=1,"
        "lifecycle_generation=35,sealed_generation=2 "
        "WHERE tenant_id='tenant-a';");
    tenant_generation = 35;
  }

  WylFactOfflineBackupManifest manifest = { 0 };
  g_assert_cmpint (wyl_fact_offline_backup_manifest_init
        (&manifest, "tenant-a", 7), ==, WYRELOG_E_OK);
  WylFactOfflineBackupArtifact alpha = {
    .graph_id = "alpha", .store_uuid = (gchar *) store_uuid,
    .format_version = 1, .path_encoding_version = 1,
    .schema_digest = digest, .logical_bytes = 10,
    .physical_bytes = 4096, .checksum = "sha256:alpha",
  };
  g_assert_cmpint (wyl_fact_offline_backup_manifest_add
        (&manifest, &alpha), ==, WYRELOG_E_OK);
  g_autoptr (GBytes) manifest_blob = NULL;
  g_assert_cmpint (wyl_fact_offline_backup_manifest_encode
        (&manifest, &manifest_blob), ==, WYRELOG_E_OK);
  wyl_fact_offline_backup_manifest_clear (&manifest);
  g_autoptr (GPtrArray) targets = g_ptr_array_new_with_free_func
        ((GDestroyNotify) wyl_fact_offline_restore_target_graph_free);
  WylFactOfflineRestoreTargetGraph *target = g_new0
        (WylFactOfflineRestoreTargetGraph, 1);
  target->graph_id = g_strdup ("alpha");
  target->lifecycle_generation = 13;
  target->reconciliation_generation = 12;
  target->expected_main_identity.domain = 1;
  target->expected_main_identity.object = 301;
  g_ptr_array_add (targets, target);
  g_auto (WylFactOfflineRestoreJournal) initial = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_init (&initial,
      manifest_blob, OP_B, WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH, "alpha",
      tenant_generation, 32, targets,
      WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT,
      WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED), ==, WYRELOG_E_OK);
  WylFactOfflineRestoreStoreResult result = 0;
  g_auto (WylFactOfflineRestoreJournal) current = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_create (store,
      &initial, &result, &current), ==, WYRELOG_E_OK);
  for (guint step = 0; step < 3; step++) {
    g_auto (WylFactOfflineRestoreJournal) desired = { 0 };
    clone_journal (&current, &desired);
    if (step == 0) {
      WylFactArtifactInventoryIdentity stage = { .domain = 1, .object = 401 };
      g_assert_cmpint (wyl_fact_offline_restore_journal_bind_staged_identity
            (&desired, "alpha", &stage), ==, WYRELOG_E_OK);
    } else if (step == 1) {
      g_assert_cmpint (wyl_fact_offline_restore_journal_mark_preflight
            (&desired, "alpha"), ==, WYRELOG_E_OK);
    } else {
      g_assert_cmpint (wyl_fact_offline_restore_journal_bind_provisioned_old
            (&desired, "alpha", PUBLISHED_NEW_ALPHA), ==, WYRELOG_E_OK);
    }
    g_auto (WylFactOfflineRestoreJournal) committed = { 0 };
    g_assert_cmpint (wyl_fact_offline_restore_journal_store_cas (store,
        current.revision, &desired, &result, &committed), ==, WYRELOG_E_OK);
    g_assert_cmpint (result, ==, WYL_FACT_OFFLINE_RESTORE_STORE_APPLIED);
    wyl_fact_offline_restore_journal_clear (&current);
    current = committed;
    memset (&committed, 0, sizeof committed);
  }
  g_assert_cmpuint (current.version, ==,
      WYL_FACT_OFFLINE_RESTORE_JOURNAL_HANDOFF_VERSION);
  g_autoptr (GBytes) blob = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_journal_encode (&current, &blob),
      ==, WYRELOG_E_OK);
  const WylPolicyGraphRestoreReplacementReservation reservation = {
    .operation_uuid = OP_B, .tenant_id = "tenant-a", .graph_id = "alpha",
    .old_provisioning_uuid = PUBLISHED_NEW_ALPHA,
    .store_uuid = store_uuid,
    .tenant_lifecycle_generation = tenant_generation,
    .tenant_reconciliation_generation = 32,
    .graph_lifecycle_generation = 13, .graph_reconciliation_generation = 12,
    .journal_revision = current.revision, .journal_blob = blob,
  };
  WylPolicyGraphRestoreReplacementRecord *row = NULL;
  wyrelog_error_t rc = wyl_policy_store_graph_restore_replacement_reserve
        (store, &reservation, out_result, &row);
  /* First reservations only: a replay would answer a row without APPLIED. */
  g_assert_true ((rc == WYRELOG_E_OK && *out_result ==
      WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED) == (row != NULL));
  wyl_policy_graph_restore_replacement_record_free (row);
  return rc;
}

/* SEALED is permanent; the way back for a forced graph is a new restore,
 * which admits only a sealed graph (#1594).  Once its tenant is sealed, a
 * graph restore reservation of a forced-sealed graph is admitted. */
static void
tenant_published_force_graph_restore (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  published_tenant_fixture (&store, &record);
  wyl_policy_offline_restore_record_free (record);
  WylPolicyOfflineRestoreStoreResult result =
      WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
  g_assert_cmpint (forced_alpha_graph_restore_reserve (store,
      PUBLISHED_STORE_ALPHA, TRUE, &result), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_POLICY_OFFLINE_RESTORE_STORE_APPLIED);
  g_assert_cmpint (row_count (store, "fact_graph_restore_replacements"), ==,
      1);
}

/* The forced graph keeps its store identity: a reservation that names
 * another store is STALE and writes no row (#1619). */
static void
tenant_published_force_graph_restore_store_uuid (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  published_tenant_fixture (&store, &record);
  wyl_policy_offline_restore_record_free (record);
  WylPolicyOfflineRestoreStoreResult result =
      WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
  g_assert_cmpint (forced_alpha_graph_restore_reserve (store,
      PUBLISHED_STORE_FOREIGN, TRUE, &result), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_POLICY_OFFLINE_RESTORE_STORE_STALE);
  g_assert_cmpint (row_count (store, "fact_graph_restore_replacements"), ==,
      0);
}

/* The force leaves the tenant ACTIVE.  Until it is sealed again, a
 * reservation for the forced graph is STALE and writes no row (#1619). */
static void
tenant_published_force_graph_restore_tenant_active (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  published_tenant_fixture (&store, &record);
  wyl_policy_offline_restore_record_free (record);
  WylPolicyOfflineRestoreStoreResult result =
      WYL_POLICY_OFFLINE_RESTORE_STORE_CONFLICT;
  g_assert_cmpint (forced_alpha_graph_restore_reserve (store,
      PUBLISHED_STORE_ALPHA, FALSE, &result), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_POLICY_OFFLINE_RESTORE_STORE_STALE);
  g_assert_cmpint (row_count (store, "tenants WHERE tenant_id='tenant-a' "
      "AND lifecycle_state='active' AND sealed=0 AND "
      "lifecycle_generation=33 AND reconciliation_generation=32"), ==, 1);
  g_assert_cmpint (row_count (store, "fact_graph_restore_replacements"), ==,
      0);
}

/* Every row the reconcile-to-sealed operation could touch, each column
 * rendered with its storage class, so a refusal can be shown to leave them
 * byte for byte. */
static gchar *
reconcile_sealed_rows (wyl_policy_store_t *store)
{
  static const gchar *const queries[] = {
    "SELECT * FROM tenants ORDER BY tenant_id;",
    "SELECT * FROM fact_graphs ORDER BY tenant_id,graph_id;",
    "SELECT * FROM fact_graph_provisioning ORDER BY op_uuid;",
    "SELECT * FROM fact_offline_restore_journals ORDER BY operation_uuid;",
    "SELECT * FROM fact_offline_restore_tenant_claims ORDER BY tenant_id;",
    "SELECT * FROM fact_offline_restore_graph_claims ORDER BY graph_id;",
  };
  sqlite3 *db = wyl_policy_store_get_db (store);
  GString *rows = g_string_new (NULL);
  for (guint q = 0; q < G_N_ELEMENTS (queries); q++) {
    sqlite3_stmt *stmt = NULL;
    g_assert_cmpint (sqlite3_prepare_v2 (db, queries[q], -1, &stmt, NULL),
        ==, SQLITE_OK);
    int step;
    while ((step = sqlite3_step (stmt)) == SQLITE_ROW) {
      for (int c = 0; c < sqlite3_column_count (stmt); c++) {
        const guint8 *bytes = sqlite3_column_blob (stmt, c);
        int length = sqlite3_column_bytes (stmt, c);
        g_string_append_printf (rows, "%d:", sqlite3_column_type (stmt, c));
        for (int i = 0; i < length; i++)
          g_string_append_printf (rows, "%02x", bytes[i]);
        g_string_append_c (rows, ',');
      }
      g_string_append_c (rows, '\n');
    }
    g_assert_cmpint (step, ==, SQLITE_DONE);
    sqlite3_finalize (stmt);
    g_string_append (rows, "--\n");
  }
  return g_string_free (rows, FALSE);
}

static void
reconcile_sealed_transition (wyl_policy_store_t *store,
    WylPolicyGraphLifecycleState from, WylPolicyGraphLifecycleState to,
    guint64 lifecycle, guint64 reconciliation)
{
  WylPolicyAuthorityMutationResult result =
      WYL_POLICY_AUTHORITY_MUTATION_STALE;
  g_assert_cmpint (wyl_policy_store_transition_graph_authority (store,
      "tenant-a", "alpha", from, to,
      to == WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED ?
      WYL_POLICY_GRAPH_ERROR_OPEN : WYL_POLICY_GRAPH_ERROR_NONE, lifecycle,
      reconciliation, &result), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_POLICY_AUTHORITY_MUTATION_APPLIED);
}

/* The published restore is forced, which leaves alpha SEALED 13/12 with
 * its promoted provisioning row active and no journal or claim; a direct
 * authority caller then degrades it to 14/12 (#1619). */
static void
reconcile_sealed_fixture (wyl_policy_store_t **out_store)
{
  WylPolicyOfflineRestoreRecord *record = NULL;
  published_tenant_fixture (out_store, &record);
  g_assert_cmpint (wyl_policy_store_tenant_restore_v8_force_terminalize
        (*out_store, record, &force_audit), ==, WYRELOG_E_OK);
  wyl_policy_offline_restore_record_free (record);
  reconcile_sealed_transition (*out_store, WYL_POLICY_GRAPH_LIFECYCLE_SEALED,
      WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED, 13, 12);
  g_autofree gchar *alpha = published_graph_authority (*out_store, "alpha");
  g_assert_cmpstr (alpha, ==, "degraded/14/12");
}

/* Answers the operation's rc and asserts that a refusal left every row. */
static wyrelog_error_t
reconcile_sealed_refused (wyl_policy_store_t *store, const gchar *graph_id,
    guint64 lifecycle, guint64 reconciliation,
    WylPolicyAuthorityMutationResult *out_result)
{
  g_autofree gchar *before = reconcile_sealed_rows (store);
  wyrelog_error_t rc = wyl_policy_store_reconcile_fact_graph_sealed (store,
          "tenant-a", graph_id, lifecycle, reconciliation, out_result);
  g_autofree gchar *after = reconcile_sealed_rows (store);
  g_assert_cmpstr (after, ==, before);
  return rc;
}

/* The read-only admission check answers as the operation would refuse,
 * and leaves every row as it was. */
static wyrelog_error_t
reconcile_sealed_admit (wyl_policy_store_t *store, const gchar *graph_id)
{
  g_autofree gchar *before = reconcile_sealed_rows (store);
  wyrelog_error_t rc = wyl_policy_store_reconcile_fact_graph_sealed_admit
        (store, "tenant-a", graph_id);
  g_autofree gchar *after = reconcile_sealed_rows (store);
  g_assert_cmpstr (after, ==, before);
  return rc;
}

/* One transaction takes DEGRADED through ACTIVE to SEALED: lifecycle +2,
 * reconciliation +1, error class cleared to none, provisioning untouched.
 * The same request again is an unchanged replay. */
static void
reconcile_sealed_applied (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  reconcile_sealed_fixture (&store);
  g_assert_cmpint (row_count (store, "fact_graphs WHERE graph_id='alpha' AND "
      "last_error_class='open'"), ==, 1);
  g_autofree gchar *zeta = published_graph_authority (store, "zeta");
  g_assert_cmpint (reconcile_sealed_admit (store, "alpha"), ==, WYRELOG_E_OK);
  WylPolicyAuthorityMutationResult result =
      WYL_POLICY_AUTHORITY_MUTATION_STALE;
  g_assert_cmpint (wyl_policy_store_reconcile_fact_graph_sealed (store,
      "tenant-a", "alpha", 14, 12, &result), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_POLICY_AUTHORITY_MUTATION_APPLIED);
  g_autofree gchar *alpha = published_graph_authority (store, "alpha");
  g_assert_cmpstr (alpha, ==, "sealed/16/13");
  g_assert_cmpint (row_count (store, "fact_graphs WHERE graph_id='alpha' AND "
      "sealed=1 AND last_error_class='none' AND store_uuid='"
      PUBLISHED_STORE_ALPHA "'"), ==, 1);
  g_autofree gchar *zeta_after = published_graph_authority (store, "zeta");
  g_assert_cmpstr (zeta_after, ==, zeta);
  g_assert_cmpint (row_count (store, "fact_graph_provisioning WHERE "
      "graph_id='alpha'"), ==, 1);
  g_assert_cmpint (row_count (store, "fact_graph_provisioning WHERE "
      "op_uuid='" PUBLISHED_NEW_ALPHA "' AND phase='active' AND "
      "attempt=0"), ==, 1);

  result = WYL_POLICY_AUTHORITY_MUTATION_STALE;
  g_assert_cmpint (reconcile_sealed_refused (store, "alpha", 14, 12,
      &result), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_POLICY_AUTHORITY_MUTATION_UNCHANGED_REPLAY);
}

/* Expected generations that are not the graph's own answer STALE. */
static void
reconcile_sealed_stale (void)
{
  static const guint64 generations[][2] = {
    { 13, 12 }, { 15, 12 }, { 14, 11 }, { 14, 13 },
  };
  g_autoptr (wyl_policy_store_t) store = NULL;
  reconcile_sealed_fixture (&store);
  for (guint i = 0; i < G_N_ELEMENTS (generations); i++) {
    WylPolicyAuthorityMutationResult result =
        WYL_POLICY_AUTHORITY_MUTATION_APPLIED;
    g_assert_cmpint (reconcile_sealed_refused (store, "alpha",
        generations[i][0], generations[i][1], &result), ==, WYRELOG_E_OK);
    g_assert_cmpint (result, ==, WYL_POLICY_AUTHORITY_MUTATION_STALE);
  }
  g_autofree gchar *alpha = published_graph_authority (store, "alpha");
  g_assert_cmpstr (alpha, ==, "degraded/14/12");
}

/* Only a DEGRADED graph is reconciled: SEALED and ACTIVE at their own
 * generations are illegal, and an unknown graph is NOT_FOUND. */
static void
reconcile_sealed_not_degraded (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  published_tenant_fixture (&store, &record);
  g_assert_cmpint (wyl_policy_store_tenant_restore_v8_force_terminalize
        (store, record, &force_audit), ==, WYRELOG_E_OK);
  wyl_policy_offline_restore_record_free (record);
  WylPolicyAuthorityMutationResult result =
      WYL_POLICY_AUTHORITY_MUTATION_APPLIED;
  g_assert_cmpint (reconcile_sealed_refused (store, "alpha", 13, 12,
      &result), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==,
      WYL_POLICY_AUTHORITY_MUTATION_ILLEGAL_TRANSITION);
  reconcile_sealed_transition (store, WYL_POLICY_GRAPH_LIFECYCLE_SEALED,
      WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE, 13, 12);
  result = WYL_POLICY_AUTHORITY_MUTATION_APPLIED;
  g_assert_cmpint (reconcile_sealed_refused (store, "alpha", 14, 12,
      &result), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==,
      WYL_POLICY_AUTHORITY_MUTATION_ILLEGAL_TRANSITION);
  result = WYL_POLICY_AUTHORITY_MUTATION_APPLIED;
  g_assert_cmpint (reconcile_sealed_refused (store, "omega", 14, 12,
      &result), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_POLICY_AUTHORITY_MUTATION_NOT_FOUND);
}

/* A published (v8) journal still pending for the tenant refuses CONFLICT:
 * a reconciliation count would feed the force and terminalize predicates. */
static void
reconcile_sealed_pending_journal (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  WylPolicyOfflineRestoreRecord *record = NULL;
  published_tenant_fixture (&store, &record);
  wyl_policy_offline_restore_record_free (record);
  reconcile_sealed_transition (store, WYL_POLICY_GRAPH_LIFECYCLE_ACTIVE,
      WYL_POLICY_GRAPH_LIFECYCLE_DEGRADED, 12, 12);
  g_assert_cmpint (row_count (store, "fact_offline_restore_journals"), ==, 1);
  g_assert_cmpint (row_count (store, "fact_offline_restore_tenant_claims"),
      ==, 0);
  g_assert_cmpint (row_count (store, "fact_offline_restore_graph_claims"),
      ==, 0);
  WylPolicyAuthorityMutationResult result =
      WYL_POLICY_AUTHORITY_MUTATION_APPLIED;
  g_assert_cmpint (reconcile_sealed_refused (store, "alpha", 13, 12,
      &result), ==, WYRELOG_E_CONFLICT);
  g_assert_cmpint (reconcile_sealed_admit (store, "alpha"), ==,
      WYRELOG_E_CONFLICT);
  g_autofree gchar *alpha = published_graph_authority (store, "alpha");
  g_assert_cmpstr (alpha, ==, "degraded/13/12");
}

/* A graph restore begun through the store on a sibling graph of the same
 * tenant (journal and graph claim) refuses CONFLICT.  A claim cannot outlive
 * its journal (foreign key), so the claim clauses are not tested alone. */
static void
reconcile_sealed_pending_claim (void)
{
  g_autoptr (wyl_policy_store_t) store = NULL;
  reconcile_sealed_fixture (&store);
  g_assert_cmpint (sqlite3_exec (wyl_policy_store_get_db (store),
      "INSERT INTO fact_graphs(tenant_id,graph_id,storage_uri,storage_path,"
      "schema_version,owner_scope,created_at,updated_at) VALUES"
      "('tenant-a','beta','file:///beta','/beta',1,'tenant-a',1,1);",
      NULL, NULL, NULL), ==, SQLITE_OK);
  g_autoptr (GBytes) manifest = manifest_bytes ("beta");
  g_autoptr (GPtrArray) targets = target_graphs ("beta");
  g_auto (WylFactOfflineRestoreJournal) initial = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_init (&initial, manifest,
      OP_B, WYL_FACT_OFFLINE_RESTORE_SCOPE_GRAPH, "beta", 31, 32, targets,
      WYL_FACT_OFFLINE_RESTORE_CONFIRMATION_EXPLICIT,
      WYL_FACT_OFFLINE_RESTORE_MANIFEST_AUTHENTICATED), ==, WYRELOG_E_OK);
  WylFactOfflineRestoreStoreResult created = 0;
  g_auto (WylFactOfflineRestoreJournal) current = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_journal_store_create (store,
      &initial, &created, &current), ==, WYRELOG_E_OK);
  g_assert_cmpint (created, ==, WYL_FACT_OFFLINE_RESTORE_STORE_APPLIED);
  g_assert_cmpint (row_count (store, "fact_offline_restore_journals"), ==, 1);
  g_assert_cmpint (row_count (store, "fact_offline_restore_graph_claims "
      "WHERE graph_id='beta'"), ==, 1);
  WylPolicyAuthorityMutationResult result =
      WYL_POLICY_AUTHORITY_MUTATION_APPLIED;
  g_assert_cmpint (reconcile_sealed_refused (store, "alpha", 14, 12,
      &result), ==, WYRELOG_E_CONFLICT);
  g_assert_cmpint (reconcile_sealed_admit (store, "alpha"), ==,
      WYRELOG_E_CONFLICT);

  g_autofree gchar *alpha = published_graph_authority (store, "alpha");
  g_assert_cmpstr (alpha, ==, "degraded/14/12");
}

/* A graph whose provisioning is not exactly one active row naming its
 * store is refused POLICY: a restore begin would still refuse it.  The
 * table is UNIQUE(tenant_id,graph_id), so a second row cannot be planted. */
static void
reconcile_sealed_provisioning (void)
{
  static const gchar *const tampers[] = {
    "UPDATE fact_graph_provisioning SET phase='degraded' "
    "WHERE op_uuid='" PUBLISHED_NEW_ALPHA "';",
    "UPDATE fact_graph_provisioning SET phase='verified' "
    "WHERE op_uuid='" PUBLISHED_NEW_ALPHA "';",
    "UPDATE fact_graph_provisioning SET store_uuid='"
    PUBLISHED_STORE_ZETA "' WHERE op_uuid='" PUBLISHED_NEW_ALPHA "';",
    "DELETE FROM fact_graph_provisioning WHERE op_uuid='"
    PUBLISHED_NEW_ALPHA "';",
  };
  for (guint i = 0; i < G_N_ELEMENTS (tampers); i++) {
    g_autoptr (wyl_policy_store_t) store = NULL;
    reconcile_sealed_fixture (&store);
    exec_unguarded (wyl_policy_store_get_db (store), tampers[i]);
    WylPolicyAuthorityMutationResult result =
        WYL_POLICY_AUTHORITY_MUTATION_APPLIED;
    g_assert_cmpint (reconcile_sealed_refused (store, "alpha", 14, 12,
        &result), ==, WYRELOG_E_POLICY);
    g_assert_cmpint (reconcile_sealed_admit (store, "alpha"), ==,
        WYRELOG_E_POLICY);
    g_autofree gchar *alpha = published_graph_authority (store, "alpha");
    g_assert_cmpstr (alpha, ==, "degraded/14/12");
  }
}

/* A failure after the first UPDATE, or after both, rolls the pair back to
 * DEGRADED; the next attempt then applies. */
static void
reconcile_sealed_fault (void)
{
  static const WylPolicyGraphAuthorityMutationFailStage stages[] = {
    WYL_POLICY_GRAPH_AUTHORITY_MUTATION_FAIL_AFTER_UPDATE,
    WYL_POLICY_GRAPH_AUTHORITY_MUTATION_FAIL_BEFORE_FINISH,
  };
  g_autoptr (wyl_policy_store_t) store = NULL;
  reconcile_sealed_fixture (&store);
  for (guint i = 0; i < G_N_ELEMENTS (stages); i++) {
    wyl_policy_store_graph_authority_mutation_fail_once (store, stages[i]);
    WylPolicyAuthorityMutationResult result =
        WYL_POLICY_AUTHORITY_MUTATION_STALE;
    g_assert_cmpint (reconcile_sealed_refused (store, "alpha", 14, 12,
        &result), ==, WYRELOG_E_IO);
  }
  WylPolicyAuthorityMutationResult result =
      WYL_POLICY_AUTHORITY_MUTATION_STALE;
  g_assert_cmpint (wyl_policy_store_reconcile_fact_graph_sealed (store,
      "tenant-a", "alpha", 14, 12, &result), ==, WYRELOG_E_OK);
  g_assert_cmpint (result, ==, WYL_POLICY_AUTHORITY_MUTATION_APPLIED);
  g_autofree gchar *alpha = published_graph_authority (store, "alpha");
  g_assert_cmpstr (alpha, ==, "sealed/16/13");
}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/fact/offline-restore-journal-store/contract",
      storage_contract);
  g_test_add_func ("/fact/offline-restore-journal-store/tenant-bound-generic-denied",
      tenant_bound_generic_writer_denied);
  g_test_add_func ("/fact/offline-restore-journal-store/tenant-replacement-schema",
      tenant_replacement_schema_is_atomic);
  g_test_add_func ("/fact/offline-restore-journal-store/tenant-selected-guard-migration",
      tenant_selected_insert_guard_migration);
  g_test_add_func ("/fact/offline-restore-journal-store/tenant-promotion-guard-migration",
      tenant_promotion_update_guard_migration);
  g_test_add_func ("/fact/offline-restore-journal-store/provisioned-handoff-cas",
      provisioned_handoff_cas);
  g_test_add_func ("/fact/offline-restore-journal-store/not-applied-retry",
      not_applied_retry_cas);
  g_test_add_func ("/fact/offline-restore-journal-store/claim-matrix-tamper",
      claim_matrix_and_schema_tamper);
  g_test_add_func ("/fact/offline-restore-journal-store/rollback-concurrency",
      rollback_tamper_and_concurrency);
  g_test_add_func ("/fact/offline-restore-journal-store/encrypted-publication",
      encrypted_publication_and_reopen);
  g_test_add_func ("/fact/offline-restore-journal-store/migration-partial-shape",
      offline_restore_schema_migration_rejects_other_partial_shapes);
  g_test_add_func ("/fact/offline-restore-journal-store/terminal-history-lifecycle-migration",
      offline_restore_terminal_history_lifecycle_migration);
  g_test_add_func ("/fact/offline-restore-journal-store/terminal-history-lifecycle-migration-rollback",
      offline_restore_terminal_history_lifecycle_migration_rolls_back);
  g_test_add_func ("/fact/offline-restore-journal-store/receipt-graph-count-migration",
      offline_restore_receipt_graph_count_migration);
  g_test_add_func ("/fact/offline-restore-journal-store/receipt-graph-count-migration-rollback",
      offline_restore_receipt_graph_count_migration_rolls_back);
  g_test_add_func ("/fact/offline-restore-journal-store/receipt-terminal-proof-migration",
      offline_restore_receipt_terminal_proof_migration);
  g_test_add_func ("/fact/offline-restore-journal-store/receipt-terminal-proof-migration-rollback",
      offline_restore_receipt_terminal_proof_migration_rolls_back);
  g_test_add_func ("/fact/offline-restore-journal-store/receipt-terminal-proof-check",
      offline_restore_receipt_terminal_proof_check);
  static const struct
  {
    const gchar *name;
    const PublishedTenantCase *test_case;
  } published_cases[] = {
    { "unmoved", &published_unmoved },
    { "sealed", &published_sealed },
    { "seal-unseal", &published_seal_unseal },
    { "degraded", &published_degraded },
    { "sealed-degraded", &published_sealed_degraded },
    { "reconciled", &published_reconciled },
    { "reconciled-sealed", &published_reconciled_sealed },
    { "tamper-active-d2", &published_tamper_active_d2 },
    { "tamper-sealed-d3", &published_tamper_sealed_d3 },
    { "tamper-active-d4", &published_tamper_active_d4 },
    { "tamper-degraded-d3-reconciled",
      &published_tamper_degraded_d3_reconciled },
    { "tamper-generation", &published_tamper_generation },
    { "tamper-sealed-flag", &published_tamper_sealed_flag },
    { "tamper-degraded-sealed-flag", &published_tamper_degraded_sealed_flag },
    { "tamper-reconciliation", &published_tamper_reconciliation },
    { "tamper-reconciliation-bound",
      &published_tamper_reconciliation_bound },
    { "tamper-foreign-provisioning",
      &published_tamper_foreign_provisioning },
    { "tamper-provisioning-attempt",
      &published_tamper_provisioning_attempt },
    { "tamper-provisioning-store", &published_tamper_provisioning_store },
    { "tamper-provisioning-generation",
      &published_tamper_provisioning_generation },
    { "tamper-provisioning-reconciliation",
      &published_tamper_provisioning_reconciliation },
    { "tamper-old-provisioning", &published_tamper_old_provisioning },
    { "tamper-claim", &published_tamper_claim },
    { "tamper-tenant-moved", &published_tamper_tenant_moved },
  };
  for (guint i = 0; i < G_N_ELEMENTS (published_cases); i++) {
    g_autofree gchar *path = g_strconcat
          ("/fact/offline-restore-journal-store/tenant-published/",
            published_cases[i].name, NULL);
    g_test_add_data_func (path, published_cases[i].test_case,
        tenant_published_forward_movement);
  }
  static const struct
  {
    const gchar *name;
    const PublishedForceCase *test_case;
  } force_cases[] = {
    { "unmoved", &force_unmoved },
    { "degraded", &force_degraded },
    { "sealed", &force_sealed },
    { "foreign-provisioning", &force_foreign_provisioning },
    { "old-provisioning", &force_old_provisioning },
    { "interloped-graph", &force_interloped_graph },
    { "successor-style", &force_successor_style },
    { "claim", &force_claim },
    { "graph-state", &force_graph_state },
    { "row-graph", &force_row_graph },
    { "provisioning-phase", &force_provisioning_phase },
    { "missing-row", &force_missing_row },
  };
  for (guint i = 0; i < G_N_ELEMENTS (force_cases); i++) {
    g_autofree gchar *path = g_strconcat
          ("/fact/offline-restore-journal-store/tenant-published-force/",
            force_cases[i].name, NULL);
    g_test_add_data_func (path, force_cases[i].test_case,
        tenant_published_force);
  }
  g_test_add_func ("/fact/offline-restore-journal-store/tenant-published-force/other-journal",
      tenant_published_force_other_journal);
  g_test_add_func ("/fact/offline-restore-journal-store/tenant-published-force/stale",
      tenant_published_force_stale);
  g_test_add_func ("/fact/offline-restore-journal-store/tenant-published-force/not-v8",
      tenant_published_force_not_v8);
  g_test_add_func ("/fact/offline-restore-journal-store/tenant-published-force/replay",
      tenant_published_force_replay);
  g_test_add_func ("/fact/offline-restore-journal-store/tenant-published-force/audit-identity",
      tenant_published_force_audit_identity);
  g_test_add_func ("/fact/offline-restore-journal-store/tenant-published-force/audit-rollback",
      tenant_published_force_audit_rollback);
  g_test_add_data_func ("/fact/offline-restore-journal-store/tenant-published-force/audit-commit-response-lost/plain",
      GINT_TO_POINTER (FALSE),
      tenant_published_force_audit_commit_response_lost);
  g_test_add_data_func ("/fact/offline-restore-journal-store/tenant-published-force/audit-commit-response-lost/encrypted",
      GINT_TO_POINTER (TRUE),
      tenant_published_force_audit_commit_response_lost);
  g_test_add_func ("/fact/offline-restore-journal-store/tenant-published-force/row-diverged",
      tenant_published_force_row_diverged);
  g_test_add_func ("/fact/offline-restore-journal-store/tenant-published-force/graph-restore",
      tenant_published_force_graph_restore);
  g_test_add_func ("/fact/offline-restore-journal-store/tenant-published-force/provisioning-phase-unreachable",
      tenant_published_force_provisioning_phase_unreachable);
  g_test_add_func ("/fact/offline-restore-journal-store/tenant-published-force/graph-restore-store-uuid",
      tenant_published_force_graph_restore_store_uuid);
  g_test_add_func ("/fact/offline-restore-journal-store/tenant-published-force/graph-restore-tenant-active",
      tenant_published_force_graph_restore_tenant_active);
  g_test_add_func ("/fact/offline-restore-journal-store/reconcile-sealed/applied",
      reconcile_sealed_applied);
  g_test_add_func ("/fact/offline-restore-journal-store/reconcile-sealed/stale",
      reconcile_sealed_stale);
  g_test_add_func ("/fact/offline-restore-journal-store/reconcile-sealed/not-degraded",
      reconcile_sealed_not_degraded);
  g_test_add_func ("/fact/offline-restore-journal-store/reconcile-sealed/pending-journal",
      reconcile_sealed_pending_journal);
  g_test_add_func ("/fact/offline-restore-journal-store/reconcile-sealed/pending-claim",
      reconcile_sealed_pending_claim);
  g_test_add_func ("/fact/offline-restore-journal-store/reconcile-sealed/provisioning",
      reconcile_sealed_provisioning);
  g_test_add_func ("/fact/offline-restore-journal-store/reconcile-sealed/fault",
      reconcile_sealed_fault);
  static const struct
  {
    const gchar *name;
    GTestFunc func;
  } evidence_cases[] = {
    { "set", tenant_evidence_set },
    { "replay", tenant_evidence_replay },
    { "conflict", tenant_evidence_conflict },
    { "invalid", tenant_evidence_invalid },
    { "stale-not-found", tenant_evidence_stale_not_found },
    { "policy", tenant_evidence_policy },
    { "companion-rows", tenant_evidence_companion_rows },
    { "companion-unevidenced", tenant_evidence_companion_unevidenced },
    { "select-carries", tenant_evidence_select_carries },
    { "select-tamper", tenant_evidence_select_tamper },
    { "select-unevidenced", tenant_evidence_select_unevidenced },
    { "trigger-write-once", tenant_evidence_trigger_write_once },
    { "provisioning-insert-guard",
      tenant_evidence_provisioning_insert_guard },
    { "migration-rows", tenant_evidence_migration_rows },
  };
  for (guint i = 0; i < G_N_ELEMENTS (evidence_cases); i++) {
    g_autofree gchar *path = g_strconcat
          ("/fact/offline-restore-journal-store/tenant-evidence/",
            evidence_cases[i].name, NULL);
    g_test_add_func (path, evidence_cases[i].func);
  }
#ifndef G_OS_WIN32
  g_test_add_func ("/fact/offline-restore-journal-store/encrypted-abrupt-exit",
      encrypted_abrupt_exit);
#endif
#ifdef WYL_TEST_HANDLE_SEAMS
  g_test_add_func ("/fact/offline-restore-journal-store/commit-response-lost",
      encrypted_commit_response_lost);
  g_test_add_func ("/fact/offline-restore-journal-store/rollback-failure",
      encrypted_rollback_failure);
#endif
  return wyl_test_normalize_exit_status (g_test_run ());
}
