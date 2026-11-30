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
  wyl_policy_offline_restore_receipt_free (receipt);
  g_clear_pointer (&store, wyl_policy_store_close);
  g_assert_cmpint (open_encrypted_store (store_path, key_path, &store), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_policy_store_create_schema (store), ==, WYRELOG_E_OK);
  receipt = NULL;
  g_assert_cmpint (wyl_policy_store_offline_restore_receipt_lookup (store,
      "legacy-commit", &receipt), ==, WYRELOG_E_OK);
  g_assert_cmpuint (receipt->graph_count, ==, 1);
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
  g_auto (GStrv) parts = g_strsplit (table_sql,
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
  g_assert_cmpint (sqlite3_exec (db,
      "CREATE TRIGGER fact_tenant_restore_replacement_update_guard "
      "BEFORE UPDATE ON fact_tenant_restore_replacements BEGIN "
      "SELECT RAISE(ABORT,'tenant restore replacement is immutable'); END;",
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
