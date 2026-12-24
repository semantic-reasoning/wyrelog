/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef _WIN32
/* c_std=c17 is strict ISO C, so glibc hides pwrite() unless a feature-test
 * macro is set before the first system header. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif
#include "test-exit-status.h"

#include <glib.h>
#include <glib/gstdio.h>
#include <stdio.h>
#include <string.h>
#ifdef G_OS_WIN32
#include <windows.h>
#include <aclapi.h>
#include <io.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

#include "fact-test-support.h"
#include "wyrelog/fact/graph-locator-private.h"
#include "wyrelog/fact/offline-restore-stage-private.h"
#include "wyrelog/fact/root-writer-lease-private.h"
#include "wyrelog/wyl-id-private.h"

#define PAYLOAD_CHECKSUM \
  "sha256:d89c09dbdbf32efe0a8d5f3693c6ae897d3a5ba818962db9d8d5dc052f767e2b"

static void
remove_tree (const gchar *path)
{
  g_autoptr (GDir) dir = g_dir_open (path, 0, NULL);
  if (dir != NULL) {
    const gchar *name;
    while ((name = g_dir_read_name (dir)) != NULL) {
      g_autofree gchar *child = g_build_filename (path, name, NULL);
      if (g_file_test (child, G_FILE_TEST_IS_DIR)
          && !g_file_test (child, G_FILE_TEST_IS_SYMLINK))
        remove_tree (child);
      else
        g_assert_cmpint (g_remove (child), ==, 0);
    }
  }
  g_assert_cmpint (g_rmdir (path), ==, 0);
}

static gboolean
truncate_file (const gchar *path, guint64 size)
{
#ifdef G_OS_WIN32
  glong units = 0;
  g_autofree gunichar2 *wide = g_utf8_to_utf16 (path, -1, NULL, &units, NULL);
  if (wide == NULL || units <= 0)
    return FALSE;
  HANDLE file = CreateFileW ((LPCWSTR) wide, GENERIC_WRITE,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
          OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  if (file == INVALID_HANDLE_VALUE)
    return FALSE;
  LARGE_INTEGER position = { .QuadPart = (LONGLONG) size };
  gboolean result = SetFilePointerEx (file, position, NULL, FILE_BEGIN)
      && SetEndOfFile (file);
  CloseHandle (file);
  return result;
#else
  gint fd = g_open (path, O_WRONLY, 0);
  if (fd < 0)
    return FALSE;
  gboolean result = ftruncate (fd, (off_t) size) == 0;
  close (fd);
  return result;
#endif
}

static void
test_create_write_finalize_and_collision (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-offline-restore-stage-XXXXXX", &error);
  g_assert_no_error (error);
  g_assert_nonnull (root);

  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactRootWriterLease *lease = NULL;
  WylFactOfflineRestoreStage *stage = NULL;
  WylFactOfflineRestoreStage *collision = NULL;
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant-a", "alpha"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &directory), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_root_writer_lease_acquire (root, &lease), ==,
      WYRELOG_E_OK);

  wyl_id_t operation_id;
  gchar operation_uuid[WYL_ID_STRING_BUF] = { 0 };
  g_assert_cmpint (wyl_id_new (&operation_id), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_id_format (&operation_id, operation_uuid,
      sizeof operation_uuid), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_stage_new (&resolver, &directory,
      lease, operation_uuid, 15, PAYLOAD_CHECKSUM, &stage), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_stage_write (stage, 1,
      (const guint8 *) "ignored", 7), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_fact_offline_restore_stage_write (stage, 0,
      (const guint8 *) "restore payload!", 16), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_fact_offline_restore_stage_write (stage, 0,
      (const guint8 *) "restore payload", 15), ==, WYRELOG_E_OK);
  guint64 bytes_written = 0;
  WylFactArtifactInventoryIdentity identity = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_stage_finalize (stage,
      &bytes_written, &identity), ==, WYRELOG_E_OK);
  g_assert_cmpuint (bytes_written, ==, 15);
  g_assert_true (identity.domain != 0 || identity.object != 0
      || identity.object_width == 16);

  g_autofree gchar *stage_basename = g_strdup_printf ("restore-%s.duckdb",
          operation_uuid);
  g_autofree gchar *stage_path = wyl_fact_graph_directory_descriptive_file
        (&directory, stage_basename);
  g_autofree gchar *contents = NULL;
  gsize contents_size = 0;
  g_assert_true (g_file_get_contents (stage_path, &contents, &contents_size,
      &error));
  g_assert_no_error (error);
  g_assert_cmpuint (contents_size, ==, 15);
  g_assert_cmpmem (contents, contents_size, "restore payload", 15);
  g_assert_cmpint (wyl_fact_offline_restore_stage_new (&resolver, &directory,
      lease, operation_uuid, 15, PAYLOAD_CHECKSUM, &collision), ==, WYRELOG_E_BUSY);
  g_assert_null (collision);

  wyl_fact_offline_restore_stage_free (stage);
  stage = NULL;
  wyl_fact_graph_directory_clear (&directory);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_root_writer_lease_release (lease);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
}

typedef struct
{
  gboolean injected;
} RestoreStageFault;

static wyrelog_error_t
fail_after_restore_stage_parent_sync (const gchar *point, gpointer user_data)
{
  RestoreStageFault *fault = user_data;
  if (!fault->injected
      && g_strcmp0 (point, "restore-stage-parent-synced") == 0) {
    fault->injected = TRUE;
    return WYRELOG_E_IO;
  }
  return WYRELOG_E_OK;
}

static void
test_post_create_failure_leaves_unrecoverable_orphan (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-offline-restore-stage-orphan-XXXXXX", &error);
  g_assert_no_error (error);
  g_assert_nonnull (root);

  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactRootWriterLease *lease = NULL;
  WylFactOfflineRestoreStage *stage = NULL;
  RestoreStageFault fault = { 0 };
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant-a", "alpha"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  wyl_fact_graph_resolver_set_checkpoint_for_test (&resolver,
      fail_after_restore_stage_parent_sync, &fault);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &directory), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_root_writer_lease_acquire (root, &lease), ==,
      WYRELOG_E_OK);
  wyl_id_t operation_id;
  gchar operation_uuid[WYL_ID_STRING_BUF] = { 0 };
  g_assert_cmpint (wyl_id_new (&operation_id), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_id_format (&operation_id, operation_uuid,
      sizeof operation_uuid), ==, WYRELOG_E_OK);

  g_assert_cmpint (wyl_fact_offline_restore_stage_new (&resolver, &directory,
      lease, operation_uuid, 15, PAYLOAD_CHECKSUM, &stage), ==, WYRELOG_E_IO);
  g_assert_true (fault.injected);
  g_assert_null (stage);
  g_autofree gchar *stage_basename = g_strdup_printf ("restore-%s.duckdb",
          operation_uuid);
  g_autofree gchar *stage_path = wyl_fact_graph_directory_descriptive_file
        (&directory, stage_basename);
  g_assert_true (g_file_test (stage_path, G_FILE_TEST_IS_REGULAR));
  /* The failed capability does not adopt a named orphan as a retry. */
  g_assert_cmpint (wyl_fact_offline_restore_stage_new (&resolver, &directory,
      lease, operation_uuid, 15, PAYLOAD_CHECKSUM, &stage), ==, WYRELOG_E_BUSY);
  g_assert_null (stage);

  wyl_fact_graph_directory_clear (&directory);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_root_writer_lease_release (lease);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
}

typedef struct
{
  const gchar *sidecar_path;
  gboolean injected;
} RestoreStageSidecarInjection;

static wyrelog_error_t
inject_restore_stage_wal_after_create (const gchar *point, gpointer user_data)
{
  RestoreStageSidecarInjection *injection = user_data;
  if (!injection->injected
      && g_strcmp0 (point, "restore-stage-created") == 0) {
    injection->injected = g_file_set_contents (injection->sidecar_path,
            "wal", 3, NULL);
    return injection->injected ? WYRELOG_E_OK : WYRELOG_E_IO;
  }
  return WYRELOG_E_OK;
}

static void
test_sidecar_appearing_during_create_is_rejected (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-offline-restore-stage-sidecar-race-XXXXXX", &error);
  g_assert_no_error (error);
  g_assert_nonnull (root);

  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactRootWriterLease *lease = NULL;
  WylFactOfflineRestoreStage *stage = NULL;
  RestoreStageSidecarInjection injection = { 0 };
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant-a", "alpha"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  wyl_fact_graph_resolver_set_checkpoint_for_test (&resolver,
      inject_restore_stage_wal_after_create, &injection);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &directory), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_root_writer_lease_acquire (root, &lease), ==,
      WYRELOG_E_OK);

  wyl_id_t operation_id;
  gchar operation_uuid[WYL_ID_STRING_BUF] = { 0 };
  g_assert_cmpint (wyl_id_new (&operation_id), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_id_format (&operation_id, operation_uuid,
      sizeof operation_uuid), ==, WYRELOG_E_OK);
  g_autofree gchar *basename = g_strdup_printf ("restore-%s.duckdb",
          operation_uuid);
  g_autofree gchar *stage_path = wyl_fact_graph_directory_descriptive_file
        (&directory, basename);
  g_autofree gchar *sidecar_path = g_strconcat (stage_path, ".wal", NULL);
  injection.sidecar_path = sidecar_path;

  g_assert_cmpint (wyl_fact_offline_restore_stage_new (&resolver, &directory,
      lease, operation_uuid, 15, PAYLOAD_CHECKSUM, &stage), ==,
      WYRELOG_E_POLICY);
  g_assert_true (injection.injected);
  g_assert_null (stage);
  g_assert_true (g_file_test (stage_path, G_FILE_TEST_IS_REGULAR));
  g_assert_true (g_file_test (sidecar_path, G_FILE_TEST_IS_REGULAR));

  g_assert_cmpint (g_remove (sidecar_path), ==, 0);
  wyl_fact_graph_directory_clear (&directory);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_root_writer_lease_release (lease);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
}

static void
test_stage_substitution_rejects_write_and_finalize (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-offline-restore-stage-substitute-XXXXXX", &error);
  g_assert_no_error (error);
  g_assert_nonnull (root);
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactRootWriterLease *lease = NULL;
  WylFactOfflineRestoreStage *stage = NULL;
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant-a", "alpha"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &directory), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_root_writer_lease_acquire (root, &lease), ==,
      WYRELOG_E_OK);
  wyl_id_t operation_id;
  gchar operation_uuid[WYL_ID_STRING_BUF] = { 0 };
  g_assert_cmpint (wyl_id_new (&operation_id), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_id_format (&operation_id, operation_uuid,
      sizeof operation_uuid), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_stage_new (&resolver, &directory,
      lease, operation_uuid, 14, PAYLOAD_CHECKSUM, &stage), ==, WYRELOG_E_OK);

  g_autofree gchar *stage_basename = g_strdup_printf ("restore-%s.duckdb",
          operation_uuid);
  g_autofree gchar *stage_path = wyl_fact_graph_directory_descriptive_file
        (&directory, stage_basename);
  g_autofree gchar *displaced_path = wyl_fact_graph_directory_descriptive_file
        (&directory, "displaced-orphan");
  g_assert_cmpint (g_rename (stage_path, displaced_path), ==, 0);
  g_assert_cmpint (wyl_fact_offline_restore_stage_write (stage, 0,
      (const guint8 *) "must not write", 14), ==, WYRELOG_E_POLICY);
  guint64 bytes_written = G_MAXUINT64;
  WylFactArtifactInventoryIdentity identity = { .domain = G_MAXUINT64 };
  g_assert_cmpint (wyl_fact_offline_restore_stage_finalize (stage,
      &bytes_written, &identity), ==, WYRELOG_E_INVALID);
  g_assert_cmpuint (bytes_written, ==, 0);
  g_assert_cmpuint (identity.domain, ==, 0);
  g_assert_true (g_file_test (displaced_path, G_FILE_TEST_IS_REGULAR));

  wyl_fact_offline_restore_stage_free (stage);
  wyl_fact_graph_directory_clear (&directory);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_root_writer_lease_release (lease);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
}

static void
test_short_stage_cannot_finalize (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-offline-restore-stage-short-XXXXXX", &error);
  g_assert_no_error (error);
  g_assert_nonnull (root);
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactRootWriterLease *lease = NULL;
  WylFactOfflineRestoreStage *stage = NULL;
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant-a", "alpha"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &directory), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_root_writer_lease_acquire (root, &lease), ==,
      WYRELOG_E_OK);
  wyl_id_t operation_id;
  gchar operation_uuid[WYL_ID_STRING_BUF] = { 0 };
  g_assert_cmpint (wyl_id_new (&operation_id), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_id_format (&operation_id, operation_uuid,
      sizeof operation_uuid), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_stage_new (&resolver, &directory,
      lease, operation_uuid, 15, PAYLOAD_CHECKSUM, &stage), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_stage_write (stage, 0,
      (const guint8 *) "short payload", 13), ==, WYRELOG_E_OK);
  guint64 bytes_written = G_MAXUINT64;
  WylFactArtifactInventoryIdentity identity = { .domain = G_MAXUINT64 };
  g_assert_cmpint (wyl_fact_offline_restore_stage_finalize (stage,
      &bytes_written, &identity), ==, WYRELOG_E_POLICY);
  g_assert_cmpuint (bytes_written, ==, 0);
  g_assert_cmpuint (identity.domain, ==, 0);
  g_assert_cmpuint (identity.object, ==, 0);
  g_assert_cmpuint (identity.object_width, ==, 0);

  wyl_fact_offline_restore_stage_free (stage);
  wyl_fact_graph_directory_clear (&directory);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_root_writer_lease_release (lease);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
}

static void
test_external_truncation_cannot_finalize (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-offline-restore-stage-truncate-XXXXXX", &error);
  g_assert_no_error (error);
  g_assert_nonnull (root);
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactRootWriterLease *lease = NULL;
  WylFactOfflineRestoreStage *stage = NULL;
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant-a", "alpha"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &directory), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_root_writer_lease_acquire (root, &lease), ==,
      WYRELOG_E_OK);
  wyl_id_t operation_id;
  gchar operation_uuid[WYL_ID_STRING_BUF] = { 0 };
  g_assert_cmpint (wyl_id_new (&operation_id), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_id_format (&operation_id, operation_uuid,
      sizeof operation_uuid), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_stage_new (&resolver, &directory,
      lease, operation_uuid, 15, PAYLOAD_CHECKSUM, &stage), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_stage_write (stage, 0,
      (const guint8 *) "restore payload", 15), ==, WYRELOG_E_OK);
  g_autofree gchar *stage_basename = g_strdup_printf ("restore-%s.duckdb",
          operation_uuid);
  g_autofree gchar *stage_path = wyl_fact_graph_directory_descriptive_file
        (&directory, stage_basename);
  g_assert_true (truncate_file (stage_path, 14));
  guint64 bytes_written = G_MAXUINT64;
  WylFactArtifactInventoryIdentity identity = { .domain = G_MAXUINT64 };
  g_assert_cmpint (wyl_fact_offline_restore_stage_finalize (stage,
      &bytes_written, &identity), ==, WYRELOG_E_POLICY);
  g_assert_cmpuint (bytes_written, ==, 0);
  g_assert_cmpuint (identity.domain, ==, 0);
  g_assert_cmpuint (identity.object, ==, 0);
  g_assert_cmpuint (identity.object_width, ==, 0);

  wyl_fact_offline_restore_stage_free (stage);
  wyl_fact_graph_directory_clear (&directory);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_root_writer_lease_release (lease);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
}

static void
test_raw_restore_stage_cannot_publish_or_abort (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *root = wyl_test_make_secure_fact_root
        ("wyl-offline-restore-stage-private-XXXXXX", &error);
  g_assert_no_error (error);
  g_assert_nonnull (root);
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphDirectory directory = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactGraphStage native_stage = WYL_FACT_GRAPH_STAGE_INIT;
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant-a", "alpha"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &directory), ==, WYRELOG_E_OK);
  wyl_id_t operation_id;
  gchar operation_uuid[WYL_ID_STRING_BUF] = { 0 };
  g_assert_cmpint (wyl_id_new (&operation_id), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_id_format (&operation_id, operation_uuid,
      sizeof operation_uuid), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_directory_restore_stage_create_exact
        (&directory, operation_uuid, &native_stage), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_stage_publish (&directory, &native_stage),
      ==, WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_fact_graph_stage_abort (&directory, &native_stage),
      ==, WYRELOG_E_POLICY);
  wyl_fact_graph_stage_clear (&native_stage);
  wyl_fact_graph_directory_clear (&directory);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
}

typedef struct
{
  gchar *root;
  gchar *path;
  WylFactGraphResolver resolver;
  WylFactGraphDirectory directory;
  WylFactGraphLocator locator;
  WylFactRootWriterLease *lease;
  gchar operation_uuid[WYL_ID_STRING_BUF];
} CopyFixture;

static void
copy_fixture_init (CopyFixture *fixture)
{
  *fixture = (CopyFixture) {
    .resolver = WYL_FACT_GRAPH_RESOLVER_INIT,
    .directory = WYL_FACT_GRAPH_DIRECTORY_INIT,
  };
  fixture->root = wyl_test_make_secure_fact_root
        ("wyl-restore-copy-XXXXXX", NULL);
  g_assert_nonnull (fixture->root);
  g_assert_cmpint (wyl_fact_graph_locator_init (&fixture->locator,
      "tenant-a", "alpha"), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (fixture->root,
      &fixture->resolver), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&fixture->resolver,
      &fixture->locator, TRUE, &fixture->directory), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_root_writer_lease_acquire (fixture->root,
      &fixture->lease), ==, WYRELOG_E_OK);
  wyl_id_t operation;
  g_assert_cmpint (wyl_id_new (&operation), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_id_format (&operation, fixture->operation_uuid,
      sizeof fixture->operation_uuid), ==, WYRELOG_E_OK);
  g_autofree gchar *basename = g_strdup_printf ("restore-%s.duckdb",
          fixture->operation_uuid);
  fixture->path = wyl_fact_graph_directory_descriptive_file
        (&fixture->directory, basename);
}

static void
copy_fixture_clear (CopyFixture *fixture)
{
  wyl_fact_graph_directory_clear (&fixture->directory);
  wyl_fact_graph_resolver_clear (&fixture->resolver);
  wyl_fact_root_writer_lease_release (fixture->lease);
  wyl_fact_graph_locator_clear (&fixture->locator);
  remove_tree (fixture->root);
  g_free (fixture->path);
  g_free (fixture->root);
}

static gchar *checksum_text (const guint8 *bytes, gsize length);
static void corrupt_first_byte (const gchar *path);

static void
flip_inventory_identity (WylFactArtifactInventoryIdentity *identity)
{
#ifdef G_OS_WIN32
  identity->object_bytes[0] ^= 0x01;
#else
  identity->object ^= 1;
#endif
}

static void
append_byte (const gchar *path, guint8 byte)
{
#ifdef G_OS_WIN32
  g_autofree gunichar2 *wide = g_utf8_to_utf16 (path, -1, NULL, NULL, NULL);
  g_assert_nonnull (wide);
  HANDLE handle = CreateFileW ((LPCWSTR) wide, FILE_APPEND_DATA,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
          NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  g_assert_true (handle != INVALID_HANDLE_VALUE);
  DWORD written = 0;
  g_assert_true (WriteFile (handle, &byte, 1, &written, NULL));
  g_assert_cmpuint (written, ==, 1);
  CloseHandle (handle);
#else
  gint append_fd = g_open (path, O_WRONLY | O_APPEND, 0);
  g_assert_cmpint (append_fd, >=, 0);
  g_assert_cmpint (write (append_fd, &byte, 1), ==, 1);
  g_assert_cmpint (close (append_fd), ==, 0);
#endif
}

typedef struct
{
  CopyFixture *fixture;
  gboolean injected;
} RestoreReaderOpenRace;

static wyrelog_error_t
replace_restore_stage_after_reader_open (const gchar *point,
    gpointer user_data)
{
  RestoreReaderOpenRace *race = user_data;
  if (!race->injected
      && g_strcmp0 (point, "restore-stage-reader-opened") == 0) {
    race->injected = TRUE;
    g_autofree gchar *displaced = g_strconcat (race->fixture->path,
            ".displaced", NULL);
    if (g_rename (race->fixture->path, displaced) != 0)
      return WYRELOG_E_IO;
#ifdef G_OS_WIN32
    g_autofree gchar *basename = g_path_get_basename (race->fixture->path);
    if (!g_file_set_contents (race->fixture->path, "", 0, NULL))
      return WYRELOG_E_IO;
    return wyl_fact_graph_directory_secure_file_mode
             (&race->fixture->directory, basename);
#else
    gint fd = g_open (race->fixture->path,
            O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0)
      return WYRELOG_E_IO;
    if (close (fd) != 0)
      return WYRELOG_E_IO;
#endif
  }
  return WYRELOG_E_OK;
}

static void
test_restore_stage_reader_reopen_read_only (void)
{
  WylFactOfflineRestoreStageReader *reader = NULL;
  CopyFixture fixture;
  copy_fixture_init (&fixture);
  const guint8 payload[] = "reopened restore payload";
  g_autofree gchar *checksum = checksum_text (payload, sizeof payload - 1);
  WylFactOfflineRestoreStage *stage = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_stage_new (&fixture.resolver,
      &fixture.directory, fixture.lease, fixture.operation_uuid,
      sizeof payload - 1, checksum, &stage), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_stage_sink (0, payload,
      sizeof payload - 1, stage), ==, WYRELOG_E_OK);
  guint64 written = 0;
  WylFactArtifactInventoryIdentity identity = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_stage_finalize (stage, &written,
      &identity), ==, WYRELOG_E_OK);
  g_assert_cmpuint (written, ==, sizeof payload - 1);
  wyl_fact_offline_restore_stage_free (stage);

  g_assert_cmpint (wyl_fact_offline_restore_stage_reader_open
        (&fixture.resolver, &fixture.directory, fixture.lease,
      fixture.operation_uuid, &identity, &reader), ==, WYRELOG_E_OK);
  guint64 size = 0;
  g_assert_cmpint (wyl_fact_offline_restore_stage_reader_get_size (reader,
      &size), ==, WYRELOG_E_OK);
  g_assert_cmpuint (size, ==, sizeof payload - 1);
  guint8 actual[sizeof payload - 1];
  gsize bytes_read = 99;
  g_assert_cmpint (wyl_fact_offline_restore_stage_reader_read_at (reader, 0,
      actual, sizeof actual, &bytes_read), ==, WYRELOG_E_OK);
  g_assert_cmpuint (bytes_read, ==, sizeof actual);
  g_assert_cmpmem (actual, sizeof actual, payload, sizeof payload - 1);
  g_assert_cmpint (wyl_fact_offline_restore_stage_reader_read_at (reader,
      size, actual, 1, &bytes_read), ==, WYRELOG_E_INVALID);
  g_assert_cmpuint (bytes_read, ==, 0);

  /* This capability authenticates namespace/object identity, not content.
   * A caller must compare the consumed bytes with the journal digest. */
  corrupt_first_byte (fixture.path);
  g_assert_cmpint (wyl_fact_offline_restore_stage_reader_read_at (reader, 0,
      actual, sizeof actual, &bytes_read), ==, WYRELOG_E_OK);
  g_assert_cmpuint (bytes_read, ==, sizeof actual);
  g_autofree gchar *observed_checksum = checksum_text (actual,
          sizeof actual);
  g_assert_cmpstr (observed_checksum, !=, checksum);
  wyl_fact_offline_restore_stage_reader_free (reader);
  reader = NULL;

  flip_inventory_identity (&identity);
  g_assert_cmpint (wyl_fact_offline_restore_stage_reader_open
        (&fixture.resolver, &fixture.directory, fixture.lease,
      fixture.operation_uuid, &identity, &reader), ==, WYRELOG_E_POLICY);
  g_assert_null (reader);
  g_assert_true (g_file_test (fixture.path, G_FILE_TEST_IS_REGULAR));

  RestoreReaderOpenRace race = { .fixture = &fixture };
  fixture.directory.checkpoint = replace_restore_stage_after_reader_open;
  fixture.directory.checkpoint_data = &race;
  flip_inventory_identity (&identity);
  g_assert_cmpint (wyl_fact_offline_restore_stage_reader_open
        (&fixture.resolver, &fixture.directory, fixture.lease,
      fixture.operation_uuid, &identity, &reader), ==, WYRELOG_E_POLICY);
  g_assert_true (race.injected);
  g_assert_null (reader);
  g_autofree gchar *displaced = g_strconcat (fixture.path, ".displaced", NULL);
  g_assert_true (g_file_test (displaced, G_FILE_TEST_IS_REGULAR));
  fixture.directory.checkpoint = NULL;
  fixture.directory.checkpoint_data = NULL;
  copy_fixture_clear (&fixture);
}

static void
test_restore_stage_reader_verify_content (void)
{
  CopyFixture fixture;
  copy_fixture_init (&fixture);
  const gsize length = 128 * 1024 + 17;
  g_autofree guint8 *payload = g_malloc (length);
  for (gsize i = 0; i < length; i++)
    payload[i] = (guint8) ((i * 37u + 19u) & 0xffu);
  g_autofree gchar *checksum = checksum_text (payload, length);
  WylFactOfflineRestoreStage *stage = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_stage_new (&fixture.resolver,
      &fixture.directory, fixture.lease, fixture.operation_uuid, length,
      checksum, &stage), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_stage_sink (0, payload, length,
      stage), ==, WYRELOG_E_OK);
  guint64 written = 0;
  WylFactArtifactInventoryIdentity identity = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_stage_finalize (stage, &written,
      &identity), ==, WYRELOG_E_OK);
  g_assert_cmpuint (written, ==, length);
  wyl_fact_offline_restore_stage_free (stage);

  WylFactOfflineRestoreStageReader *reader = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_stage_reader_open
        (&fixture.resolver, &fixture.directory, fixture.lease,
      fixture.operation_uuid, &identity, &reader), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_stage_reader_verify_content
        (reader, length, checksum), ==, WYRELOG_E_OK);
  append_byte (fixture.path, 0xa5);
  g_assert_cmpint (wyl_fact_offline_restore_stage_reader_verify_content
        (reader, length, checksum), ==, WYRELOG_E_POLICY);
  g_assert_true (truncate_file (fixture.path, length));
  g_assert_cmpint (wyl_fact_offline_restore_stage_reader_verify_content
        (reader, length - 1, checksum), ==, WYRELOG_E_POLICY);
  g_autofree gchar *wrong_checksum = checksum_text (payload + 1, length - 1);
  g_assert_cmpint (wyl_fact_offline_restore_stage_reader_verify_content
        (reader, length, wrong_checksum), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_fact_offline_restore_stage_reader_verify_content
        (reader, length, "sha256:ABC"), ==, WYRELOG_E_INVALID);

  corrupt_first_byte (fixture.path);
  g_assert_cmpint (wyl_fact_offline_restore_stage_reader_verify_content
        (reader, length, checksum), ==, WYRELOG_E_POLICY);
  g_assert_true (truncate_file (fixture.path, length - 1));
  g_assert_cmpint (wyl_fact_offline_restore_stage_reader_verify_content
        (reader, length, checksum), ==, WYRELOG_E_POLICY);
  wyl_fact_offline_restore_stage_reader_free (reader);
  g_assert_true (g_file_test (fixture.path, G_FILE_TEST_IS_REGULAR));
  g_autofree gchar *main_path = wyl_fact_graph_directory_descriptive_file
        (&fixture.directory, "facts.duckdb");
  g_assert_false (g_file_test (main_path, G_FILE_TEST_EXISTS));
  copy_fixture_clear (&fixture);
}

static void
corrupt_first_byte (const gchar *path)
{
#ifdef G_OS_WIN32
  g_autofree gunichar2 *wide = g_utf8_to_utf16 (path, -1, NULL, NULL, NULL);
  g_assert_nonnull (wide);
  HANDLE handle = CreateFileW ((LPCWSTR) wide, GENERIC_READ | GENERIC_WRITE,
          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
          NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  g_assert_true (handle != INVALID_HANDLE_VALUE);
  guint8 byte = 0xff;
  DWORD written = 0;
  g_assert_true (WriteFile (handle, &byte, 1, &written, NULL));
  g_assert_cmpuint (written, ==, 1);
  CloseHandle (handle);
#else
  int fd = open (path, O_RDWR);
  g_assert_cmpint (fd, >=, 0);
  guint8 byte = 0xff;
  g_assert_cmpint (pwrite (fd, &byte, 1, 0), ==, 1);
  close (fd);
#endif
}

static void
test_same_size_corruption_cannot_finalize (void)
{
  CopyFixture fixture;
  copy_fixture_init (&fixture);
  WylFactOfflineRestoreStage *stage = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_stage_new (&fixture.resolver,
      &fixture.directory, fixture.lease, fixture.operation_uuid,
      15, PAYLOAD_CHECKSUM, &stage), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_stage_write (stage, 0,
      (const guint8 *) "restore payload", 15), ==, WYRELOG_E_OK);
  corrupt_first_byte (fixture.path);
  guint64 bytes_written = G_MAXUINT64;
  WylFactArtifactInventoryIdentity identity = { .domain = G_MAXUINT64 };
  g_assert_cmpint (wyl_fact_offline_restore_stage_finalize (stage,
      &bytes_written, &identity), ==, WYRELOG_E_POLICY);
  g_assert_cmpuint (bytes_written, ==, 0);
  g_assert_cmpuint (identity.domain, ==, 0);
  wyl_fact_offline_restore_stage_free (stage);
  copy_fixture_clear (&fixture);
}

static void
test_restore_stage_rejects_duckdb_sidecars (void)
{
  static const gchar *const suffixes[] = {
    ".wal", ".wal.checkpoint", ".wal.recovery",
  };
  CopyFixture fixture;
  copy_fixture_init (&fixture);

  g_autofree gchar *sidecar = g_strconcat (fixture.path, suffixes[0], NULL);
  g_assert_true (g_file_set_contents (sidecar, "x", 1, NULL));
  WylFactOfflineRestoreStage *stage = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_stage_new (&fixture.resolver,
      &fixture.directory, fixture.lease, fixture.operation_uuid,
      15, PAYLOAD_CHECKSUM, &stage), ==, WYRELOG_E_POLICY);
  g_assert_null (stage);
  g_assert_cmpint (g_remove (sidecar), ==, 0);

  g_assert_cmpint (wyl_fact_offline_restore_stage_new (&fixture.resolver,
      &fixture.directory, fixture.lease, fixture.operation_uuid,
      15, PAYLOAD_CHECKSUM, &stage), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_stage_write (stage, 0,
      (const guint8 *) "restore payload", 15), ==, WYRELOG_E_OK);
  guint64 bytes = 0;
  WylFactArtifactInventoryIdentity identity = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_stage_finalize (stage, &bytes,
      &identity), ==, WYRELOG_E_OK);
  g_assert_cmpuint (bytes, ==, 15);
  wyl_fact_offline_restore_stage_free (stage);

  for (gsize i = 0; i < G_N_ELEMENTS (suffixes); i++) {
    g_free (sidecar);
    sidecar = g_strconcat (fixture.path, suffixes[i], NULL);
    g_assert_true (g_file_set_contents (sidecar, "x", 1, NULL));
    WylFactOfflineRestoreStageReader *reader = NULL;
    g_assert_cmpint (wyl_fact_offline_restore_stage_reader_open
          (&fixture.resolver, &fixture.directory, fixture.lease,
        fixture.operation_uuid, &identity, &reader), ==, WYRELOG_E_POLICY);
    g_assert_null (reader);
    g_assert_cmpint (g_remove (sidecar), ==, 0);
  }

  WylFactOfflineRestoreStageReader *reader = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_stage_reader_open
        (&fixture.resolver, &fixture.directory, fixture.lease,
      fixture.operation_uuid, &identity, &reader), ==, WYRELOG_E_OK);
  g_free (sidecar);
  sidecar = g_strconcat (fixture.path, suffixes[2], NULL);
  g_assert_true (g_file_set_contents (sidecar, "x", 1, NULL));
  g_assert_cmpint (wyl_fact_offline_restore_stage_reader_revalidate (reader),
      ==, WYRELOG_E_POLICY);
  wyl_fact_offline_restore_stage_reader_free (reader);
  g_assert_cmpint (g_remove (sidecar), ==, 0);
  copy_fixture_clear (&fixture);
}

static void
assert_zero_identity (const WylFactArtifactInventoryIdentity *identity)
{
  WylFactArtifactInventoryIdentity zero = { 0 };
  g_assert_cmpmem (identity, sizeof *identity, &zero, sizeof zero);
}

static void
assert_failed_stage (CopyFixture *fixture, WylFactOfflineRestoreStage *stage,
    guint64 length, const gchar *checksum)
{
  guint64 count = G_MAXUINT64;
  WylFactArtifactInventoryIdentity identity;
  memset (&identity, 0xff, sizeof identity);
  g_assert_cmpint (wyl_fact_offline_restore_stage_finalize (stage, &count,
      &identity), ==, WYRELOG_E_INVALID);
  g_assert_cmpuint (count, ==, 0);
  assert_zero_identity (&identity);
  g_assert_cmpint (wyl_fact_offline_restore_stage_sink (0,
      (const guint8 *) "x", 1, stage), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_fact_offline_restore_stage_revalidate (stage), ==,
      WYRELOG_E_POLICY);
  wyl_fact_offline_restore_stage_free (stage);
  g_assert_true (g_file_test (fixture->path, G_FILE_TEST_IS_REGULAR));
  WylFactOfflineRestoreStage *retry = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_stage_new (&fixture->resolver,
      &fixture->directory, fixture->lease, fixture->operation_uuid,
      length, checksum, &retry), ==, WYRELOG_E_BUSY);
  g_assert_null (retry);
}

static gchar *
checksum_text (const guint8 *bytes, gsize length)
{
  g_autofree gchar *digest = g_compute_checksum_for_data (G_CHECKSUM_SHA256,
          bytes, length);
  return g_strdup_printf ("sha256:%s", digest);
}

static void
test_binary_stream_and_owned_checksum (void)
{
  const gsize length = 2 * 64 * 1024 + 17;
  g_autofree guint8 *bytes = g_malloc (length);
  for (gsize i = 0; i < length; i++)
    bytes[i] = (guint8) (i % 256);
  g_autofree gchar *checksum = checksum_text (bytes, length);
  CopyFixture fixture;
  copy_fixture_init (&fixture);
  WylFactOfflineRestoreStage *stage = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_stage_new (&fixture.resolver,
      &fixture.directory, fixture.lease, fixture.operation_uuid,
      length, checksum, &stage), ==, WYRELOG_E_OK);
  /* Construction owns the expected digest, not the caller's string. */
  memset (checksum, '0', strlen (checksum));
  for (gsize offset = 0; offset < length;) {
    gsize chunk = MIN ((gsize) 32749, length - offset);
    g_assert_cmpint (wyl_fact_offline_restore_stage_sink (offset,
        bytes + offset, chunk, stage), ==, WYRELOG_E_OK);
    offset += chunk;
  }
  /* A producer's final authority checks still precede finalization. */
  g_assert_cmpint (wyl_fact_offline_restore_stage_revalidate (stage), ==,
      WYRELOG_E_OK);
  guint64 count = 0;
  WylFactArtifactInventoryIdentity identity = { 0 };
  g_assert_cmpint (wyl_fact_offline_restore_stage_finalize (stage, &count,
      &identity), ==, WYRELOG_E_OK);
  g_assert_cmpuint (count, ==, length);
#ifdef G_OS_WIN32
  g_assert_cmpuint (identity.object_width, ==, 16);
#else
  g_assert_cmpuint (identity.object, !=, 0);
#endif
  g_autofree gchar *readback = NULL;
  gsize readback_length = 0;
  g_assert_true (g_file_get_contents (fixture.path, &readback,
      &readback_length, NULL));
  g_assert_cmpmem (readback, readback_length, bytes, length);
  g_assert_cmpint (wyl_fact_offline_restore_stage_sink (0, bytes, 1, stage),
      ==, WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_fact_offline_restore_stage_finalize (stage, &count,
      &identity), ==, WYRELOG_E_INVALID);
  g_assert_cmpuint (count, ==, 0);
  assert_zero_identity (&identity);
  wyl_fact_offline_restore_stage_free (stage);
  copy_fixture_clear (&fixture);
}

static void
test_malformed_checksums_do_not_create_stage (void)
{
  /* Reject overlong input without inspecting beyond the maximum encoding. */
  gchar overlong[72];
  memset (overlong, 'a', sizeof overlong);
  memcpy (overlong, "sha256:", 7);
  const gchar *invalid[] = {
    NULL, "", "sha256:", overlong,
    "sha256:D89c09dbdbf32efe0a8d5f3693c6ae897d3a5ba818962db9d8d5dc052f767e2b",
    "sha256:z89c09dbdbf32efe0a8d5f3693c6ae897d3a5ba818962db9d8d5dc052f767e2b",
    "SHA256:d89c09dbdbf32efe0a8d5f3693c6ae897d3a5ba818962db9d8d5dc052f767e2b",
    PAYLOAD_CHECKSUM "0",
    "sha256:d89c09dbdbf32efe0a8d5f3693c6ae897d3a5ba818962db9d8d5dc052f767e2",
  };
  CopyFixture fixture;
  copy_fixture_init (&fixture);
  for (guint i = 0; i < G_N_ELEMENTS (invalid); i++) {
    WylFactOfflineRestoreStage *stage = (gpointer) &fixture;
    g_assert_cmpint (wyl_fact_offline_restore_stage_new (&fixture.resolver,
        &fixture.directory, fixture.lease, fixture.operation_uuid,
        15, invalid[i], &stage), ==, WYRELOG_E_INVALID);
    g_assert_null (stage);
    g_assert_false (g_file_test (fixture.path, G_FILE_TEST_EXISTS));
  }
  copy_fixture_clear (&fixture);
}

static void
test_wrong_stream_digest_is_terminal (void)
{
  CopyFixture fixture;
  copy_fixture_init (&fixture);
  WylFactOfflineRestoreStage *stage = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_stage_new (&fixture.resolver,
      &fixture.directory, fixture.lease, fixture.operation_uuid,
      15, PAYLOAD_CHECKSUM, &stage), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_stage_sink (0,
      (const guint8 *) "corrupt payload", 15, stage), ==, WYRELOG_E_OK);
  guint64 count = G_MAXUINT64;
  WylFactArtifactInventoryIdentity identity;
  memset (&identity, 0xff, sizeof identity);
  g_assert_cmpint (wyl_fact_offline_restore_stage_finalize (stage, &count,
      &identity), ==, WYRELOG_E_POLICY);
  g_assert_cmpuint (count, ==, 0);
  assert_zero_identity (&identity);
  assert_failed_stage (&fixture, stage, 15, PAYLOAD_CHECKSUM);
  copy_fixture_clear (&fixture);
}

static void
test_invalid_finalize_arguments_are_terminal (void)
{
  for (guint i = 0; i < 2; i++) {
    CopyFixture fixture;
    copy_fixture_init (&fixture);
    WylFactOfflineRestoreStage *stage = NULL;
    g_assert_cmpint (wyl_fact_offline_restore_stage_new (&fixture.resolver,
        &fixture.directory, fixture.lease, fixture.operation_uuid,
        15, PAYLOAD_CHECKSUM, &stage), ==, WYRELOG_E_OK);
    g_assert_cmpint (wyl_fact_offline_restore_stage_sink (0,
        (const guint8 *) "restore payload", 15, stage), ==, WYRELOG_E_OK);
    guint64 count = G_MAXUINT64;
    WylFactArtifactInventoryIdentity identity;
    memset (&identity, 0xff, sizeof identity);
    g_assert_cmpint (wyl_fact_offline_restore_stage_finalize (stage,
        i == 0 ? NULL : &count, i == 1 ? NULL : &identity), ==,
        WYRELOG_E_INVALID);
    if (i == 0)
      assert_zero_identity (&identity);
    else
      g_assert_cmpuint (count, ==, 0);
    assert_failed_stage (&fixture, stage, 15, PAYLOAD_CHECKSUM);
    copy_fixture_clear (&fixture);
  }
}

typedef enum
{
  COPY_FAULT_IO,
  COPY_FAULT_TRUNCATE,
  COPY_FAULT_GROW,
  COPY_FAULT_CORRUPT,
  COPY_FAULT_SUBSTITUTE,
} CopyFaultAction;

typedef struct
{
  const gchar *name;
  const gchar *point;
  CopyFaultAction action;
  wyrelog_error_t expected;
} CopyFaultCase;

typedef struct
{
  const CopyFaultCase *test;
  CopyFixture *fixture;
  gsize length;
  gboolean injected;
} CopyFault;

static wyrelog_error_t
copy_fault_checkpoint (const gchar *point, gpointer user_data)
{
  CopyFault *fault = user_data;
  if (fault->injected || g_strcmp0 (point, fault->test->point) != 0)
    return WYRELOG_E_OK;
  fault->injected = TRUE;
  switch (fault->test->action) {
    case COPY_FAULT_IO:
      return WYRELOG_E_IO;
    case COPY_FAULT_TRUNCATE:
      g_assert_true (truncate_file (fault->fixture->path, fault->length - 1));
      break;
    case COPY_FAULT_GROW:
      g_assert_true (truncate_file (fault->fixture->path, fault->length + 1));
      break;
    case COPY_FAULT_CORRUPT:
      corrupt_first_byte (fault->fixture->path);
      break;
    case COPY_FAULT_SUBSTITUTE: {
      g_autofree gchar *displaced = g_strconcat (fault->fixture->path,
              ".displaced", NULL);
      g_assert_cmpint (g_rename (fault->fixture->path, displaced), ==, 0);
      break;
    }
  }
  return WYRELOG_E_OK;
}

static void
test_readback_fault (gconstpointer data)
{
  const CopyFaultCase *test = data;
  CopyFixture fixture;
  copy_fixture_init (&fixture);
  const gsize length = 2 * 64 * 1024 + 17;
  g_autofree guint8 *bytes = g_malloc0 (length);
  g_autofree gchar *checksum = checksum_text (bytes, length);
  WylFactOfflineRestoreStage *stage = NULL;
  g_assert_cmpint (wyl_fact_offline_restore_stage_new (&fixture.resolver,
      &fixture.directory, fixture.lease, fixture.operation_uuid,
      length, checksum, &stage), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_offline_restore_stage_sink (0, bytes, length,
      stage), ==, WYRELOG_E_OK);
  CopyFault fault = { test, &fixture, length, FALSE };
  fixture.directory.checkpoint = copy_fault_checkpoint;
  fixture.directory.checkpoint_data = &fault;
  guint64 count = G_MAXUINT64;
  WylFactArtifactInventoryIdentity identity;
  memset (&identity, 0xff, sizeof identity);
  g_assert_cmpint (wyl_fact_offline_restore_stage_finalize (stage, &count,
      &identity), ==, test->expected);
  g_assert_true (fault.injected);
  g_assert_cmpuint (count, ==, 0);
  assert_zero_identity (&identity);
  fixture.directory.checkpoint = NULL;
  fixture.directory.checkpoint_data = NULL;
  if (test->action == COPY_FAULT_SUBSTITUTE) {
    g_autofree gchar *displaced = g_strconcat (fixture.path,
            ".displaced", NULL);
    g_assert_true (g_file_test (displaced, G_FILE_TEST_IS_REGULAR));
    g_assert_cmpint (wyl_fact_offline_restore_stage_revalidate (stage), ==,
        WYRELOG_E_POLICY);
    wyl_fact_offline_restore_stage_free (stage);
  } else {
    assert_failed_stage (&fixture, stage, length, checksum);
  }
  copy_fixture_clear (&fixture);
}

/* The inventory identity a restore stage was created with, in each
 * provider's form: device and inode on POSIX, volume serial and the sixteen
 * byte FileId on Windows. */
static WylFactArtifactInventoryIdentity
stage_inventory_identity (const WylFactGraphStage *stage)
{
  WylFactArtifactInventoryIdentity identity = { 0 };
#ifdef G_OS_WIN32
  identity.domain = stage->identity.volume_serial;
  memcpy (identity.object_bytes, stage->identity.file_id,
      sizeof identity.object_bytes);
  identity.object_width = sizeof identity.object_bytes;
#else
  identity.domain = stage->device;
  identity.object = stage->inode;
#endif
  return identity;
}

static WylFactArtifactInventoryIdentity
resolver_inventory_identity (const WylFactGraphResolver *resolver)
{
  WylFactArtifactInventoryIdentity identity = { 0 };
#ifdef G_OS_WIN32
  identity.domain = resolver->identity.volume_serial;
  memcpy (identity.object_bytes, resolver->identity.file_id,
      sizeof identity.object_bytes);
  identity.object_width = sizeof identity.object_bytes;
#else
  identity.domain = resolver->device;
  identity.object = resolver->inode;
#endif
  return identity;
}

static void
stage_write_all (WylFactGraphStage *stage, const gchar *bytes, guint length)
{
#ifdef G_OS_WIN32
  g_assert_cmpint (_write (stage->fd, bytes, length), ==, (gint) length);
#else
  g_assert_cmpint (write (stage->fd, bytes, length), ==, (gssize) length);
#endif
}

static void
stage_read_front (WylFactGraphStage *stage, guint8 *buffer, guint length)
{
#ifdef G_OS_WIN32
  g_assert_cmpint (_lseeki64 (stage->fd, 0, SEEK_SET), ==, 0);
  g_assert_cmpint (_read (stage->fd, buffer, length), ==, (gint) length);
#else
  g_assert_cmpint (pread (stage->fd, buffer, length, 0), ==, (gssize) length);
#endif
}

#ifdef G_OS_WIN32
/* NTFS stamps file and directory times from the system clock, whose tick may
 * be as coarse as 15.6 ms.  Waiting for that clock to advance puts a mutation
 * in a later tick than every time pinned before it, so a race the times are
 * meant to expose cannot hide inside one tick. */
static void
wait_for_clock_tick (void)
{
  FILETIME start, now;
  GetSystemTimeAsFileTime (&start);
  do {
    g_usleep (1000);
    GetSystemTimeAsFileTime (&now);
  } while (now.dwLowDateTime == start.dwLowDateTime
      && now.dwHighDateTime == start.dwHighDateTime);
}

/* The Windows form of a permission downgrade: the owner-only DACL starts
 * inheriting from the parent, as g_chmod (path, 0640) widens POSIX bits. */
static void
unprotect_dacl (const gchar *path)
{
  g_autofree gunichar2 *wide = g_utf8_to_utf16 (path, -1, NULL, NULL, NULL);
  g_assert_nonnull (wide);
  g_assert_cmpint (SetNamedSecurityInfoW ((LPWSTR) wide, SE_FILE_OBJECT,
      DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
      NULL, NULL, NULL, NULL), ==, ERROR_SUCCESS);
}

static gboolean
hard_link (const gchar *existing, const gchar *link_path)
{
  g_autofree gunichar2 *existing_wide = g_utf8_to_utf16 (existing, -1, NULL,
          NULL, NULL);
  g_autofree gunichar2 *link_wide = g_utf8_to_utf16 (link_path, -1, NULL,
          NULL, NULL);
  return existing_wide != NULL && link_wide != NULL
         && CreateHardLinkW ((LPCWSTR) link_wide, (LPCWSTR) existing_wide, NULL);
}
#else
static gboolean
hard_link (const gchar *existing, const gchar *link_path)
{
  return link (existing, link_path) == 0;
}
#endif

static void
test_restore_inventory (void)
{
  CopyFixture fixture;
  copy_fixture_init (&fixture);
  WylFactGraphStage stage = WYL_FACT_GRAPH_STAGE_INIT;
  g_assert_cmpint (wyl_fact_graph_directory_restore_stage_create_exact
        (&fixture.directory, fixture.operation_uuid, &stage), ==, WYRELOG_E_OK);
  stage_write_all (&stage, "payload", 7);
  WylFactArtifactInventoryIdentity identity = stage_inventory_identity (&stage);
  WylFactArtifactInventoryIdentity absent = { 0 };
  WylFactArtifactInventoryIdentity guard =
      resolver_inventory_identity (&fixture.resolver);
  WylFactGraphRestoreInventory first, second;
  g_assert_cmpint (wyl_fact_graph_directory_restore_inventory
        (&fixture.resolver, &fixture.directory, fixture.lease, NULL,
      fixture.operation_uuid, &identity, &absent, &first), ==, WYRELOG_E_OK);
  g_assert_cmpuint (first.stage_bytes, ==, 7);
  g_assert_false (first.main_present);
  g_assert_true (wyl_fact_artifact_inventory_identity_equal
        (&first.observation.guard_identity, &guard));
  g_assert_true (wyl_fact_artifact_inventory_identity_equal
        (&first.stage_identity, &identity));
  guint8 readback[7];
  stage_read_front (&stage, readback, sizeof readback);
  g_assert_cmpmem (readback, sizeof readback, "payload", 7);
  /* Reader access may change atime, but must not invalidate an observation. */
  g_assert_cmpint (wyl_fact_graph_directory_restore_inventory
        (&fixture.resolver, &fixture.directory, fixture.lease, NULL,
      fixture.operation_uuid, &identity, &absent, &second), ==, WYRELOG_E_OK);
  g_assert_cmpuint (first.observation.entry_fingerprint, ==,
      second.observation.entry_fingerprint);
  g_autofree gchar *lock = wyl_fact_graph_directory_descriptive_file
        (&fixture.directory, "facts.duckdb.lock");
  g_assert_false (g_file_test (lock, G_FILE_TEST_EXISTS));
  g_assert_true (g_file_set_contents (lock, "", 0, NULL));
  g_assert_true (wyl_test_secure_regular_file (lock, NULL));
  g_assert_cmpint (wyl_fact_graph_directory_restore_inventory
        (&fixture.resolver, &fixture.directory, fixture.lease, NULL,
      fixture.operation_uuid, &identity, &absent, &second), ==, WYRELOG_E_OK);
  g_assert_cmpuint (first.observation.entry_fingerprint, !=,
      second.observation.entry_fingerprint);
  wyl_fact_graph_stage_clear (&stage);
  copy_fixture_clear (&fixture);
}

static void
test_restore_inventory_rejects (gconstpointer data)
{
  const gchar *kind = data;
  CopyFixture fixture;
  copy_fixture_init (&fixture);
  WylFactGraphStage stage = WYL_FACT_GRAPH_STAGE_INIT;
  g_assert_cmpint (wyl_fact_graph_directory_restore_stage_create_exact
        (&fixture.directory, fixture.operation_uuid, &stage), ==, WYRELOG_E_OK);
  WylFactArtifactInventoryIdentity identity = stage_inventory_identity (&stage);
  WylFactArtifactInventoryIdentity absent = { 0 };
  g_autofree gchar *extra = NULL;
  g_autofree gchar *alias = NULL;
  if (g_str_equal (kind, "identity"))
    flip_inventory_identity (&identity);
  else if (g_str_equal (kind, "mode")) {
#ifdef G_OS_WIN32
    unprotect_dacl (fixture.path);
#else
    g_assert_cmpint (fchmod (stage.fd, 0640), ==, 0);
#endif
  } else if (g_str_equal (kind, "symlink")) {
#ifdef G_OS_WIN32
    /* A held handle would leave the name delete-pending, so release it before
     * a junction takes the stage's name. */
    wyl_fact_graph_stage_clear (&stage);
    g_assert_cmpint (g_remove (fixture.path), ==, 0);
    extra = g_build_filename (fixture.root, "junction-target", NULL);
    g_assert_true (wyl_test_create_secure_directory (extra, NULL));
    g_assert_true (wyl_test_create_directory_alias (fixture.path, extra,
        NULL));
    alias = g_strdup (fixture.path);
#else
    g_assert_cmpint (g_remove (fixture.path), ==, 0);
    g_assert_cmpint (symlink ("missing", fixture.path), ==, 0);
#endif
  } else if (g_str_equal (kind, "fifo")) {
#ifdef G_OS_WIN32
    wyl_fact_graph_stage_clear (&stage);
    copy_fixture_clear (&fixture);
    g_test_skip ("Windows has no FIFO a directory entry can name");
    return;
#else
    g_assert_cmpint (g_remove (fixture.path), ==, 0);
    g_assert_cmpint (mkfifo (fixture.path, 0600), ==, 0);
#endif
  } else if (g_str_equal (kind, "directory")) {
    g_autofree gchar *path = wyl_fact_graph_directory_descriptive_path
          (&fixture.directory);
    extra = g_strconcat (path, "-old", NULL);
#ifdef G_OS_WIN32
    /* NTFS refuses to rename a directory with an open file beneath it. */
    wyl_fact_graph_stage_clear (&stage);
#endif
    g_assert_cmpint (g_rename (path, extra), ==, 0);
    g_assert_cmpint (g_mkdir (path, 0700), ==, 0);
  } else if (g_str_equal (kind, "links")) {
    extra = g_build_filename (fixture.root, "alias", NULL);
    g_assert_true (hard_link (fixture.path, extra));
  } else if (g_str_equal (kind, "bound")) {
    for (guint i = 0; i < 128; i++) {
      g_autofree gchar *name = g_strdup_printf ("unknown-%u", i);
      g_autofree gchar *path = wyl_fact_graph_directory_descriptive_file
            (&fixture.directory, name);
      g_assert_true (g_file_set_contents (path, "", 0, NULL));
    }
  } else {
    extra = g_str_equal (kind, "sidecar")
        ? g_strconcat (fixture.path, ".wal", NULL)
        : wyl_fact_graph_directory_descriptive_file (&fixture.directory, kind);
    g_assert_true (g_file_set_contents (extra, "", 0, NULL));
    g_assert_true (wyl_test_secure_regular_file (extra, NULL));
    if (g_str_equal (kind, "facts.duckdb.lock")) {
#ifdef G_OS_WIN32
      unprotect_dacl (extra);
#else
      g_assert_cmpint (g_chmod (extra, 0644), ==, 0);
#endif
    }
  }
  WylFactGraphRestoreInventory inventory, zero = { 0 };
  memset (&inventory, 0xff, sizeof inventory);
  g_assert_cmpint (wyl_fact_graph_directory_restore_inventory
        (&fixture.resolver, &fixture.directory, fixture.lease, NULL,
      fixture.operation_uuid, &identity, &absent, &inventory), ==,
      WYRELOG_E_POLICY);
  g_assert_cmpmem (&inventory, sizeof inventory, &zero, sizeof zero);
  if (alias != NULL)
    g_assert_true (wyl_test_remove_directory_alias (alias, NULL));
  wyl_fact_graph_stage_clear (&stage);
  copy_fixture_clear (&fixture);
}

static void
test_restore_inventory_pair (void)
{
  CopyFixture fixture;
  copy_fixture_init (&fixture);
#ifdef __APPLE__
  /* On macOS the name-only exact pair open refuses; restore inventory binds
   * a pair opened with ADR 0006 evidence instead.  Pin that refusal before
   * reporting SKIP.  restore-inventory-refusals covers a wrong main or
   * stage, an extra entry, a WAL and a second main link, unanchored and
   * anchored; retire-stage covers the accepted pair.  The
   * platform-independent argument checks run on Linux and Windows only. */
  WylFactGraphProvisionedPair *refused = NULL;
  g_assert_cmpint (wyl_fact_graph_directory_open_provisioned_pair_exact
        (&fixture.directory, "01900000-0000-7000-8000-000000000001",
      &refused), ==, WYRELOG_E_POLICY);
  g_assert_null (refused);
  copy_fixture_clear (&fixture);
  g_test_skip ("the macOS restore inventory over an evidence pair is "
      "covered by fact-graph-locator-macos (restore-inventory-refusals, "
      "remount/inventory-and-reader, remount/stale-pair) and "
      "fact-artifact-transition-posix-lens (retire-stage)");
  return;
#endif
  WylFactGraphStage stage = WYL_FACT_GRAPH_STAGE_INIT;
  g_assert_cmpint (wyl_fact_graph_directory_restore_stage_create_exact
        (&fixture.directory, fixture.operation_uuid, &stage), ==, WYRELOG_E_OK);
  WylFactArtifactInventoryIdentity identity = stage_inventory_identity (&stage);
  WylFactGraphStage provision = WYL_FACT_GRAPH_STAGE_INIT;
  const gchar *operation = "01900000-0000-7000-8000-000000000001";
  g_assert_cmpint (wyl_fact_graph_directory_stage_create_exact
        (&fixture.directory, operation, &provision), ==, WYRELOG_E_OK);
  WylFactArtifactInventoryIdentity main = stage_inventory_identity
        (&provision), absent = { 0 };
  WylFactGraphProvisionedPair *pair = NULL;
#ifdef G_OS_WIN32
  /* Windows publishes by rename; the pair is adopted from the evidence the
   * stage minted before the rename, not from a retained companion. */
  WylFactGraphWinOperationEvidence evidence = { 0 };
  g_assert_cmpint (wyl_fact_graph_stage_get_windows_operation_evidence
        (&provision, &evidence), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_stage_publish_with_evidence
        (&fixture.directory, &provision, &evidence), ==, WYRELOG_E_OK);
  g_assert_cmpint
    (wyl_fact_graph_directory_open_provisioned_pair_exact_with_evidence
        (&fixture.directory, operation, &evidence, &pair), ==, WYRELOG_E_OK);
#else
  g_assert_cmpint (wyl_fact_graph_stage_publish (&fixture.directory,
      &provision), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_directory_open_provisioned_pair_exact
        (&fixture.directory, operation, &pair), ==, WYRELOG_E_OK);
#endif
  WylFactGraphRestoreInventory inventory, zero = { 0 };
  g_assert_cmpint (wyl_fact_graph_directory_restore_inventory
        (&fixture.resolver, &fixture.directory, fixture.lease, pair,
      fixture.operation_uuid, &identity, &main, &inventory), ==, WYRELOG_E_OK);
  g_assert_true (inventory.main_present);
  g_assert_true (wyl_fact_artifact_inventory_identity_equal
        (&inventory.main_identity, &main));
  g_assert_cmpint (wyl_fact_graph_directory_restore_inventory
        (&fixture.resolver, &fixture.directory, fixture.lease, NULL,
      fixture.operation_uuid, &identity, &absent, &inventory), ==,
      WYRELOG_E_POLICY);
  g_assert_cmpmem (&inventory, sizeof inventory, &zero, sizeof zero);
  g_assert_cmpint (wyl_fact_graph_directory_restore_inventory
        (&fixture.resolver, &fixture.directory, fixture.lease, NULL,
      fixture.operation_uuid, &identity, &main, &inventory), ==,
      WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_fact_graph_directory_restore_inventory
        (&fixture.resolver, &fixture.directory, fixture.lease, pair,
      fixture.operation_uuid, &identity, &absent, &inventory), ==,
      WYRELOG_E_INVALID);
  flip_inventory_identity (&main);
  g_assert_cmpint (wyl_fact_graph_directory_restore_inventory
        (&fixture.resolver, &fixture.directory, fixture.lease, pair,
      fixture.operation_uuid, &identity, &main, &inventory), ==,
      WYRELOG_E_POLICY);
  flip_inventory_identity (&main);
  /* Another syntactically valid, secure provision companion is foreign even
   * when it has its own valid two-link provenance shape. */
  g_autofree gchar *foreign = wyl_fact_graph_directory_descriptive_file
        (&fixture.directory,
          "provision-01900000-0000-7000-8000-000000000002.sqlite");
  g_autofree gchar *alias = g_build_filename (fixture.root, "foreign", NULL);
  g_assert_true (g_file_set_contents (foreign, "", 0, NULL));
  g_assert_true (wyl_test_secure_regular_file (foreign, NULL));
  g_assert_true (hard_link (foreign, alias));
  g_assert_cmpint (wyl_fact_graph_directory_restore_inventory
        (&fixture.resolver, &fixture.directory, fixture.lease, pair,
      fixture.operation_uuid, &identity, &main, &inventory), ==,
      WYRELOG_E_POLICY);
  g_assert_cmpmem (&inventory, sizeof inventory, &zero, sizeof zero);
  wyl_fact_graph_provisioned_pair_free (pair);
  wyl_fact_graph_stage_clear (&provision);
  wyl_fact_graph_stage_clear (&stage);
  copy_fixture_clear (&fixture);
}

static void
test_restore_inventory_authority (void)
{
  CopyFixture fixture, other;
  copy_fixture_init (&fixture);
  copy_fixture_init (&other);
  WylFactGraphStage stage = WYL_FACT_GRAPH_STAGE_INIT;
  g_assert_cmpint (wyl_fact_graph_directory_restore_stage_create_exact
        (&fixture.directory, fixture.operation_uuid, &stage), ==, WYRELOG_E_OK);
  WylFactArtifactInventoryIdentity identity = stage_inventory_identity (&stage),
      absent = { 0 };
  WylFactGraphRestoreInventory inventory, zero = { 0 };
  memset (&inventory, 0xff, sizeof inventory);
  g_assert_cmpint (wyl_fact_graph_directory_restore_inventory
        (&other.resolver, &fixture.directory, other.lease, NULL,
      fixture.operation_uuid, &identity, &absent, &inventory), ==,
      WYRELOG_E_POLICY);
  g_assert_cmpmem (&inventory, sizeof inventory, &zero, sizeof zero);
  g_assert_cmpint (wyl_fact_graph_directory_restore_inventory
        (&fixture.resolver, &fixture.directory, other.lease, NULL,
      fixture.operation_uuid, &identity, &absent, &inventory), ==,
      WYRELOG_E_POLICY);
  g_assert_cmpmem (&inventory, sizeof inventory, &zero, sizeof zero);
  absent.object_bytes[15] = 1;
  g_assert_cmpint (wyl_fact_graph_directory_restore_inventory
        (&fixture.resolver, &fixture.directory, fixture.lease, NULL,
      fixture.operation_uuid, &identity, &absent, &inventory), ==,
      WYRELOG_E_INVALID);
  g_assert_cmpmem (&inventory, sizeof inventory, &zero, sizeof zero);
  wyl_fact_graph_stage_clear (&stage);
  copy_fixture_clear (&other);
  copy_fixture_clear (&fixture);
}

typedef struct
{
  CopyFixture *fixture;
  const gchar *action;
  gboolean fired;
} InventoryRace;

static wyrelog_error_t
inventory_race (const gchar *point, gpointer data)
{
  InventoryRace *race = data;
  if (strcmp (point, "restore-inventory-enumerated") != 0)
    return WYRELOG_E_OK;
  race->fired = TRUE;
  if (strcmp (race->action, "io") == 0)
    return WYRELOG_E_IO;
  if (strcmp (race->action, "metadata") == 0) {
#ifdef G_OS_WIN32
    unprotect_dacl (race->fixture->path);
#else
    g_assert_cmpint (g_chmod (race->fixture->path, 0640), ==, 0);
#endif
  } else if (strcmp (race->action, "content") == 0) {
#ifdef G_OS_WIN32
    /* Same size: only the stage's own times can show this rewrite. */
    wait_for_clock_tick ();
#endif
    corrupt_first_byte (race->fixture->path);
  } else if (strcmp (race->action, "directory") == 0) {
    g_autofree gchar *path = wyl_fact_graph_directory_descriptive_path
          (&race->fixture->directory);
#ifdef G_OS_WIN32
    /* NTFS refuses to rename a directory while the observation holds entries
     * beneath it open, so the replacement cannot happen here; weakening the
     * graph directory's DACL is the authority change that can. */
    unprotect_dacl (path);
#else
    g_autofree gchar *old = g_strconcat (path, "-old", NULL);
    g_assert_cmpint (g_rename (path, old), ==, 0);
    g_assert_cmpint (g_mkdir (path, 0700), ==, 0);
#endif
  } else {
    g_autofree gchar *path = wyl_fact_graph_directory_descriptive_file
          (&race->fixture->directory, "facts.duckdb.lock");
#ifdef G_OS_WIN32
    /* The lock was not listed, so only the directory's times can show it. */
    wait_for_clock_tick ();
#endif
    g_assert_true (g_file_set_contents (path, "changed", 7, NULL));
    g_assert_true (wyl_test_secure_regular_file (path, NULL));
  }
  return WYRELOG_E_OK;
}

static void
test_restore_inventory_race (gconstpointer data)
{
  CopyFixture fixture;
  copy_fixture_init (&fixture);
  WylFactGraphStage stage = WYL_FACT_GRAPH_STAGE_INIT;
  g_assert_cmpint (wyl_fact_graph_directory_restore_stage_create_exact
        (&fixture.directory, fixture.operation_uuid, &stage), ==, WYRELOG_E_OK);
  stage_write_all (&stage, "payload", 7);
  WylFactArtifactInventoryIdentity identity = stage_inventory_identity (&stage),
      absent = { 0 };
  InventoryRace race = { &fixture, data, FALSE };
  fixture.directory.checkpoint = inventory_race;
  fixture.directory.checkpoint_data = &race;
  WylFactGraphRestoreInventory inventory, zero = { 0 };
  memset (&inventory, 0xff, sizeof inventory);
  g_assert_cmpint (wyl_fact_graph_directory_restore_inventory
        (&fixture.resolver, &fixture.directory, fixture.lease, NULL,
      fixture.operation_uuid, &identity, &absent, &inventory), ==,
      strcmp (data, "io") == 0 ? WYRELOG_E_IO : WYRELOG_E_POLICY);
  g_assert_true (race.fired);
  g_assert_cmpmem (&inventory, sizeof inventory, &zero, sizeof zero);
  fixture.directory.checkpoint = NULL;
  wyl_fact_graph_stage_clear (&stage);
  copy_fixture_clear (&fixture);
}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/fact-offline-restore-stage/inventory/success",
      test_restore_inventory);
  g_test_add_func ("/fact-offline-restore-stage/inventory/authority",
      test_restore_inventory_authority);
  g_test_add_func ("/fact-offline-restore-stage/inventory/pair",
      test_restore_inventory_pair);
  static const gchar *inventory_cases[] = {
    "unknown", "restore-01900000-0000-7000-8000-000000000001.duckdb",
    "provision-01900000-0000-7000-8000-000000000001.sqlite",
    "sidecar", "facts.duckdb.wal", "facts.duckdb.lock", "facts.duckdb",
    "identity", "mode", "links", "symlink", "fifo", "directory", "bound",
  };
  for (guint i = 0; i < G_N_ELEMENTS (inventory_cases); i++) {
    g_autofree gchar *name = g_strconcat
          ("/fact-offline-restore-stage/inventory/reject-", inventory_cases[i],
            NULL);
    g_test_add_data_func (name, inventory_cases[i],
        test_restore_inventory_rejects);
  }
  static const gchar *inventory_races[] = {
    "metadata", "content", "directory", "lock", "io",
  };
  for (guint i = 0; i < G_N_ELEMENTS (inventory_races); i++) {
    g_autofree gchar *name = g_strconcat
          ("/fact-offline-restore-stage/inventory/race-", inventory_races[i],
            NULL);
    g_test_add_data_func (name, inventory_races[i], test_restore_inventory_race);
  }
  g_test_add_func ("/fact-offline-restore-stage/create-write-finalize-collision",
      test_create_write_finalize_and_collision);
  g_test_add_func ("/fact-offline-restore-stage/reopen-read-only",
      test_restore_stage_reader_reopen_read_only);
  g_test_add_func ("/fact-offline-restore-stage/reader-verify-content",
      test_restore_stage_reader_verify_content);
  g_test_add_func ("/fact-offline-restore-stage/post-create-orphan",
      test_post_create_failure_leaves_unrecoverable_orphan);
  g_test_add_func ("/fact-offline-restore-stage/sidecar-create-race",
      test_sidecar_appearing_during_create_is_rejected);
  g_test_add_func ("/fact-offline-restore-stage/substitute-fails-closed",
      test_stage_substitution_rejects_write_and_finalize);
  g_test_add_func ("/fact-offline-restore-stage/no-generic-transition",
      test_raw_restore_stage_cannot_publish_or_abort);
  g_test_add_func ("/fact-offline-restore-stage/short-not-finalized",
      test_short_stage_cannot_finalize);
  g_test_add_func ("/fact-offline-restore-stage/external-truncate",
      test_external_truncation_cannot_finalize);
  g_test_add_func ("/fact-offline-restore-stage/same-size-corruption",
      test_same_size_corruption_cannot_finalize);
  g_test_add_func ("/fact-offline-restore-stage/duckdb-sidecars",
      test_restore_stage_rejects_duckdb_sidecars);
  g_test_add_func ("/fact-offline-restore-stage/binary-stream-owned-checksum",
      test_binary_stream_and_owned_checksum);
  g_test_add_func ("/fact-offline-restore-stage/malformed-checksum",
      test_malformed_checksums_do_not_create_stage);
  g_test_add_func ("/fact-offline-restore-stage/wrong-stream-digest",
      test_wrong_stream_digest_is_terminal);
  g_test_add_func ("/fact-offline-restore-stage/invalid-finalize-terminal",
      test_invalid_finalize_arguments_are_terminal);
  static const CopyFaultCase faults[] = {
    { "io-before", "restore-stage-before-readback", COPY_FAULT_IO,
      WYRELOG_E_IO },
    { "io-during", "restore-stage-readback-chunk", COPY_FAULT_IO,
      WYRELOG_E_IO },
    { "io-after", "restore-stage-readback-complete", COPY_FAULT_IO,
      WYRELOG_E_IO },
    { "corrupt-before", "restore-stage-before-readback", COPY_FAULT_CORRUPT,
      WYRELOG_E_POLICY },
    { "truncate-during", "restore-stage-readback-chunk", COPY_FAULT_TRUNCATE,
      WYRELOG_E_POLICY },
    { "grow-during", "restore-stage-readback-chunk", COPY_FAULT_GROW,
      WYRELOG_E_POLICY },
    { "grow-after", "restore-stage-readback-complete", COPY_FAULT_GROW,
      WYRELOG_E_POLICY },
    { "substitute-after", "restore-stage-readback-complete",
      COPY_FAULT_SUBSTITUTE, WYRELOG_E_POLICY },
  };
  for (guint i = 0; i < G_N_ELEMENTS (faults); i++) {
    g_autofree gchar *path = g_strconcat ("/fact-offline-restore-stage/",
            faults[i].name, NULL);
    g_test_add_data_func (path, &faults[i], test_readback_fault);
  }
  return wyl_test_normalize_exit_status (g_test_run ());
}
