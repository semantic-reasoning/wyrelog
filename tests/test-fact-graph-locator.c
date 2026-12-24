/* SPDX-License-Identifier: GPL-3.0-or-later */
#if !defined(_WIN32) && !defined(_XOPEN_SOURCE)
#define _XOPEN_SOURCE 700
#endif
/* Strict X/Open mode hides struct stat's st_mtimespec/st_ctimespec on Apple
 * SDKs; the library under test is built with the Darwin names visible. */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif
#include "test-exit-status.h"
#include <glib.h>
#include <glib/gstdio.h>

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#ifndef G_OS_WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "fact/graph-locator-private.h"
#include "fact/artifact-stat-change-test-private.h"
#include "fact/root-writer-lease-private.h"

typedef struct
{
  const gchar *plain;
  const gchar *encoded;
} EncodingVector;

static void
test_encoding_vectors (void)
{
  static const EncodingVector vectors[] = {
    {"", "v1-"},
    {".", "v1-5o"},
    {"..", "v1-5on0"},
    {"a/b\\c", "v1-c4nm4n33"},
    {"tenant-a", "v1-ehimsobeegmm2"},
    {"A", "v1-84"},
    {"a", "v1-c4"},
    {"a:b", "v1-c4t64"},
    {"foo.", "v1-cpnmubg"},
    {"é", "v1-oekg"},
    {"雪", "v1-t6dqk"},
  };

  for (gsize i = 0; i < G_N_ELEMENTS (vectors); i++) {
    g_autofree gchar *encoded = NULL;
    g_autofree gchar *decoded = NULL;

    g_assert_cmpint (wyl_fact_graph_component_encode (vectors[i].plain,
        &encoded), ==, WYRELOG_E_OK);
    g_assert_cmpstr (encoded, ==, vectors[i].encoded);
    g_assert_cmpstr (encoded, !=, ".");
    g_assert_cmpstr (encoded, !=, "..");
    g_assert_null (strchr (encoded, G_DIR_SEPARATOR));
    g_assert_null (strpbrk (encoded, ".:"));
    for (const gchar * p = encoded; *p != '\0'; p++)
      g_assert_false (g_ascii_isupper (*p));

    g_assert_cmpint (wyl_fact_graph_component_decode (encoded, &decoded), ==,
        WYRELOG_E_OK);
    g_assert_cmpstr (decoded, ==, vectors[i].plain);
  }
}

static void
test_encoding_is_collision_free_for_candidates (void)
{
  static const gchar *values[] = {
    "", ".", "..", "/", "_", "-", "a", "A", "aa", "a/a",
    "v1-61", "é", "é",
  };
  g_autoptr (GHashTable) seen =
      g_hash_table_new_full (g_str_hash, g_str_equal, g_free, NULL);

  for (gsize i = 0; i < G_N_ELEMENTS (values); i++) {
    gchar *encoded = NULL;
    g_assert_cmpint (wyl_fact_graph_component_encode (values[i], &encoded), ==,
        WYRELOG_E_OK);
    g_assert_true (g_hash_table_add (seen, encoded));
  }
}

static void
test_encoding_long_value (void)
{
  g_autofree gchar *plain = g_strnfill (4096, 'x');
  g_autofree gchar *encoded = NULL;
  g_autofree gchar *decoded = NULL;

  g_assert_cmpint (wyl_fact_graph_component_encode (plain, &encoded), ==,
      WYRELOG_E_OK);
  g_assert_cmpuint (strlen (encoded), ==, 3 + (4096 * 8 + 4) / 5);
  g_assert_cmpint (wyl_fact_graph_component_decode (encoded, &decoded), ==,
      WYRELOG_E_OK);
  g_assert_cmpstr (decoded, ==, plain);
}

static void
test_decoder_rejects_noncanonical_components (void)
{
  static const gchar *invalid[] = {
    NULL, "", "v0-a", "v1-0", "v1-000", "v1-000000", "v1-w",
    "v1-A4", "v1-c5", "v1-00", "v1-vs", "v1-/", "v1-c4=", ".", "..",
  };

  for (gsize i = 0; i < G_N_ELEMENTS (invalid); i++) {
    g_autofree gchar *decoded = (gchar *) 0x1;
    g_assert_cmpint (wyl_fact_graph_component_decode (invalid[i], &decoded), ==,
        WYRELOG_E_INVALID);
    g_assert_null (decoded);
  }
}

#ifndef G_OS_WIN32
/* #1348: a filesystem may change a file's allocation with no write at all.
 * XFS trims speculative preallocation past EOF in the background after a
 * file that was reopened and appended is closed, so st_blocks drops some
 * time later while size, mtime and ctime stay put.  Change detection must
 * not read that as a change, and must still see every real one. */
#ifdef __APPLE__
#define TEST_STAT_MTIME_NSEC(st) ((st).st_mtimespec.tv_nsec)
#define TEST_STAT_CTIME_NSEC(st) ((st).st_ctimespec.tv_nsec)
#else
#define TEST_STAT_MTIME_NSEC(st) ((st).st_mtim.tv_nsec)
#define TEST_STAT_CTIME_NSEC(st) ((st).st_ctim.tv_nsec)
#endif

static struct stat
allocation_probe_stat (void)
{
  g_autofree gchar *dir = g_dir_make_tmp ("wyl-1348-stat-XXXXXX", NULL);
  g_assert_nonnull (dir);
  g_autofree gchar *path = g_build_filename (dir, "artifact", NULL);
  g_assert_true (g_file_set_contents (path, "content", -1, NULL));
  struct stat st;
  g_assert_cmpint (g_stat (path, &st), ==, 0);
  g_assert_cmpint (g_unlink (path), ==, 0);
  g_assert_cmpint (g_rmdir (dir), ==, 0);
  return st;
}

static void
test_restore_inventory_stat_ignores_allocation (void)
{
  struct stat base = allocation_probe_stat ();
  struct stat other = base;
  g_assert_true (wyl_fact_graph_restore_inventory_same_stat_for_test (&base,
      &other));

  other.st_blocks += 1280;
  g_assert_true (wyl_fact_graph_restore_inventory_same_stat_for_test (&base,
      &other));

  other = base;
  TEST_STAT_MTIME_NSEC (other) ^= 1;
  g_assert_false (wyl_fact_graph_restore_inventory_same_stat_for_test (&base,
      &other));
  other = base;
  TEST_STAT_CTIME_NSEC (other) ^= 1;
  g_assert_false (wyl_fact_graph_restore_inventory_same_stat_for_test (&base,
      &other));
  other = base;
  other.st_size += 1;
  g_assert_false (wyl_fact_graph_restore_inventory_same_stat_for_test (&base,
      &other));
  other = base;
  other.st_ino += 1;
  g_assert_false (wyl_fact_graph_restore_inventory_same_stat_for_test (&base,
      &other));
}
#endif

static void
test_owner_mode_contract (void)
{
  g_assert_true (wyl_fact_graph_owner_mode_is_secure_for_test (0700, 1000,
      1000, 0700));
  g_assert_false (wyl_fact_graph_owner_mode_is_secure_for_test (0700, 1001,
      1000, 0700));
  g_assert_false (wyl_fact_graph_owner_mode_is_secure_for_test (01700, 1000,
      1000, 0700));
  g_assert_false (wyl_fact_graph_owner_mode_is_secure_for_test (0750, 1000,
      1000, 0700));
}

static void
test_locator_round_trip (void)
{
  WylFactGraphLocator locator = { 0 };
  g_autofree gchar *relative = NULL;
  g_autofree gchar *path = NULL;
  const gchar *expected_relative = "v1-ehimsobeegnuj6ta/v1-5on2urrichin4so";
  g_autofree gchar *expected_path = NULL;

  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant/雪",
      "../orders"), ==, WYRELOG_E_OK);
  g_assert_cmpuint (locator.version, ==, WYL_FACT_GRAPH_PATH_VERSION);
  g_assert_cmpstr (locator.tenant_component, ==, "v1-ehimsobeegnuj6ta");
  g_assert_cmpstr (locator.graph_component, ==, "v1-5on2urrichin4so");

  relative = wyl_fact_graph_locator_relative_dir (&locator);
  path = wyl_fact_graph_locator_descriptive_path ("/facts", &locator);
  expected_path = g_build_filename ("/facts", "v1-ehimsobeegnuj6ta",
          "v1-5on2urrichin4so", NULL);
  g_assert_cmpstr (relative, ==, expected_relative);
  g_assert_true (wyl_fact_graph_relative_path_is_valid (relative));
  g_assert_cmpstr (path, ==, expected_path);

  wyl_fact_graph_locator_clear (&locator);
  g_assert_null (locator.tenant_component);
  g_assert_null (locator.graph_component);
}

static void
test_locator_rejects_manually_tampered_components (void)
{
  static const gchar *tampered[] = {
    "..", "../../escape", "v1-C4", "v1-c5", "v1-a/b", "v0-a",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (tampered); i++) {
    WylFactGraphLocator locator = {
      .version = WYL_FACT_GRAPH_PATH_VERSION,
      .tenant_component = (gchar *) "v1-ehimsobk",
      .graph_component = (gchar *) tampered[i],
    };
    g_autofree gchar *relative = wyl_fact_graph_locator_relative_dir (&locator);
    g_assert_null (relative);
  }
}

#ifndef G_OS_WIN32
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

static gint
count_open_fds (void)
{
  long limit = sysconf (_SC_OPEN_MAX);
  if (limit < 0 || limit > 4096)
    limit = 4096;
  gint count = 0;
  for (gint fd = 0; fd < limit; fd++) {
    errno = 0;
    if (fcntl (fd, F_GETFD) >= 0 || errno != EBADF)
      count++;
  }
  return count;
}

static gchar *
make_root (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *created =
      g_dir_make_tmp ("wyl-graph-resolver-XXXXXX", &error);
  g_assert_no_error (error);
  g_assert_nonnull (created);
  gchar *root = realpath (created, NULL);
  if (root == NULL) {
    gint saved_errno = errno;
    (void) g_rmdir (created);
    g_set_error (&error, G_FILE_ERROR, g_file_error_from_errno (saved_errno),
        "Failed to resolve temporary directory '%s': %s", created,
        g_strerror (saved_errno));
  }
  g_assert_no_error (error);
  g_assert_nonnull (root);
  g_assert_cmpint (g_chmod (root, 0700), ==, 0);
  return root;
}

static void
test_posix_resolver_creates_validated_graph (void)
{
  g_autofree gchar *root = make_root ();
  WylFactGraphLocator locator = { 0 };
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;

  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant/a",
      "../graph"), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &graph), ==, WYRELOG_E_OK);
  g_autofree gchar *path = wyl_fact_graph_directory_descriptive_path (&graph);
  g_assert_true (g_file_test (path, G_FILE_TEST_IS_DIR));
  g_assert_true (g_str_has_prefix (path, root));

  wyl_fact_graph_directory_clear (&graph);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
}

static void
test_posix_resolver_rejects_symlinked_components (void)
{
  g_autofree gchar *outer = make_root ();
  g_autofree gchar *real_root = g_build_filename (outer, "real", NULL);
  g_autofree gchar *root_link = g_build_filename (outer, "root-link", NULL);
  g_assert_cmpint (g_mkdir (real_root, 0700), ==, 0);
  g_assert_cmpint (symlink (real_root, root_link), ==, 0);
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  g_assert_cmpint (wyl_fact_graph_resolver_open (root_link, &resolver), ==,
      WYRELOG_E_POLICY);
  g_autofree gchar *real_child = g_build_filename (real_root, "child", NULL);
  g_autofree gchar *linked_child = g_build_filename (root_link, "child", NULL);
  g_assert_cmpint (g_mkdir (real_child, 0700), ==, 0);
  g_assert_cmpint (wyl_fact_graph_resolver_open (linked_child, &resolver), ==,
      WYRELOG_E_POLICY);

  g_autofree gchar *root = make_root ();
  WylFactGraphLocator locator = { 0 };
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant", "graph"),
      ==, WYRELOG_E_OK);
  g_autofree gchar *tenant = g_build_filename (root,
          locator.tenant_component, NULL);
  g_assert_cmpint (symlink (outer, tenant), ==, 0);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, FALSE, &graph), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (g_remove (tenant), ==, 0);
  g_assert_cmpint (g_mkdir (tenant, 0700), ==, 0);
  g_autofree gchar *graph_path = g_build_filename (tenant,
          locator.graph_component, NULL);
  g_assert_cmpint (symlink (outer, graph_path), ==, 0);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, FALSE, &graph), ==, WYRELOG_E_POLICY);

  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
  remove_tree (outer);
}

static void
test_posix_resolver_rejects_root_replacement (void)
{
  g_autofree gchar *root = make_root ();
  g_autofree gchar *old_root = g_strdup_printf ("%s-old", root);
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant", "graph"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (g_rename (root, old_root), ==, 0);
  g_assert_cmpint (g_mkdir (root, 0700), ==, 0);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &graph), ==, WYRELOG_E_POLICY);

  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
  remove_tree (old_root);
}

static void
test_posix_resolver_rejects_wrong_type_and_mode (void)
{
  g_autofree gchar *root = make_root ();
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant", "graph"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (g_chmod (root, 0750), ==, 0);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_POLICY);
  g_assert_cmpint (g_chmod (root, 01700), ==, 0);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_POLICY);
  g_assert_cmpint (g_chmod (root, 0700), ==, 0);
  g_autofree gchar *tenant = g_build_filename (root,
          locator.tenant_component, NULL);
  g_assert_true (g_file_set_contents (tenant, "x", 1, NULL));
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, FALSE, &graph), ==, WYRELOG_E_POLICY);

  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
}

static void
test_posix_resolver_component_length_boundaries (void)
{
  g_autofree gchar *root = make_root ();
  g_autofree gchar *graph_id = g_strnfill (128, 'G');
  g_autofree gchar *long_tenant = g_strnfill (300, 't');
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant", graph_id),
      ==, WYRELOG_E_OK);
  g_assert_cmpuint (strlen (locator.graph_component), ==, 208);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &graph), ==, WYRELOG_E_OK);
  wyl_fact_graph_directory_clear (&graph);
  wyl_fact_graph_locator_clear (&locator);

  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, long_tenant,
      "graph"), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &graph), ==, WYRELOG_E_POLICY);
  wyl_fact_graph_locator_clear (&locator);
  wyl_fact_graph_resolver_clear (&resolver);
  remove_tree (root);
}

static void
test_posix_resolver_stages_and_publishes_durably (void)
{
  g_autofree gchar *root = make_root ();
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphStage stage = WYL_FACT_GRAPH_STAGE_INIT;
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant", "graph"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &graph), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_directory_stage_create (&graph,
      "facts.duckdb", &stage), ==, WYRELOG_E_OK);
  g_assert_cmpint (write (stage.fd, "duck", 4), ==, 4);
  g_assert_cmpint (wyl_fact_graph_stage_sync (&stage), ==, WYRELOG_E_OK);
  g_autofree gchar *final_path =
      wyl_fact_graph_directory_descriptive_file (&graph, "facts.duckdb");
  g_assert_false (g_file_test (final_path, G_FILE_TEST_EXISTS));
  g_assert_cmpint (wyl_fact_graph_stage_publish (&graph, &stage), ==,
      WYRELOG_E_OK);
  g_assert_true (g_file_test (final_path, G_FILE_TEST_IS_REGULAR));

  gint fd = -1;
  g_assert_cmpint (wyl_fact_graph_directory_open_file (&graph,
      "facts.duckdb", FALSE, &fd), ==, WYRELOG_E_OK);
  gchar buf[5] = { 0 };
  g_assert_cmpint (read (fd, buf, 4), ==, 4);
  g_assert_cmpstr (buf, ==, "duck");
  close (fd);

  wyl_fact_graph_stage_clear (&stage);
  wyl_fact_graph_directory_clear (&graph);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
}

static void
test_posix_resolver_stage_abort_and_final_substitution (void)
{
  g_autofree gchar *root = make_root ();
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphStage stage = WYL_FACT_GRAPH_STAGE_INIT;
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant", "graph"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &graph), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_directory_stage_create (&graph,
      "facts.duckdb", &stage), ==, WYRELOG_E_OK);
  g_autofree gchar *final_path =
      wyl_fact_graph_directory_descriptive_file (&graph, "facts.duckdb");
  g_assert_false (g_file_test (final_path, G_FILE_TEST_EXISTS));
  g_assert_cmpint (wyl_fact_graph_stage_abort (&graph, &stage), ==,
      WYRELOG_E_OK);
  g_assert_false (g_file_test (final_path, G_FILE_TEST_EXISTS));

  g_autofree gchar *outside = g_build_filename (root, "outside", NULL);
  g_assert_true (g_file_set_contents (outside, "outside", -1, NULL));
  g_assert_cmpint (g_chmod (outside, 0600), ==, 0);
  g_assert_cmpint (symlink (outside, final_path), ==, 0);
  gint fd = -1;
  g_assert_cmpint (wyl_fact_graph_directory_open_file (&graph,
      "facts.duckdb", FALSE, &fd), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (fd, ==, -1);
  g_assert_cmpint (wyl_fact_graph_directory_secure_file_mode (&graph,
      "facts.duckdb"), ==, WYRELOG_E_POLICY);

  wyl_fact_graph_stage_clear (&stage);
  wyl_fact_graph_directory_clear (&graph);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
}

static void
test_posix_resolver_rejects_graph_replacement_and_file_mode (void)
{
  g_autofree gchar *root = make_root ();
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant", "graph"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &graph), ==, WYRELOG_E_OK);
  g_autofree gchar *graph_path =
      wyl_fact_graph_directory_descriptive_path (&graph);
  g_autofree gchar *old_graph = g_strdup_printf ("%s-old", graph_path);
  g_assert_cmpint (g_rename (graph_path, old_graph), ==, 0);
  g_assert_cmpint (g_mkdir (graph_path, 0700), ==, 0);
  WylFactGraphStage stage = WYL_FACT_GRAPH_STAGE_INIT;
  g_assert_cmpint (wyl_fact_graph_directory_stage_create (&graph,
      "facts.duckdb", &stage), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (g_rmdir (graph_path), ==, 0);
  g_assert_cmpint (g_rename (old_graph, graph_path), ==, 0);

  g_autofree gchar *file = g_build_filename (graph_path, "facts.duckdb",
          NULL);
  g_assert_true (g_file_set_contents (file, "db", 2, NULL));
  g_assert_cmpint (g_chmod (file, 0640), ==, 0);
  gint fd = -1;
  g_assert_cmpint (wyl_fact_graph_directory_open_file (&graph,
      "facts.duckdb", FALSE, &fd), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (fd, ==, -1);
  g_assert_cmpint (wyl_fact_graph_directory_secure_file_mode (&graph,
      "facts.duckdb"), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_directory_open_file (&graph,
      "facts.duckdb", FALSE, &fd), ==, WYRELOG_E_OK);
  g_assert_cmpint (close (fd), ==, 0);

  wyl_fact_graph_stage_clear (&stage);
  wyl_fact_graph_directory_clear (&graph);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
}

static void
test_posix_resolver_never_overwrites_final_or_replaced_stage (void)
{
  g_autofree gchar *root = make_root ();
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphStage stage = WYL_FACT_GRAPH_STAGE_INIT;
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant", "graph"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &graph), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_directory_stage_create (&graph,
      "facts.duckdb", &stage), ==, WYRELOG_E_OK);
  g_autofree gchar *final_path =
      wyl_fact_graph_directory_descriptive_file (&graph, "facts.duckdb");
  g_assert_true (g_file_set_contents (final_path, "foreign", -1, NULL));
  g_assert_cmpint (g_chmod (final_path, 0600), ==, 0);
  g_assert_cmpint (wyl_fact_graph_stage_publish (&graph, &stage), ==,
      WYRELOG_E_POLICY);
  g_autofree gchar *contents = NULL;
  g_assert_true (g_file_get_contents (final_path, &contents, NULL, NULL));
  g_assert_cmpstr (contents, ==, "foreign");
  g_assert_cmpint (g_remove (final_path), ==, 0);

  g_autofree gchar *graph_path =
      wyl_fact_graph_directory_descriptive_path (&graph);
  g_autofree gchar *stage_path = g_build_filename (graph_path,
          stage.stage_basename, NULL);
  g_assert_cmpint (g_remove (stage_path), ==, 0);
  g_assert_true (g_file_set_contents (stage_path, "replacement", -1, NULL));
  g_assert_cmpint (g_chmod (stage_path, 0600), ==, 0);
  g_assert_cmpint (wyl_fact_graph_stage_publish (&graph, &stage), ==,
      WYRELOG_E_POLICY);
  g_assert_false (g_file_test (final_path, G_FILE_TEST_EXISTS));

  wyl_fact_graph_stage_clear (&stage);
  wyl_fact_graph_directory_clear (&graph);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
}

static const gchar exact_operation_uuid[] =
    "01890f47-3c4b-7cc2-b8c4-dc0c0c070544";

typedef struct
{
  const gchar *stage_path;
  const gchar *backup_path;
  gboolean fired;
} ExactStageReplacement;

typedef struct
{
  const gchar *final_path;
  const gchar *backup_path;
  gboolean fired;
} ExactFinalReplacement;

typedef struct
{
  const gchar *point;
  gboolean fired;
} ExactStageFault;

static wyrelog_error_t
fail_exact_stage_checkpoint_once (const gchar *point, gpointer user_data)
{
  ExactStageFault *fault = user_data;
  if (!fault->fired && g_strcmp0 (point, fault->point) == 0) {
    fault->fired = TRUE;
    return WYRELOG_E_IO;
  }
  return WYRELOG_E_OK;
}

typedef struct
{
  const gchar *main_path;
  const gchar *companion_path;
  gboolean fired;
} RestoreShapeSwap;

static wyrelog_error_t
link_after_restore_shape_classification (const gchar *point,
    gpointer user_data)
{
  RestoreShapeSwap *swap = user_data;
  if (!swap->fired && g_strcmp0 (point,
      "restore-post-publish-classified") == 0) {
    swap->fired = TRUE;
    g_assert_cmpint (link (swap->main_path, swap->companion_path), ==, 0);
  }
  return WYRELOG_E_OK;
}

typedef struct
{
  const gchar *target_path;
  const gchar *backup_path;
  gboolean fired;
} RestoreOldNameSwap;

static wyrelog_error_t
replace_restore_old_name_before_unlink (const gchar *point,
    gpointer user_data)
{
  RestoreOldNameSwap *swap = user_data;
  if (!swap->fired && g_strcmp0 (point,
      "restore-selected-before-old-unlink") == 0) {
    swap->fired = TRUE;
    g_assert_cmpint (g_rename (swap->target_path, swap->backup_path), ==, 0);
    g_assert_true (g_file_set_contents (swap->target_path, "foreign", -1,
        NULL));
    g_assert_cmpint (g_chmod (swap->target_path, 0600), ==, 0);
  }
  return WYRELOG_E_OK;
}

static wyrelog_error_t
replace_exact_stage_name (const gchar *point, gpointer user_data)
{
  ExactStageReplacement *replacement = user_data;
  if (g_strcmp0 (point, "stage-validated") != 0)
    return WYRELOG_E_OK;
  g_assert_false (replacement->fired);
  replacement->fired = TRUE;
  g_assert_cmpint (g_rename (replacement->stage_path, replacement->backup_path),
      ==, 0);
  g_assert_true (g_file_set_contents (replacement->stage_path, "foreign", -1,
      NULL));
  g_assert_cmpint (g_chmod (replacement->stage_path, 0600), ==, 0);
  return WYRELOG_E_OK;
}

static wyrelog_error_t
replace_exact_final_after_sync (const gchar *point, gpointer user_data)
{
  ExactFinalReplacement *replacement = user_data;
  if (g_strcmp0 (point, "stage-parent-synced") != 0)
    return WYRELOG_E_OK;
  g_assert_false (replacement->fired);
  replacement->fired = TRUE;
  g_assert_cmpint (g_rename (replacement->final_path, replacement->backup_path),
      ==, 0);
  g_assert_true (g_file_set_contents (replacement->final_path, "foreign", -1,
      NULL));
  g_assert_cmpint (g_chmod (replacement->final_path, 0600), ==, 0);
  return WYRELOG_E_OK;
}

typedef struct
{
  const gchar *point;
  const gchar *path;
  const gchar *backup_path;
  gboolean fired;
} ProvisionedFinalReplacement;

static wyrelog_error_t
replace_provisioned_name (const gchar *point, gpointer user_data)
{
  ProvisionedFinalReplacement *replacement = user_data;
  if (g_strcmp0 (point, replacement->point) != 0)
    return WYRELOG_E_OK;
  g_assert_false (replacement->fired);
  replacement->fired = TRUE;
  g_assert_cmpint (g_rename (replacement->path, replacement->backup_path),
      ==, 0);
  g_assert_true (g_file_set_contents (replacement->path, "foreign", -1, NULL));
  g_assert_cmpint (g_chmod (replacement->path, 0600), ==, 0);
  return WYRELOG_E_OK;
}

#ifdef __APPLE__
static wyrelog_error_t
record_unexpected_provisioned_checkpoint (const gchar *point,
    gpointer user_data)
{
  gboolean *fired = user_data;
  (void) point;
  *fired = TRUE;
  return WYRELOG_E_IO;
}
#endif

/* BASE with its object moved so the result equals neither BASE nor AVOID.
 * Objects are inodes the filesystem allocates, so BASE's successor can be
 * another live identity: when a new main's inode is the old main's minus
 * one, a plain increment hands the opener the old identity, which it refuses
 * as INVALID before it reaches the POLICY under test (#1408). */
static WylFactArtifactInventoryIdentity
perturbed_identity (const WylFactArtifactInventoryIdentity *base,
    const WylFactArtifactInventoryIdentity *avoid)
{
  WylFactArtifactInventoryIdentity wrong = *base;
  do
    wrong.object++;
  while (wrong.object == 0
      || (avoid != NULL
      && wyl_fact_artifact_inventory_identity_equal (&wrong, avoid)));
  return wrong;
}

static void
create_provisioned_pair (const gchar *stage_path, const gchar *final_path)
{
  g_assert_true (g_file_set_contents (stage_path, "held", -1, NULL));
  g_assert_cmpint (g_chmod (stage_path, 0600), ==, 0);
  g_assert_cmpint (link (stage_path, final_path), ==, 0);
}
#ifdef __APPLE__

static const gchar darwin_restore_uuid[] =
    "01890f47-3c4b-7cc2-b8c4-dc0c0c070546";
static const gchar darwin_replacement_uuid[] =
    "01890f47-3c4b-7cc2-b8c4-dc0c0c070547";

/* The fixture holds a Linux-shaped provisioned pair that Linux would accept
 * as READY_MAIN.  On macOS the name-only witness opener refuses it for
 * good: a Darwin main is proved by ADR 0006 evidence through
 * wyl_fact_graph_provisioned_restore_witness_open_with_evidence, which
 * test-fact-graph-locator-macos covers for both READY_MAIN and
 * RETAINED_ROLLBACK (#1303 U3, U5-1).  The name-only dual witness,
 * post-publish shape, companion link and selected cleanup refuse on macOS
 * for good too: a Darwin restore has no companion link, binds the new main
 * by replacement evidence and proves its post-publish state through the
 * wyl_fact_graph_restore_darwin_* entry points, all covered by
 * test-fact-graph-locator-macos. */
typedef struct
{
  gchar *root;
  WylFactRootWriterLease *lease;
  WylFactGraphResolver resolver;
  WylFactGraphLocator locator;
  WylFactGraphDirectory graph;
  gchar *companion;
  gchar *main_path;
  gchar *replacement;
  WylFactArtifactInventoryIdentity old_main;
  WylFactArtifactInventoryIdentity new_main;
} DarwinRestoreFixture;

static void
darwin_restore_fixture_init (DarwinRestoreFixture *f)
{
  *f = (DarwinRestoreFixture) {
    .resolver = WYL_FACT_GRAPH_RESOLVER_INIT,
    .graph = WYL_FACT_GRAPH_DIRECTORY_INIT,
  };
  f->root = make_root ();
  g_assert_cmpint (wyl_fact_root_writer_lease_acquire (f->root, &f->lease),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_locator_init (&f->locator, "tenant",
      "graph"), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (f->root, &f->resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&f->resolver,
      &f->locator, TRUE, &f->graph), ==, WYRELOG_E_OK);
  g_autofree gchar *graph_path =
      wyl_fact_graph_directory_descriptive_path (&f->graph);
  f->companion = g_build_filename (graph_path,
          "provision-01890f47-3c4b-7cc2-b8c4-dc0c0c070544.sqlite", NULL);
  f->main_path = g_build_filename (graph_path, "facts.duckdb", NULL);
  f->replacement = g_build_filename (graph_path,
          "provision-01890f47-3c4b-7cc2-b8c4-dc0c0c070547.sqlite", NULL);
  create_provisioned_pair (f->companion, f->main_path);
  GStatBuf st = { 0 };
  g_assert_cmpint (g_stat (f->main_path, &st), ==, 0);
  f->old_main = (WylFactArtifactInventoryIdentity) {
    .domain = (guint64) st.st_dev, .object = (guint64) st.st_ino,
  };
  f->new_main = f->old_main;
  f->new_main.object++;
}

static void
darwin_restore_fixture_clear (DarwinRestoreFixture *f)
{
  /* A refused entry point leaves the pair exactly as provisioned. */
  GStatBuf st = { 0 };
  g_assert_cmpint (g_stat (f->main_path, &st), ==, 0);
  g_assert_cmpuint ((guint64) st.st_ino, ==, f->old_main.object);
  g_assert_cmpuint (st.st_nlink, ==, 2);
  g_assert_cmpint (g_stat (f->companion, &st), ==, 0);
  g_assert_cmpuint ((guint64) st.st_ino, ==, f->old_main.object);
  g_assert_false (g_file_test (f->replacement, G_FILE_TEST_EXISTS));
  wyl_fact_graph_directory_clear (&f->graph);
  wyl_fact_graph_resolver_clear (&f->resolver);
  wyl_fact_graph_locator_clear (&f->locator);
  g_clear_pointer (&f->lease, wyl_fact_root_writer_lease_release);
  remove_tree (f->root);
  g_free (f->replacement);
  g_free (f->main_path);
  g_free (f->companion);
  g_free (f->root);
}
#endif

static void
test_posix_resolver_open_provisioned_final_exact (void)
{
  g_autofree gchar *root = make_root ();
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphRegularFile final = WYL_FACT_GRAPH_REGULAR_FILE_INIT;
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant", "graph"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &graph), ==, WYRELOG_E_OK);
  g_autofree gchar *graph_path =
      wyl_fact_graph_directory_descriptive_path (&graph);
  g_autofree gchar *stage_path = g_build_filename (graph_path,
          "provision-01890f47-3c4b-7cc2-b8c4-dc0c0c070544.sqlite", NULL);
  g_autofree gchar *final_path = g_build_filename (graph_path, "facts.duckdb",
          NULL);
  g_autofree gchar *outside = g_build_filename (root, "outside", NULL);
  g_assert_true (g_file_set_contents (outside, "outside", -1, NULL));
  g_assert_cmpint (g_chmod (outside, 0600), ==, 0);

  static const gchar *invalid[] = {
    "", "../01890f47-3c4b-7cc2-b8c4-dc0c0c070544",
    "01890f47-3c4b-6cc2-b8c4-dc0c0c070544",
    "01890F47-3C4B-7CC2-B8C4-DC0C0C070544",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (invalid); i++)
    g_assert_cmpint (wyl_fact_graph_directory_open_provisioned_final_exact
          (&graph, invalid[i], &final), ==, WYRELOG_E_INVALID);

  create_provisioned_pair (stage_path, final_path);
  gint generic_fd = -1;
  g_assert_cmpint (wyl_fact_graph_directory_open_file (&graph,
      "facts.duckdb", FALSE, &generic_fd), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (generic_fd, ==, -1);
  g_assert_cmpint (wyl_fact_graph_directory_open_provisioned_final_exact
        (&graph, exact_operation_uuid, &final), ==, WYRELOG_E_OK);
  gchar contents[5] = { 0 };
  g_assert_cmpint (read (final.fd, contents, 4), ==, 4);
  g_assert_cmpstr (contents, ==, "held");
  wyl_fact_graph_regular_file_clear (&final);

  g_assert_cmpint (g_remove (final_path), ==, 0);
  g_assert_cmpint (wyl_fact_graph_directory_open_provisioned_final_exact
        (&graph, exact_operation_uuid, &final), ==, WYRELOG_E_NOT_FOUND);
  g_assert_cmpint (g_remove (stage_path), ==, 0);
  g_assert_true (g_file_set_contents (stage_path, "stage", -1, NULL));
  g_assert_true (g_file_set_contents (final_path, "final", -1, NULL));
  g_assert_cmpint (g_chmod (stage_path, 0600), ==, 0);
  g_assert_cmpint (g_chmod (final_path, 0600), ==, 0);
  g_assert_cmpint (wyl_fact_graph_directory_open_provisioned_final_exact
        (&graph, exact_operation_uuid, &final), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (g_remove (stage_path), ==, 0);
  g_assert_cmpint (g_remove (final_path), ==, 0);

  g_assert_cmpint (symlink (outside, stage_path), ==, 0);
  g_assert_true (g_file_set_contents (final_path, "final", -1, NULL));
  g_assert_cmpint (g_chmod (final_path, 0600), ==, 0);
  g_assert_cmpint (wyl_fact_graph_directory_open_provisioned_final_exact
        (&graph, exact_operation_uuid, &final), ==, WYRELOG_E_POLICY);
  g_assert_true (g_file_test (stage_path, G_FILE_TEST_IS_SYMLINK));
  g_assert_cmpint (g_remove (stage_path), ==, 0);
  g_assert_cmpint (g_remove (final_path), ==, 0);
  g_assert_true (g_file_set_contents (stage_path, "stage", -1, NULL));
  g_assert_cmpint (g_chmod (stage_path, 0600), ==, 0);
  g_assert_cmpint (symlink (outside, final_path), ==, 0);
  g_assert_cmpint (wyl_fact_graph_directory_open_provisioned_final_exact
        (&graph, exact_operation_uuid, &final), ==, WYRELOG_E_POLICY);
  g_assert_true (g_file_test (final_path, G_FILE_TEST_IS_SYMLINK));
  g_assert_cmpint (g_remove (stage_path), ==, 0);
  g_assert_cmpint (g_remove (final_path), ==, 0);

  create_provisioned_pair (stage_path, final_path);
  g_autofree gchar *alias = g_build_filename (graph_path, "foreign-link",
          NULL);
  g_assert_cmpint (link (stage_path, alias), ==, 0);
  g_assert_cmpint (wyl_fact_graph_directory_open_provisioned_final_exact
        (&graph, exact_operation_uuid, &final), ==, WYRELOG_E_POLICY);
  g_assert_true (g_file_test (alias, G_FILE_TEST_IS_REGULAR));
  g_assert_cmpint (g_remove (alias), ==, 0);
  g_assert_cmpint (g_remove (final_path), ==, 0);
  g_assert_cmpint (g_remove (stage_path), ==, 0);

  create_provisioned_pair (stage_path, final_path);
  g_autofree gchar *final_backup = g_strdup_printf ("%s-held", final_path);
  ProvisionedFinalReplacement replacement = {
    "provisioned-final-opened", final_path, final_backup, FALSE
  };
  graph.checkpoint = replace_provisioned_name;
  graph.checkpoint_data = &replacement;
  g_assert_cmpint (wyl_fact_graph_directory_open_provisioned_final_exact
        (&graph, exact_operation_uuid, &final), ==, WYRELOG_E_POLICY);
  g_assert_true (replacement.fired);
  g_autofree gchar *foreign = NULL;
  g_assert_true (g_file_get_contents (final_path, &foreign, NULL, NULL));
  g_assert_cmpstr (foreign, ==, "foreign");
  graph.checkpoint = NULL;
  graph.checkpoint_data = NULL;
  g_assert_cmpint (g_remove (final_path), ==, 0);
  g_assert_cmpint (g_remove (final_backup), ==, 0);
  g_assert_cmpint (g_remove (stage_path), ==, 0);

  create_provisioned_pair (stage_path, final_path);
  g_autofree gchar *stage_backup = g_strdup_printf ("%s-held", stage_path);
  replacement = (ProvisionedFinalReplacement) {
    "provisioned-final-validated", stage_path, stage_backup, FALSE
  };
  graph.checkpoint = replace_provisioned_name;
  graph.checkpoint_data = &replacement;
  g_assert_cmpint (wyl_fact_graph_directory_open_provisioned_final_exact
        (&graph, exact_operation_uuid, &final), ==, WYRELOG_E_OK);
  g_assert_true (replacement.fired);
  memset (contents, 0, sizeof contents);
  g_assert_cmpint (read (final.fd, contents, 4), ==, 4);
  g_assert_cmpstr (contents, ==, "held");
  wyl_fact_graph_regular_file_clear (&final);
  g_clear_pointer (&foreign, g_free);
  g_assert_true (g_file_get_contents (stage_path, &foreign, NULL, NULL));
  g_assert_cmpstr (foreign, ==, "foreign");
  graph.checkpoint = NULL;
  graph.checkpoint_data = NULL;
  g_assert_cmpint (wyl_fact_graph_directory_open_provisioned_final_exact
        (&graph, exact_operation_uuid, &final), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (g_remove (stage_path), ==, 0);
  g_assert_cmpint (g_remove (final_path), ==, 0);
  g_assert_cmpint (g_remove (stage_backup), ==, 0);

  /* A post-validation replacement of the canonical final must fail closed.
   * Renaming it first preserves the old stage+backup pair, so a successful
   * result could only have come from following the foreign final name. */
  create_provisioned_pair (stage_path, final_path);
  replacement = (ProvisionedFinalReplacement) {
    "provisioned-final-validated", final_path, final_backup, FALSE
  };
  graph.checkpoint = replace_provisioned_name;
  graph.checkpoint_data = &replacement;
  g_assert_cmpint (wyl_fact_graph_directory_open_provisioned_final_exact
        (&graph, exact_operation_uuid, &final), ==, WYRELOG_E_POLICY);
  g_assert_true (replacement.fired);
  g_assert_cmpint (final.fd, ==, -1);
  g_clear_pointer (&foreign, g_free);
  g_assert_true (g_file_get_contents (final_path, &foreign, NULL, NULL));
  g_assert_cmpstr (foreign, ==, "foreign");
  graph.checkpoint = NULL;
  graph.checkpoint_data = NULL;

  wyl_fact_graph_directory_clear (&graph);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
}

static void
test_posix_resolver_provisioned_final_rejects_directory_replacement (void)
{
  g_autofree gchar *root = make_root ();
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphRegularFile final = WYL_FACT_GRAPH_REGULAR_FILE_INIT;
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant", "graph"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &graph), ==, WYRELOG_E_OK);
  g_autofree gchar *graph_path =
      wyl_fact_graph_directory_descriptive_path (&graph);
  g_autofree gchar *stage_path = g_build_filename (graph_path,
          "provision-01890f47-3c4b-7cc2-b8c4-dc0c0c070544.sqlite", NULL);
  g_autofree gchar *final_path = g_build_filename (graph_path, "facts.duckdb",
          NULL);
  create_provisioned_pair (stage_path, final_path);

  g_autofree gchar *root_backup = g_strdup_printf ("%s-old", root);
  g_assert_cmpint (g_rename (root, root_backup), ==, 0);
  g_assert_cmpint (g_mkdir (root, 0700), ==, 0);
  g_assert_cmpint (wyl_fact_graph_directory_open_provisioned_final_exact
        (&graph, exact_operation_uuid, &final), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (g_rmdir (root), ==, 0);
  g_assert_cmpint (g_rename (root_backup, root), ==, 0);

  g_autofree gchar *graph_backup = g_strdup_printf ("%s-old", graph_path);
  g_assert_cmpint (g_rename (graph_path, graph_backup), ==, 0);
  g_assert_cmpint (g_mkdir (graph_path, 0700), ==, 0);
  g_assert_cmpint (wyl_fact_graph_directory_open_provisioned_final_exact
        (&graph, exact_operation_uuid, &final), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (g_rmdir (graph_path), ==, 0);
  g_assert_cmpint (g_rename (graph_backup, graph_path), ==, 0);

  wyl_fact_graph_directory_clear (&graph);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
}

static void
test_posix_provisioned_pair_authority (void)
{
  const gint baseline_fds = count_open_fds ();
  g_autofree gchar *root = make_root ();
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphProvisionedPair *pair = NULL;
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant", "graph"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &graph), ==, WYRELOG_E_OK);
  g_autofree gchar *graph_path =
      wyl_fact_graph_directory_descriptive_path (&graph);
  g_autofree gchar *stage_path = g_build_filename (graph_path,
          "provision-01890f47-3c4b-7cc2-b8c4-dc0c0c070544.sqlite", NULL);
  g_autofree gchar *final_path = g_build_filename (graph_path, "facts.duckdb",
          NULL);

  g_assert_cmpint (wyl_fact_graph_directory_open_provisioned_pair_exact
        (&graph, "01890F47-3C4B-7CC2-B8C4-DC0C0C070544", &pair), ==,
      WYRELOG_E_INVALID);
  g_assert_null (pair);
#ifdef __APPLE__
  gboolean checkpoint_fired = FALSE;
  graph.checkpoint = record_unexpected_provisioned_checkpoint;
  graph.checkpoint_data = &checkpoint_fired;
  g_assert_cmpint (wyl_fact_graph_directory_open_provisioned_pair_exact
        (&graph, exact_operation_uuid, &pair), ==, WYRELOG_E_POLICY);
  g_assert_null (pair);
  g_assert_false (checkpoint_fired);
  g_assert_false (g_file_test (stage_path, G_FILE_TEST_EXISTS));
  g_assert_false (g_file_test (final_path, G_FILE_TEST_EXISTS));
  wyl_fact_graph_directory_clear (&graph);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
  g_assert_cmpint (count_open_fds (), ==, baseline_fds);
  return;
#else
  g_assert_cmpint (wyl_fact_graph_directory_open_provisioned_pair_exact
        (&graph, "01890f47-3c4b-7cc2-b8c4-dc0c0c070545", &pair), ==,
      WYRELOG_E_NOT_FOUND);
  g_assert_null (pair);
  create_provisioned_pair (stage_path, final_path);
  g_autofree gchar *third_alias =
      g_build_filename (graph_path, "third-alias", NULL);
  g_assert_cmpint (link (final_path, third_alias), ==, 0);
  g_assert_cmpint (wyl_fact_graph_directory_open_provisioned_pair_exact
        (&graph, exact_operation_uuid, &pair), ==, WYRELOG_E_POLICY);
  g_assert_null (pair);
  g_assert_cmpint (g_remove (third_alias), ==, 0);
  gint generic_fd = -1;
  g_assert_cmpint (wyl_fact_graph_directory_open_file (&graph,
      "facts.duckdb", TRUE, &generic_fd), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (generic_fd, ==, -1);

  g_autofree gchar *final_backup = g_strdup_printf ("%s-acquire", final_path);
  g_autofree gchar *stage_backup = g_strdup_printf ("%s-acquire", stage_path);
  ProvisionedFinalReplacement replacement = {
    "provisioned-final-validated", stage_path, stage_backup, FALSE
  };
  graph.checkpoint = replace_provisioned_name;
  graph.checkpoint_data = &replacement;
  g_assert_cmpint (wyl_fact_graph_directory_open_provisioned_pair_exact
        (&graph, exact_operation_uuid, &pair), ==, WYRELOG_E_POLICY);
  g_assert_true (replacement.fired);
  g_assert_null (pair);
  g_assert_cmpint (g_remove (stage_path), ==, 0);
  g_assert_cmpint (g_rename (stage_backup, stage_path), ==, 0);

  replacement = (ProvisionedFinalReplacement) {
    "provisioned-pair-pre-writable-open", final_path, final_backup, FALSE
  };
  g_assert_cmpint (wyl_fact_graph_directory_open_provisioned_pair_exact
        (&graph, exact_operation_uuid, &pair), ==, WYRELOG_E_POLICY);
  g_assert_true (replacement.fired);
  g_assert_null (pair);
  g_assert_cmpint (g_remove (final_path), ==, 0);
  g_assert_cmpint (g_rename (final_backup, final_path), ==, 0);

  replacement = (ProvisionedFinalReplacement) {
    "provisioned-pair-post-writable-open", final_path, final_backup, FALSE
  };
  g_assert_cmpint (wyl_fact_graph_directory_open_provisioned_pair_exact
        (&graph, exact_operation_uuid, &pair), ==, WYRELOG_E_POLICY);
  g_assert_true (replacement.fired);
  g_assert_null (pair);
  g_assert_cmpint (g_remove (final_path), ==, 0);
  g_assert_cmpint (g_rename (final_backup, final_path), ==, 0);
  graph.checkpoint = NULL;
  graph.checkpoint_data = NULL;

  g_assert_cmpint (wyl_fact_graph_directory_open_provisioned_pair_exact
        (&graph, exact_operation_uuid, &pair), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_provisioned_pair_revalidate (pair), ==,
      WYRELOG_E_OK);

  /* The authority owns the complete chain and both final-file handles. */
  wyl_fact_graph_directory_clear (&graph);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_graph_locator_clear (&locator);
  g_assert_cmpint (wyl_fact_graph_provisioned_pair_revalidate (pair), ==,
      WYRELOG_E_OK);

  g_autofree gchar *tenant_path = g_path_get_dirname (graph_path);
  g_autofree gchar *graph_backup = g_strdup_printf ("%s-chain", graph_path);
  g_assert_cmpint (g_rename (graph_path, graph_backup), ==, 0);
  g_assert_cmpint (g_mkdir (graph_path, 0700), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_pair_revalidate (pair), ==,
      WYRELOG_E_POLICY);
  g_assert_cmpint (g_rmdir (graph_path), ==, 0);
  g_assert_cmpint (g_rename (graph_backup, graph_path), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_pair_revalidate (pair), ==,
      WYRELOG_E_OK);

  g_autofree gchar *tenant_backup = g_strdup_printf ("%s-chain", tenant_path);
  g_assert_cmpint (g_rename (tenant_path, tenant_backup), ==, 0);
  g_assert_cmpint (g_mkdir (tenant_path, 0700), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_pair_revalidate (pair), ==,
      WYRELOG_E_POLICY);
  g_assert_cmpint (g_rmdir (tenant_path), ==, 0);
  g_assert_cmpint (g_rename (tenant_backup, tenant_path), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_pair_revalidate (pair), ==,
      WYRELOG_E_OK);

  g_autofree gchar *root_backup = g_strdup_printf ("%s-chain", root);
  g_assert_cmpint (g_rename (root, root_backup), ==, 0);
  g_assert_cmpint (g_mkdir (root, 0700), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_pair_revalidate (pair), ==,
      WYRELOG_E_POLICY);
  g_assert_cmpint (g_rmdir (root), ==, 0);
  g_assert_cmpint (g_rename (root_backup, root), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_pair_revalidate (pair), ==,
      WYRELOG_E_OK);

  /* Replacing both canonical names with a new valid pair must not retarget
   * the immutable identity captured by the exact opener. */
  g_autofree gchar *old_stage = g_strdup_printf ("%s-old", stage_path);
  g_autofree gchar *old_final = g_strdup_printf ("%s-old", final_path);
  g_assert_cmpint (g_rename (stage_path, old_stage), ==, 0);
  g_assert_cmpint (g_rename (final_path, old_final), ==, 0);
  create_provisioned_pair (stage_path, final_path);
  g_assert_cmpint (wyl_fact_graph_provisioned_pair_revalidate (pair), ==,
      WYRELOG_E_POLICY);

  wyl_fact_graph_provisioned_pair_free (pair);
  remove_tree (root);
  g_assert_cmpint (count_open_fds (), ==, baseline_fds);
#endif
}

/* A refused pre-stage inventory must leave no partial observation. */
static void
assert_pre_stage_refused (WylFactGraphResolver *resolver,
    WylFactGraphDirectory *graph, WylFactRootWriterLease *lease,
    WylFactGraphProvisionedPair *pair,
    const WylFactArtifactInventoryIdentity *expected, const gchar *what)
{
  g_test_message ("pre-stage inventory refuses %s", what);
  WylFactGraphPreStageInventory observed;
  WylFactGraphPreStageInventory zero = { 0 };
  memset (&observed, 0xA5, sizeof observed);
  g_assert_cmpint (wyl_fact_graph_directory_pre_stage_inventory (resolver,
      graph, lease, pair, expected, &observed), ==, WYRELOG_E_POLICY);
  g_assert_cmpmem (&observed, sizeof observed, &zero, sizeof zero);
}

static void
test_posix_pre_stage_inventory (void)
{
  g_autofree gchar *root = make_root ();
  g_autoptr (WylFactRootWriterLease) lease = NULL;
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphProvisionedPair *pair = NULL;
  WylFactArtifactInventoryIdentity empty = { 0 };
  WylFactGraphPreStageInventory observed = { 0 };
  g_assert_cmpint (wyl_fact_root_writer_lease_acquire (root, &lease), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant", "graph"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &graph), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_directory_pre_stage_inventory (&resolver,
      &graph, lease, NULL, &empty, &observed), ==, WYRELOG_E_OK);
  g_assert_false (observed.main_present);

  g_autofree gchar *graph_path =
      wyl_fact_graph_directory_descriptive_path (&graph);
  g_autofree gchar *companion = g_build_filename (graph_path,
          "provision-01890f47-3c4b-7cc2-b8c4-dc0c0c070544.sqlite", NULL);
  g_autofree gchar *main_path = g_build_filename (graph_path,
          "facts.duckdb", NULL);
#ifdef __APPLE__
  /* A Darwin main is an nlink=1 final proved by ADR 0006 evidence; there is
   * no companion name (#1303). */
  WylFactGraphDarwinOperationEvidence evidence = { 0 };
  WylFactGraphRegularFile final = WYL_FACT_GRAPH_REGULAR_FILE_INIT;
  g_assert_cmpint (wyl_fact_graph_directory_create_darwin_provisioned_final
        (&graph, exact_operation_uuid, &evidence, &final), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (write (final.fd, "main", 4), ==, 4);
  struct stat st = { 0 };
  g_assert_cmpint (fstat (final.fd, &st), ==, 0);
  wyl_fact_graph_regular_file_clear (&final);
#else
  create_provisioned_pair (companion, main_path);
  GStatBuf st = { 0 };
  g_assert_cmpint (g_stat (main_path, &st), ==, 0);
#endif
  WylFactArtifactInventoryIdentity expected = {
    .domain = (guint64) st.st_dev, .object = (guint64) st.st_ino,
  };
#ifdef __APPLE__
  g_assert_cmpint
    (wyl_fact_graph_directory_open_darwin_provisioned_pair_exact_with_evidence
        (&graph, exact_operation_uuid, &evidence, &pair), ==, WYRELOG_E_OK);
#else
  g_assert_cmpint (wyl_fact_graph_directory_open_provisioned_pair_exact
        (&graph, exact_operation_uuid, &pair), ==, WYRELOG_E_OK);
#endif
  g_assert_cmpint (wyl_fact_graph_directory_pre_stage_inventory (&resolver,
      &graph, lease, pair, &expected, &observed), ==, WYRELOG_E_OK);
  g_assert_true (observed.main_present);
  g_assert_cmpuint (observed.main_identity.object, ==, expected.object);
  g_autofree gchar *lock = g_build_filename (graph_path,
          "facts.duckdb.lock", NULL);
  g_assert_true (g_file_set_contents (lock, "lock", -1, NULL));
  g_assert_cmpint (g_chmod (lock, 0600), ==, 0);
  g_assert_cmpint (wyl_fact_graph_directory_pre_stage_inventory (&resolver,
      &graph, lease, pair, &expected, &observed), ==, WYRELOG_E_OK);
  g_assert_cmpint (g_remove (lock), ==, 0);

  /* Refused by the inventory capture's own enumeration: a name outside the
   * fixed slots. */
  g_autofree gchar *foreign = g_build_filename (graph_path, "foreign", NULL);
  g_assert_true (g_file_set_contents (foreign, "x", -1, NULL));
  g_assert_cmpint (g_chmod (foreign, 0600), ==, 0);
  assert_pre_stage_refused (&resolver, &graph, lease, pair, &expected,
      "a foreign name");
  g_assert_cmpint (g_remove (foreign), ==, 0);
  g_autofree gchar *sidecar = g_build_filename (graph_path,
          "facts.duckdb.wal", NULL);
  g_assert_true (g_file_set_contents (sidecar, "wal", -1, NULL));
  g_assert_cmpint (g_chmod (sidecar, 0600), ==, 0);
  assert_pre_stage_refused (&resolver, &graph, lease, pair, &expected,
      "facts.duckdb.wal");
  g_assert_cmpint (g_remove (sidecar), ==, 0);
  g_autofree gchar *foreign_companion = g_build_filename (graph_path,
          "provision-01890f47-3c4b-7cc2-b8c4-dc0c0c070545.sqlite", NULL);
  g_assert_true (g_file_set_contents (foreign_companion, "foreign", -1,
      NULL));
  g_assert_cmpint (g_chmod (foreign_companion, 0600), ==, 0);
  assert_pre_stage_refused (&resolver, &graph, lease, pair, &expected,
      "a foreign provisioning name");
  g_assert_cmpint (g_remove (foreign_companion), ==, 0);
  g_autofree gchar *stage = g_build_filename (graph_path,
          "restore-01890f47-3c4b-7cc2-b8c4-dc0c0c070546.duckdb", NULL);
  g_assert_true (g_file_set_contents (stage, "stage", -1, NULL));
  g_assert_cmpint (g_chmod (stage, 0600), ==, 0);
  assert_pre_stage_refused (&resolver, &graph, lease, pair, &expected,
      "a restore stage name");
  g_assert_cmpint (g_remove (stage), ==, 0);

  /* Refused first by the authority compare of the expected main with the
   * pair, then again by the capture's identity compare. */
  WylFactArtifactInventoryIdentity wrong = expected;
  wrong.object++;
  assert_pre_stage_refused (&resolver, &graph, lease, pair, &wrong,
      "a wrong expected main");
#ifdef __APPLE__
  /* Main-entry shapes: a second link (made outside the graph directory, so
   * no extra name is enumerated), a widened mode, and the legacy
   * provisioning name a Darwin pair must not carry.  Each is refused first
   * by pair revalidation.  The capture refuses the link and the mode again
   * in its per-entry checks, and the legacy name in its enumeration, since
   * no Darwin slot holds it. */
  g_autofree gchar *main_link = g_build_filename (root, "main-link", NULL);
  g_assert_cmpint (link (main_path, main_link), ==, 0);
  assert_pre_stage_refused (&resolver, &graph, lease, pair, &expected,
      "a second link to the main");
  g_assert_cmpint (g_remove (main_link), ==, 0);
  g_assert_cmpint (wyl_fact_graph_directory_pre_stage_inventory (&resolver,
      &graph, lease, pair, &expected, &observed), ==, WYRELOG_E_OK);
  g_assert_cmpint (g_chmod (main_path, 0644), ==, 0);
  assert_pre_stage_refused (&resolver, &graph, lease, pair, &expected,
      "a widened main mode");
  g_assert_cmpint (g_chmod (main_path, 0600), ==, 0);
  g_assert_cmpint (wyl_fact_graph_directory_pre_stage_inventory (&resolver,
      &graph, lease, pair, &expected, &observed), ==, WYRELOG_E_OK);
  g_assert_true (g_file_set_contents (companion, "legacy", -1, NULL));
  g_assert_cmpint (g_chmod (companion, 0600), ==, 0);
  assert_pre_stage_refused (&resolver, &graph, lease, pair, &expected,
      "the legacy provisioning name");
  g_assert_cmpint (g_remove (companion), ==, 0);
#endif
  g_assert_cmpint (wyl_fact_graph_directory_pre_stage_inventory (&resolver,
      &graph, lease, pair, &expected, &observed), ==, WYRELOG_E_OK);
  g_assert_true (observed.main_present);
  wyl_fact_graph_provisioned_pair_free (pair);
  wyl_fact_graph_directory_clear (&graph);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_graph_locator_clear (&locator);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
  remove_tree (root);
}

static void
test_posix_provisioned_restore_witness (void)
{
#ifdef __APPLE__
  DarwinRestoreFixture f;
  darwin_restore_fixture_init (&f);
  WylFactGraphProvisionedRestoreWitness *witness = NULL;
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_open
        (&f.graph, exact_operation_uuid, darwin_restore_uuid, &f.old_main,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, &witness), ==,
      WYRELOG_E_POLICY);
  g_assert_null (witness);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_open
        (&f.graph, exact_operation_uuid, darwin_restore_uuid, &f.old_main,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK, &witness), ==,
      WYRELOG_E_POLICY);
  g_assert_null (witness);
  darwin_restore_fixture_clear (&f);
  g_test_skip ("the evidence witness, both slots, is covered by "
      "fact-graph-locator-macos");
#else
  const gchar *restore_uuid = "01890f47-3c4b-7cc2-b8c4-dc0c0c070546";
  g_autofree gchar *root = make_root ();
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant", "graph"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &graph), ==, WYRELOG_E_OK);
  g_autofree gchar *graph_path =
      wyl_fact_graph_directory_descriptive_path (&graph);
  g_autofree gchar *companion = g_build_filename (graph_path,
          "provision-01890f47-3c4b-7cc2-b8c4-dc0c0c070544.sqlite", NULL);
  g_autofree gchar *main_path = g_build_filename (graph_path,
          "facts.duckdb", NULL);
  g_autofree gchar *rollback = g_build_filename (graph_path,
          "restore-01890f47-3c4b-7cc2-b8c4-dc0c0c070546.duckdb.superseded",
          NULL);
  create_provisioned_pair (companion, main_path);
  GStatBuf old = { 0 };
  g_assert_cmpint (g_stat (main_path, &old), ==, 0);
  WylFactArtifactInventoryIdentity identity = {
    .domain = (guint64) old.st_dev, .object = (guint64) old.st_ino,
  };
  g_autoptr (WylFactGraphProvisionedRestoreWitness) witness = NULL;
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_open
        (&graph, exact_operation_uuid, restore_uuid, &identity,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, &witness), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &graph), ==, WYRELOG_E_OK);
  WylFactArtifactInventoryIdentity wrong = identity;
  wrong.object++;
  WylFactGraphProvisionedRestoreWitness *rejected = NULL;
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_open
        (&graph, exact_operation_uuid, restore_uuid, &wrong,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, &rejected), ==,
      WYRELOG_E_POLICY);
  g_assert_null (rejected);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_open
        (&graph, "01890f47-3c4b-7cc2-b8c4-dc0c0c070545", restore_uuid,
      &identity, WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN,
      &rejected), !=, WYRELOG_E_OK);
  g_assert_null (rejected);
  g_assert_cmpint (g_rename (main_path, rollback), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &graph), !=, WYRELOG_E_OK);
  g_clear_pointer (&witness,
      wyl_fact_graph_provisioned_restore_witness_free);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_open
        (&graph, exact_operation_uuid, restore_uuid, &identity,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK, &witness), ==,
      WYRELOG_E_OK);
  g_assert_true (g_file_set_contents (main_path, "new", -1, NULL));
  g_assert_cmpint (g_chmod (main_path, 0600), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &graph), ==, WYRELOG_E_OK);
  g_clear_pointer (&witness,
      wyl_fact_graph_provisioned_restore_witness_free);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_open
        (&graph, exact_operation_uuid, restore_uuid, &identity,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK, &witness), ==,
      WYRELOG_E_OK);
  g_autofree gchar *third = g_build_filename (graph_path, "third-link", NULL);
  g_assert_cmpint (link (rollback, third), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &graph), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (g_remove (third), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &graph), ==, WYRELOG_E_OK);
  g_autofree gchar *parked = g_build_filename (graph_path,
          "parked-companion", NULL);
  g_assert_cmpint (g_rename (companion, parked), ==, 0);
  g_assert_true (g_file_set_contents (companion, "foreign", -1, NULL));
  g_assert_cmpint (g_chmod (companion, 0600), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &graph), !=, WYRELOG_E_OK);
  g_assert_cmpint (g_remove (companion), ==, 0);
  g_assert_cmpint (g_rename (parked, companion), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &graph), ==, WYRELOG_E_OK);
  g_assert_cmpint (g_chmod (rollback, 0644), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &graph), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (g_chmod (rollback, 0600), ==, 0);
  g_assert_cmpint (g_rename (companion, parked), ==, 0);
  g_assert_cmpint (symlink (parked, companion), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &graph), !=, WYRELOG_E_OK);
  g_assert_cmpint (g_remove (companion), ==, 0);
  g_assert_cmpint (g_rename (parked, companion), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &graph), ==, WYRELOG_E_OK);
  g_autofree gchar *parked_rollback = g_build_filename (graph_path,
          "parked-rollback", NULL);
  g_assert_cmpint (g_rename (rollback, parked_rollback), ==, 0);
  g_assert_true (g_file_set_contents (rollback, "foreign", -1, NULL));
  g_assert_cmpint (g_chmod (rollback, 0600), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &graph), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (g_remove (rollback), ==, 0);
  g_assert_cmpint (g_rename (parked_rollback, rollback), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &graph), ==, WYRELOG_E_OK);
  g_autofree gchar *parked_graph = g_strconcat (graph_path,
          "-substituted", NULL);
  g_assert_cmpint (g_rename (graph_path, parked_graph), ==, 0);
  g_assert_cmpint (g_mkdir (graph_path, 0700), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &graph), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (g_rmdir (graph_path), ==, 0);
  g_assert_cmpint (g_rename (parked_graph, graph_path), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &graph), ==, WYRELOG_E_OK);
  g_clear_pointer (&witness,
      wyl_fact_graph_provisioned_restore_witness_free);
  wyl_fact_graph_directory_clear (&graph);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
#endif
}

/* #1408: an identity perturbed for a refusal must equal none of the
 * identities the callee compares it against before the check under test. */
static void
test_identity_perturbation_misses_taken (void)
{
  const WylFactArtifactInventoryIdentity base = { .domain = 7, .object = 41 };
  const WylFactArtifactInventoryIdentity next = { .domain = 7, .object = 42 };
  const WylFactArtifactInventoryIdentity other = { .domain = 7, .object = 99 };
  WylFactArtifactInventoryIdentity wrong = perturbed_identity (&base, &other);
  g_assert_false (wyl_fact_artifact_inventory_identity_equal (&wrong, &base));
  g_assert_false (wyl_fact_artifact_inventory_identity_equal (&wrong, &other));
  g_assert_cmpuint (wrong.domain, ==, base.domain);
  g_assert_cmpuint (wrong.object, ==, 42);
  wrong = perturbed_identity (&base, &next);
  g_assert_false (wyl_fact_artifact_inventory_identity_equal (&wrong, &base));
  g_assert_false (wyl_fact_artifact_inventory_identity_equal (&wrong, &next));
  g_assert_cmpuint (wrong.domain, ==, base.domain);
  g_assert_cmpuint (wrong.object, ==, 43);
  const WylFactArtifactInventoryIdentity last = {
    .domain = 7, .object = G_MAXUINT64,
  };
  wrong = perturbed_identity (&last, NULL);
  g_assert_false (wyl_fact_artifact_inventory_identity_equal (&wrong, &last));
  g_assert_cmpuint (wrong.object, !=, 0);
}

static void
test_posix_provisioned_restore_dual_witness (void)
{
#ifdef __APPLE__
  DarwinRestoreFixture f;
  darwin_restore_fixture_init (&f);
  WylFactGraphProvisionedRestoreWitness *witness = NULL;
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_dual_witness_open
        (&f.graph, exact_operation_uuid, darwin_restore_uuid,
      darwin_replacement_uuid, &f.old_main, &f.new_main, &witness), ==,
      WYRELOG_E_POLICY);
  g_assert_null (witness);
  darwin_restore_fixture_clear (&f);
  g_test_skip ("the macOS rollback evidence witness, replacement evidence "
      "and post-publish shapes are covered by fact-graph-locator-macos");
#else
  const gchar *restore_uuid = "01890f47-3c4b-7cc2-b8c4-dc0c0c070546";
  const gchar *replacement_uuid = "01890f47-3c4b-7cc2-b8c4-dc0c0c070547";
  g_autofree gchar *root = make_root ();
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant", "graph"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &graph), ==, WYRELOG_E_OK);
  g_autofree gchar *graph_path =
      wyl_fact_graph_directory_descriptive_path (&graph);
  g_autofree gchar *old_companion = g_build_filename (graph_path,
          "provision-01890f47-3c4b-7cc2-b8c4-dc0c0c070544.sqlite", NULL);
  g_autofree gchar *new_companion = g_build_filename (graph_path,
          "provision-01890f47-3c4b-7cc2-b8c4-dc0c0c070547.sqlite", NULL);
  g_autofree gchar *main_path = g_build_filename (graph_path,
          "facts.duckdb", NULL);
  g_autofree gchar *rollback = g_build_filename (graph_path,
          "restore-01890f47-3c4b-7cc2-b8c4-dc0c0c070546.duckdb.superseded",
          NULL);
  create_provisioned_pair (old_companion, main_path);
  GStatBuf old = { 0 };
  g_assert_cmpint (g_stat (main_path, &old), ==, 0);
  WylFactArtifactInventoryIdentity old_identity = {
    .domain = (guint64) old.st_dev, .object = (guint64) old.st_ino,
  };
  g_assert_cmpint (g_rename (main_path, rollback), ==, 0);
  g_assert_true (g_file_set_contents (main_path, "new", -1, NULL));
  g_assert_cmpint (g_chmod (main_path, 0600), ==, 0);
  GStatBuf current = { 0 };
  g_assert_cmpint (g_stat (main_path, &current), ==, 0);
  WylFactArtifactInventoryIdentity new_identity = {
    .domain = (guint64) current.st_dev, .object = (guint64) current.st_ino,
  };
  WylFactGraphProvisionedRestoreWitness *rejected = NULL;
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_dual_witness_open
        (&graph, exact_operation_uuid, restore_uuid, replacement_uuid,
      &old_identity, &new_identity, &rejected), !=, WYRELOG_E_OK);
  g_assert_null (rejected);
  g_assert_cmpint (link (main_path, new_companion), ==, 0);
  g_autoptr (WylFactGraphProvisionedRestoreWitness) witness = NULL;
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_dual_witness_open
        (&graph, exact_operation_uuid, restore_uuid, replacement_uuid,
      &old_identity, &new_identity, &witness), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &graph), ==, WYRELOG_E_OK);
  WylFactArtifactInventoryIdentity wrong = perturbed_identity (&new_identity,
          &old_identity);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_dual_witness_open
        (&graph, exact_operation_uuid, restore_uuid, replacement_uuid,
      &old_identity, &wrong, &rejected), ==, WYRELOG_E_POLICY);
  g_assert_null (rejected);
  g_autofree gchar *third = g_build_filename (graph_path, "third-link", NULL);
  g_assert_cmpint (link (main_path, third), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &graph), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (g_remove (third), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &graph), ==, WYRELOG_E_OK);
  g_autofree gchar *parked = g_build_filename (graph_path,
          "parked-replacement", NULL);
  g_assert_cmpint (g_rename (new_companion, parked), ==, 0);
  g_assert_cmpint (symlink (parked, new_companion), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &graph), !=, WYRELOG_E_OK);
  g_assert_cmpint (g_remove (new_companion), ==, 0);
  g_assert_cmpint (g_rename (parked, new_companion), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &graph), ==, WYRELOG_E_OK);
  g_assert_cmpint (g_chmod (rollback, 0644), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &graph), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (g_chmod (rollback, 0600), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &graph), ==, WYRELOG_E_OK);
  g_autofree gchar *parked_graph = g_strconcat (graph_path, "-parked", NULL);
  g_assert_cmpint (g_rename (graph_path, parked_graph), ==, 0);
  g_assert_cmpint (g_mkdir (graph_path, 0700), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &graph), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (g_rmdir (graph_path), ==, 0);
  g_assert_cmpint (g_rename (parked_graph, graph_path), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &graph), ==, WYRELOG_E_OK);
  g_clear_pointer (&witness,
      wyl_fact_graph_provisioned_restore_witness_free);
  wyl_fact_graph_directory_clear (&graph);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
#endif
}

static void
test_posix_restore_companion_post_publish (void)
{
#ifdef __APPLE__
  DarwinRestoreFixture f;
  darwin_restore_fixture_init (&f);
  WylFactGraphProvisionedRestoreWitness *witness = NULL;
  WylFactGraphRestorePostPublishLayout layout =
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_MAIN_ONE_LINK;
  WylFactGraphRestoreSelectedCleanupShape shape =
      WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL;
  g_assert_cmpint (wyl_fact_graph_restore_post_publish_shape_open
        (&f.resolver, &f.graph, f.lease, exact_operation_uuid,
      darwin_restore_uuid, darwin_replacement_uuid, &f.old_main,
      &f.new_main, WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_MAIN_ONE_LINK,
      &witness), ==, WYRELOG_E_POLICY);
  g_assert_null (witness);
  g_assert_cmpint (wyl_fact_graph_restore_post_publish_shape_open
        (&f.resolver, &f.graph, f.lease, exact_operation_uuid,
      darwin_restore_uuid, darwin_replacement_uuid, &f.old_main,
      &f.new_main, WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION,
      &witness), ==, WYRELOG_E_POLICY);
  g_assert_null (witness);
  g_assert_cmpint (wyl_fact_graph_restore_post_publish_reserved_shape_open
        (&f.resolver, &f.graph, f.lease, exact_operation_uuid,
      darwin_restore_uuid, darwin_replacement_uuid, &f.old_main,
      &f.new_main, &layout, &witness), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (layout, ==, WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_INVALID);
  g_assert_null (witness);
  g_assert_cmpint (wyl_fact_graph_restore_companion_link_post_publish
        (&f.resolver, &f.graph, f.lease, NULL, exact_operation_uuid,
      darwin_restore_uuid, darwin_replacement_uuid, &f.old_main,
      &f.new_main, &witness), ==, WYRELOG_E_POLICY);
  g_assert_null (witness);
  g_assert_cmpint (wyl_fact_graph_restore_companion_link_post_publish_for_layout
        (&f.resolver, &f.graph, f.lease, NULL, exact_operation_uuid,
      darwin_restore_uuid, darwin_replacement_uuid, &f.old_main,
      &f.new_main, WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION,
      &witness), ==, WYRELOG_E_POLICY);
  g_assert_null (witness);
  g_assert_cmpint (wyl_fact_graph_restore_selected_cleanup_shape_open
        (&f.resolver, &f.graph, f.lease, exact_operation_uuid,
      darwin_restore_uuid, darwin_replacement_uuid, &f.old_main,
      &f.new_main, &shape), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (shape, ==, WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID);
  g_assert_cmpint (wyl_fact_graph_restore_selected_cleanup_execute
        (&f.resolver, &f.graph, f.lease, exact_operation_uuid,
      darwin_restore_uuid, darwin_replacement_uuid, &f.old_main,
      &f.new_main), ==, WYRELOG_E_POLICY);
  darwin_restore_fixture_clear (&f);
  g_test_skip ("the macOS post-publish shapes, selected cleanup and "
      "published terminal are covered by fact-graph-locator-macos");
#else
  const gchar *restore_uuid = "01890f47-3c4b-7cc2-b8c4-dc0c0c070546";
  const gchar *replacement_uuid = "01890f47-3c4b-7cc2-b8c4-dc0c0c070547";
  g_autofree gchar *root = make_root ();
  g_autoptr (WylFactRootWriterLease) lease = NULL;
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;
  g_assert_cmpint (wyl_fact_root_writer_lease_acquire (root, &lease), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant", "graph"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &graph), ==, WYRELOG_E_OK);
  g_autofree gchar *graph_path =
      wyl_fact_graph_directory_descriptive_path (&graph);
  g_autofree gchar *old_companion = g_build_filename (graph_path,
          "provision-01890f47-3c4b-7cc2-b8c4-dc0c0c070544.sqlite", NULL);
  g_autofree gchar *new_companion = g_build_filename (graph_path,
          "provision-01890f47-3c4b-7cc2-b8c4-dc0c0c070547.sqlite", NULL);
  g_autofree gchar *main_path = g_build_filename (graph_path,
          "facts.duckdb", NULL);
  g_autofree gchar *rollback = g_build_filename (graph_path,
          "restore-01890f47-3c4b-7cc2-b8c4-dc0c0c070546.duckdb.superseded",
          NULL);
  create_provisioned_pair (old_companion, main_path);
  GStatBuf old = { 0 }, current = { 0 };
  g_assert_cmpint (g_stat (main_path, &old), ==, 0);
  WylFactArtifactInventoryIdentity old_identity = {
    .domain = (guint64) old.st_dev, .object = (guint64) old.st_ino,
  };
  g_assert_cmpint (g_rename (main_path, rollback), ==, 0);
  g_assert_true (g_file_set_contents (main_path, "new", -1, NULL));
  g_assert_cmpint (g_chmod (main_path, 0600), ==, 0);
  g_assert_cmpint (g_stat (main_path, &current), ==, 0);
  WylFactArtifactInventoryIdentity new_identity = {
    .domain = (guint64) current.st_dev, .object = (guint64) current.st_ino,
  };
  g_autoptr (WylFactGraphProvisionedRestoreWitness) retained = NULL;
  g_autoptr (WylFactGraphProvisionedRestoreWitness) dual = NULL;
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_open
        (&graph, exact_operation_uuid, restore_uuid, &old_identity,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK, &retained), ==,
      WYRELOG_E_OK);
  g_autoptr (WylFactGraphProvisionedRestoreWitness) shape = NULL;
  g_assert_cmpint (wyl_fact_graph_restore_post_publish_shape_open
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &new_identity,
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_MAIN_ONE_LINK, &shape), ==,
      WYRELOG_E_OK);
  g_clear_pointer (&shape, wyl_fact_graph_provisioned_restore_witness_free);
  WylFactGraphRestorePostPublishLayout observed =
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION;
  g_assert_cmpint (wyl_fact_graph_restore_post_publish_reserved_shape_open
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &new_identity, &observed, &shape), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (observed, ==,
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_MAIN_ONE_LINK);
  g_clear_pointer (&shape, wyl_fact_graph_provisioned_restore_witness_free);
  g_assert_cmpint (wyl_fact_graph_restore_post_publish_shape_open
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &new_identity,
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION, &shape), !=,
      WYRELOG_E_OK);
  g_assert_null (shape);
  WylFactArtifactInventoryIdentity wrong_new = perturbed_identity
        (&new_identity, &old_identity);
  g_assert_cmpint (wyl_fact_graph_restore_post_publish_shape_open
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &wrong_new,
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_MAIN_ONE_LINK, &shape), ==,
      WYRELOG_E_POLICY);
  g_assert_null (shape);
  g_autofree gchar *foreign = g_build_filename (graph_path, "foreign", NULL);
  g_assert_true (g_file_set_contents (foreign, "x", -1, NULL));
  g_assert_cmpint (wyl_fact_graph_restore_post_publish_shape_open
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &new_identity,
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_MAIN_ONE_LINK, &shape), ==,
      WYRELOG_E_POLICY);
  g_assert_null (shape);
  g_assert_cmpint (wyl_fact_graph_restore_companion_link_post_publish
        (&resolver, &graph, lease, retained, exact_operation_uuid,
      restore_uuid, replacement_uuid, &old_identity, &new_identity, &dual), ==,
      WYRELOG_E_POLICY);
  g_assert_null (dual);
  g_assert_false (g_file_test (new_companion, G_FILE_TEST_EXISTS));
  g_assert_cmpint (g_remove (foreign), ==, 0);
  g_autofree gchar *sidecar = g_build_filename (graph_path,
          "facts.duckdb.wal", NULL);
  g_assert_true (g_file_set_contents (sidecar, "wal", -1, NULL));
  g_assert_cmpint (wyl_fact_graph_restore_post_publish_shape_open
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &new_identity,
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_MAIN_ONE_LINK, &shape), ==,
      WYRELOG_E_POLICY);
  g_assert_null (shape);
  g_assert_cmpint (g_remove (sidecar), ==, 0);
  g_autofree gchar *stage = g_build_filename (graph_path,
          "restore-01890f47-3c4b-7cc2-b8c4-dc0c0c070546.duckdb", NULL);
  g_assert_true (g_file_set_contents (stage, "stage", -1, NULL));
  g_assert_cmpint (wyl_fact_graph_restore_post_publish_shape_open
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &new_identity,
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_MAIN_ONE_LINK, &shape), ==,
      WYRELOG_E_POLICY);
  g_assert_null (shape);
  g_assert_cmpint (g_remove (stage), ==, 0);
  RestoreShapeSwap swap = { main_path, new_companion, FALSE };
  graph.checkpoint = link_after_restore_shape_classification;
  graph.checkpoint_data = &swap;
  observed = WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION;
  g_assert_cmpint (wyl_fact_graph_restore_post_publish_reserved_shape_open
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &new_identity, &observed, &shape), ==,
      WYRELOG_E_POLICY);
  g_assert_true (swap.fired);
  g_assert_null (shape);
  g_assert_cmpint (observed, ==,
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_INVALID);
  graph.checkpoint = NULL;
  graph.checkpoint_data = NULL;
  g_assert_cmpint (g_remove (new_companion), ==, 0);
  g_assert_cmpint (wyl_fact_graph_restore_companion_link_post_publish
        (&resolver, &graph, lease, retained, exact_operation_uuid,
      restore_uuid, replacement_uuid, &old_identity, &new_identity, &dual), ==,
      WYRELOG_E_OK);
  WylFactGraphProvisionedRestoreWitness *strict = NULL;
  g_assert_cmpint
    (wyl_fact_graph_restore_companion_link_post_publish_for_layout
        (&resolver, &graph, lease, retained, exact_operation_uuid,
      restore_uuid, replacement_uuid, &old_identity, &new_identity,
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_MAIN_ONE_LINK, &strict), ==,
      WYRELOG_E_POLICY);
  g_assert_null (strict);
  g_assert_cmpint
    (wyl_fact_graph_restore_companion_link_post_publish_for_layout
        (&resolver, &graph, lease, NULL, exact_operation_uuid,
      restore_uuid, replacement_uuid, &old_identity, &new_identity,
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION, &strict), ==,
      WYRELOG_E_OK);
  g_clear_pointer (&strict, wyl_fact_graph_provisioned_restore_witness_free);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (dual, &graph), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_restore_post_publish_shape_open
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &new_identity,
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION, &shape), ==,
      WYRELOG_E_OK);
  g_clear_pointer (&shape, wyl_fact_graph_provisioned_restore_witness_free);
  g_assert_cmpint (wyl_fact_graph_restore_post_publish_reserved_shape_open
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &new_identity, &observed, &shape), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (observed, ==,
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION);
  g_clear_pointer (&shape, wyl_fact_graph_provisioned_restore_witness_free);
  g_assert_cmpint (wyl_fact_graph_restore_post_publish_shape_open
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &new_identity,
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_MAIN_ONE_LINK, &shape), ==,
      WYRELOG_E_POLICY);
  g_assert_null (shape);
  g_autofree gchar *third = g_build_filename (graph_path, "third-link", NULL);
  g_assert_cmpint (link (main_path, third), ==, 0);
  g_assert_cmpint (wyl_fact_graph_restore_post_publish_reserved_shape_open
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &new_identity, &observed, &shape), ==,
      WYRELOG_E_POLICY);
  g_assert_null (shape);
  g_assert_cmpint (wyl_fact_graph_restore_post_publish_shape_open
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &new_identity,
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION, &shape), ==,
      WYRELOG_E_POLICY);
  g_assert_null (shape);
  g_assert_cmpint (g_remove (third), ==, 0);
  g_autofree gchar *parked_graph = g_strconcat (graph_path,
          "-shape-parked", NULL);
  g_assert_cmpint (g_rename (graph_path, parked_graph), ==, 0);
  g_assert_cmpint (g_mkdir (graph_path, 0700), ==, 0);
  g_assert_cmpint (wyl_fact_graph_restore_post_publish_shape_open
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &new_identity,
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION, &shape), ==,
      WYRELOG_E_POLICY);
  g_assert_null (shape);
  g_assert_cmpint (g_rmdir (graph_path), ==, 0);
  g_assert_cmpint (g_rename (parked_graph, graph_path), ==, 0);
  g_clear_pointer (&dual, wyl_fact_graph_provisioned_restore_witness_free);
  g_assert_cmpint (g_remove (new_companion), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (retained, &graph), ==, WYRELOG_E_OK);
  ExactStageFault fault = { "restore-companion-linked", FALSE };
  graph.checkpoint = fail_exact_stage_checkpoint_once;
  graph.checkpoint_data = &fault;
  g_assert_cmpint (wyl_fact_graph_restore_companion_link_post_publish
        (&resolver, &graph, lease, retained, exact_operation_uuid,
      restore_uuid, replacement_uuid, &old_identity, &new_identity, &dual), ==,
      WYRELOG_E_IO);
  g_assert_true (fault.fired);
  g_assert_null (dual);
  g_assert_true (g_file_test (new_companion, G_FILE_TEST_EXISTS));
  graph.checkpoint = NULL;
  graph.checkpoint_data = NULL;
  g_assert_cmpint (wyl_fact_graph_restore_companion_link_post_publish
        (&resolver, &graph, lease, retained, exact_operation_uuid,
      restore_uuid, replacement_uuid, &old_identity, &new_identity, &dual), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (dual, &graph), ==, WYRELOG_E_OK);
  g_clear_pointer (&dual, wyl_fact_graph_provisioned_restore_witness_free);
  g_assert_cmpint (wyl_fact_graph_restore_companion_link_post_publish
        (&resolver, &graph, lease, NULL, exact_operation_uuid,
      restore_uuid, replacement_uuid, &old_identity, &new_identity, &dual), ==,
      WYRELOG_E_OK);
  g_clear_pointer (&dual, wyl_fact_graph_provisioned_restore_witness_free);
  g_assert_cmpint (g_remove (new_companion), ==, 0);
  g_assert_cmpint (wyl_fact_graph_restore_post_publish_shape_open
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &new_identity,
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION, &shape), !=,
      WYRELOG_E_OK);
  g_assert_null (shape);
  g_assert_cmpint (symlink (main_path, new_companion), ==, 0);
  g_assert_cmpint (wyl_fact_graph_restore_post_publish_reserved_shape_open
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &new_identity, &observed, &shape), ==,
      WYRELOG_E_POLICY);
  g_assert_null (shape);
  g_assert_cmpint (wyl_fact_graph_restore_post_publish_shape_open
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &new_identity,
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION, &shape), !=,
      WYRELOG_E_OK);
  g_assert_null (shape);
  g_assert_cmpint (g_remove (new_companion), ==, 0);
  g_assert_true (g_file_set_contents (new_companion, "foreign", -1, NULL));
  g_assert_cmpint (g_chmod (new_companion, 0600), ==, 0);
  g_assert_cmpint (wyl_fact_graph_restore_post_publish_reserved_shape_open
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &new_identity, &observed, &shape), ==,
      WYRELOG_E_POLICY);
  g_assert_null (shape);
  g_assert_cmpint (wyl_fact_graph_restore_post_publish_shape_open
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &new_identity,
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION, &shape), ==,
      WYRELOG_E_POLICY);
  g_assert_null (shape);
  g_assert_cmpint (wyl_fact_graph_restore_companion_link_post_publish
        (&resolver, &graph, lease, retained, exact_operation_uuid,
      restore_uuid, replacement_uuid, &old_identity, &new_identity, &dual), ==,
      WYRELOG_E_POLICY);
  g_assert_null (dual);
  g_assert_cmpint (g_remove (new_companion), ==, 0);
  g_assert_cmpint (link (main_path, new_companion), ==, 0);
  WylFactGraphRestoreSelectedCleanupShape cleanup =
      WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID;
  g_assert_cmpint (wyl_fact_graph_restore_selected_cleanup_shape_open
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &new_identity, &cleanup), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (cleanup, ==,
      WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL);
  g_autofree gchar *parked_old_companion = g_strconcat (old_companion,
          ".parked", NULL);
  RestoreOldNameSwap old_swap = {
    old_companion, parked_old_companion, FALSE
  };
  graph.checkpoint = replace_restore_old_name_before_unlink;
  graph.checkpoint_data = &old_swap;
  g_assert_cmpint (wyl_fact_graph_restore_selected_cleanup_execute
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &new_identity), ==, WYRELOG_E_POLICY);
  g_assert_true (old_swap.fired);
  graph.checkpoint = NULL;
  graph.checkpoint_data = NULL;
  g_autofree gchar *foreign_contents = NULL;
  g_assert_true (g_file_get_contents (old_companion, &foreign_contents,
      NULL, NULL));
  g_assert_cmpstr (foreign_contents, ==, "foreign");
  g_assert_cmpint (g_remove (old_companion), ==, 0);
  g_assert_cmpint (g_rename (parked_old_companion, old_companion), ==, 0);
  ExactStageFault companion_cleanup_fault = {
    "restore-selected-after-companion-unlink", FALSE
  };
  graph.checkpoint = fail_exact_stage_checkpoint_once;
  graph.checkpoint_data = &companion_cleanup_fault;
  g_assert_cmpint (wyl_fact_graph_restore_selected_cleanup_execute
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &new_identity), ==, WYRELOG_E_IO);
  g_assert_true (companion_cleanup_fault.fired);
  graph.checkpoint = NULL;
  graph.checkpoint_data = NULL;
  g_assert_cmpint (wyl_fact_graph_restore_selected_cleanup_shape_open
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &new_identity, &cleanup), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (cleanup, ==,
      WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_PARTIAL);
  g_assert_true (g_file_set_contents (foreign, "foreign", -1, NULL));
  g_assert_cmpint (wyl_fact_graph_restore_selected_cleanup_shape_open
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &new_identity, &cleanup), ==,
      WYRELOG_E_POLICY);
  g_assert_cmpint (cleanup, ==,
      WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID);
  g_assert_cmpint (g_remove (foreign), ==, 0);
  ExactStageFault cleanup_fault = {
    "restore-selected-after-rollback-unlink", FALSE
  };
  graph.checkpoint = fail_exact_stage_checkpoint_once;
  graph.checkpoint_data = &cleanup_fault;
  g_assert_cmpint (wyl_fact_graph_restore_selected_cleanup_execute
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &new_identity), ==, WYRELOG_E_IO);
  g_assert_true (cleanup_fault.fired);
  graph.checkpoint = NULL;
  graph.checkpoint_data = NULL;
  g_assert_cmpint (wyl_fact_graph_restore_selected_cleanup_shape_open
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &new_identity, &cleanup), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (cleanup, ==,
      WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL);
  g_assert_cmpint (wyl_fact_graph_restore_selected_cleanup_execute
        (&resolver, &graph, lease, exact_operation_uuid, restore_uuid,
      replacement_uuid, &old_identity, &new_identity), ==, WYRELOG_E_OK);
  wyl_fact_graph_directory_clear (&graph);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_graph_locator_clear (&locator);
  g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
  remove_tree (root);
#endif
}

static void
test_posix_resolver_exact_stage_create_open_publish (void)
{
  g_autofree gchar *root = make_root ();
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphStage stage = WYL_FACT_GRAPH_STAGE_INIT;
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant", "graph"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &graph), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_directory_stage_create_exact (&graph,
      exact_operation_uuid, &stage), ==, WYRELOG_E_OK);
  g_assert_cmpstr (stage.stage_basename, ==,
      "provision-01890f47-3c4b-7cc2-b8c4-dc0c0c070544.sqlite");
  g_assert_cmpstr (stage.final_basename, ==, "facts.duckdb");
  g_assert_cmpint (write (stage.fd, "held", 4), ==, 4);
  g_assert_cmpint (wyl_fact_graph_stage_sync (&stage), ==, WYRELOG_E_OK);
  wyl_fact_graph_stage_clear (&stage);

  g_assert_cmpint (wyl_fact_graph_directory_stage_open_exact (&graph,
      exact_operation_uuid, &stage), ==, WYRELOG_E_OK);
#ifdef __linux__
  g_assert_cmpint (wyl_fact_graph_stage_publish (&graph, &stage), ==,
      WYRELOG_E_OK);
  g_autofree gchar *final_path =
      wyl_fact_graph_directory_descriptive_file (&graph, "facts.duckdb");
  g_autofree gchar *contents = NULL;
  g_assert_true (g_file_get_contents (final_path, &contents, NULL, NULL));
  g_assert_cmpstr (contents, ==, "held");

  /* A post-link crash leaves the precise stage and final aliases.  That is
   * the only nlink=2 form the exact reopen API accepts. */
  g_assert_cmpint (wyl_fact_graph_directory_stage_open_exact (&graph,
      exact_operation_uuid, &stage), ==, WYRELOG_E_OK);
  wyl_fact_graph_stage_clear (&stage);
#else
  g_assert_cmpint (wyl_fact_graph_stage_publish (&graph, &stage), ==,
      WYRELOG_E_POLICY);
  g_autofree gchar *final_path =
      wyl_fact_graph_directory_descriptive_file (&graph, "facts.duckdb");
  g_assert_false (g_file_test (final_path, G_FILE_TEST_EXISTS));
  wyl_fact_graph_stage_clear (&stage);
#endif
  wyl_fact_graph_directory_clear (&graph);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
}

static void
test_posix_resolver_exact_stage_rejects_conflicts_and_invalid_ids (void)
{
  g_autofree gchar *root = make_root ();
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphStage stage = WYL_FACT_GRAPH_STAGE_INIT;
  WylFactGraphStage conflict = WYL_FACT_GRAPH_STAGE_INIT;
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant", "graph"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &graph), ==, WYRELOG_E_OK);
  static const gchar *invalid[] = {
    "", "../01890f47-3c4b-7cc2-b8c4-dc0c0c070544",
    "01890f47-3c4b-6cc2-b8c4-dc0c0c070544",
    "01890F47-3C4B-7CC2-B8C4-DC0C0C070544",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (invalid); i++)
    g_assert_cmpint (wyl_fact_graph_directory_stage_create_exact (&graph,
        invalid[i], &stage), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_fact_graph_directory_stage_open_exact (&graph,
      exact_operation_uuid, &stage), ==, WYRELOG_E_NOT_FOUND);
  g_assert_cmpint (wyl_fact_graph_directory_stage_create_exact (&graph,
      exact_operation_uuid, &stage), ==, WYRELOG_E_OK);
  g_assert_cmpint (write (stage.fd, "first", 5), ==, 5);
  g_assert_cmpint (wyl_fact_graph_directory_stage_create_exact (&graph,
      exact_operation_uuid, &conflict), ==, WYRELOG_E_BUSY);
  gchar buffer[6] = { 0 };
  g_assert_cmpint (pread (stage.fd, buffer, 5, 0), ==, 5);
  g_assert_cmpstr (buffer, ==, "first");
  g_assert_cmpint (wyl_fact_graph_stage_abort (&graph, &stage), ==,
      WYRELOG_E_POLICY);
  wyl_fact_graph_stage_clear (&stage);
  wyl_fact_graph_stage_clear (&conflict);
  wyl_fact_graph_directory_clear (&graph);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
}

static void
test_posix_resolver_exact_stage_adversarial_states (void)
{
  g_autofree gchar *root = make_root ();
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphStage stage = WYL_FACT_GRAPH_STAGE_INIT;
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant", "graph"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &graph), ==, WYRELOG_E_OK);
  g_autofree gchar *graph_path =
      wyl_fact_graph_directory_descriptive_path (&graph);
  g_autofree gchar *stage_path = g_build_filename (graph_path,
          "provision-01890f47-3c4b-7cc2-b8c4-dc0c0c070544.sqlite", NULL);
  g_autofree gchar *final_path = g_build_filename (graph_path, "facts.duckdb",
          NULL);
  g_autofree gchar *outside = g_build_filename (root, "outside", NULL);
  g_assert_true (g_file_set_contents (outside, "outside", -1, NULL));
  g_assert_cmpint (g_chmod (outside, 0600), ==, 0);

  /* A symlink at the recorded name is rejected and never removed. */
  g_assert_cmpint (symlink (outside, stage_path), ==, 0);
  g_assert_cmpint (wyl_fact_graph_directory_stage_open_exact (&graph,
      exact_operation_uuid, &stage), ==, WYRELOG_E_POLICY);
  g_assert_true (g_file_test (stage_path, G_FILE_TEST_IS_SYMLINK));
  g_assert_cmpint (g_remove (stage_path), ==, 0);

  g_assert_cmpint (wyl_fact_graph_directory_stage_create_exact (&graph,
      exact_operation_uuid, &stage), ==, WYRELOG_E_OK);
  g_assert_cmpint (write (stage.fd, "held", 4), ==, 4);
  wyl_fact_graph_stage_clear (&stage);
  g_autofree gchar *alias = g_build_filename (graph_path, "foreign-link",
          NULL);
  g_assert_cmpint (link (stage_path, alias), ==, 0);
  g_assert_cmpint (wyl_fact_graph_directory_stage_open_exact (&graph,
      exact_operation_uuid, &stage), ==, WYRELOG_E_POLICY);
  g_assert_true (g_file_test (alias, G_FILE_TEST_IS_REGULAR));
  g_assert_cmpint (g_remove (alias), ==, 0);

  /* The one permitted two-link form is the recorded stage plus final. */
  g_assert_cmpint (link (stage_path, final_path), ==, 0);
  g_assert_cmpint (wyl_fact_graph_directory_stage_open_exact (&graph,
      exact_operation_uuid, &stage), ==, WYRELOG_E_OK);
  wyl_fact_graph_stage_clear (&stage);
  g_assert_cmpint (link (stage_path, alias), ==, 0);
  g_assert_cmpint (wyl_fact_graph_directory_stage_open_exact (&graph,
      exact_operation_uuid, &stage), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (g_remove (alias), ==, 0);
  g_assert_cmpint (g_remove (final_path), ==, 0);

  /* The held descriptor is the only link source.  Replacing its name during
   * the test seam cannot publish the foreign replacement. */
  g_assert_cmpint (wyl_fact_graph_directory_stage_open_exact (&graph,
      exact_operation_uuid, &stage), ==, WYRELOG_E_OK);
  g_autofree gchar *backup = g_strdup_printf ("%s-held", stage_path);
  ExactStageReplacement replacement = { stage_path, backup, FALSE };
  graph.checkpoint = replace_exact_stage_name;
  graph.checkpoint_data = &replacement;
#ifdef __linux__
  g_assert_cmpint (wyl_fact_graph_stage_publish (&graph, &stage), ==,
      WYRELOG_E_OK);
  g_assert_true (replacement.fired);
  g_autofree gchar *contents = NULL;
  g_assert_true (g_file_get_contents (final_path, &contents, NULL, NULL));
  g_assert_cmpstr (contents, ==, "held");
  g_clear_pointer (&contents, g_free);
  g_assert_true (g_file_get_contents (stage_path, &contents, NULL, NULL));
  g_assert_cmpstr (contents, ==, "foreign");
  g_clear_pointer (&contents, g_free);
  g_assert_true (g_file_get_contents (backup, &contents, NULL, NULL));
  g_assert_cmpstr (contents, ==, "held");
#else
  g_assert_cmpint (wyl_fact_graph_stage_publish (&graph, &stage), ==,
      WYRELOG_E_POLICY);
  g_assert_false (g_file_test (final_path, G_FILE_TEST_EXISTS));
  g_assert_true (replacement.fired);
#endif
  graph.checkpoint = NULL;
  graph.checkpoint_data = NULL;

  wyl_fact_graph_stage_clear (&stage);
  wyl_fact_graph_directory_clear (&graph);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
}

static void
test_posix_resolver_exact_stage_collision_and_durability (void)
{
  g_autofree gchar *root = make_root ();
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphStage stage = WYL_FACT_GRAPH_STAGE_INIT;
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant", "graph"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &graph), ==, WYRELOG_E_OK);
  g_autofree gchar *final_path =
      wyl_fact_graph_directory_descriptive_file (&graph, "facts.duckdb");
  g_assert_cmpint (wyl_fact_graph_directory_stage_create_exact (&graph,
      exact_operation_uuid, &stage), ==, WYRELOG_E_OK);
  g_assert_cmpint (write (stage.fd, "held", 4), ==, 4);
  g_assert_true (g_file_set_contents (final_path, "foreign", -1, NULL));
  g_assert_cmpint (g_chmod (final_path, 0600), ==, 0);
  g_assert_cmpint (wyl_fact_graph_stage_publish (&graph, &stage), ==,
      WYRELOG_E_POLICY);
  g_autofree gchar *contents = NULL;
  g_assert_true (g_file_get_contents (final_path, &contents, NULL, NULL));
  g_assert_cmpstr (contents, ==, "foreign");
  g_assert_cmpint (g_remove (final_path), ==, 0);

#ifdef __linux__
  /* A fault after the FD-based link leaves only the known recoverable pair;
   * retry then reaches the parent-sync seam and likewise cannot claim
   * completion before the directory sync succeeds. */
  ExactStageFault fault = { "stage-linked", FALSE };
  graph.checkpoint = fail_exact_stage_checkpoint_once;
  graph.checkpoint_data = &fault;
  g_assert_cmpint (wyl_fact_graph_stage_publish (&graph, &stage), ==,
      WYRELOG_E_IO);
  g_assert_true (fault.fired);
  g_clear_pointer (&contents, g_free);
  g_assert_true (g_file_get_contents (final_path, &contents, NULL, NULL));
  g_assert_cmpstr (contents, ==, "held");

  g_autofree gchar *backup = g_strdup_printf ("%s-held", final_path);
  ExactFinalReplacement replacement = { final_path, backup, FALSE };
  graph.checkpoint = replace_exact_final_after_sync;
  graph.checkpoint_data = &replacement;
  g_assert_cmpint (wyl_fact_graph_stage_publish (&graph, &stage), ==,
      WYRELOG_E_POLICY);
  g_assert_true (replacement.fired);
  g_clear_pointer (&contents, g_free);
  g_assert_true (g_file_get_contents (final_path, &contents, NULL, NULL));
  g_assert_cmpstr (contents, ==, "foreign");
  g_assert_cmpint (g_remove (final_path), ==, 0);
  graph.checkpoint = NULL;
  graph.checkpoint_data = NULL;
  g_assert_cmpint (wyl_fact_graph_stage_publish (&graph, &stage), ==,
      WYRELOG_E_OK);
#else
  g_assert_cmpint (wyl_fact_graph_stage_publish (&graph, &stage), ==,
      WYRELOG_E_POLICY);
  g_assert_false (g_file_test (final_path, G_FILE_TEST_EXISTS));
#endif
  wyl_fact_graph_stage_clear (&stage);
  wyl_fact_graph_directory_clear (&graph);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
}

static void
test_posix_resolver_exact_stage_create_sync_failure (void)
{
  g_autofree gchar *root = make_root ();
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphStage stage = WYL_FACT_GRAPH_STAGE_INIT;
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant", "graph"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &graph), ==, WYRELOG_E_OK);
  ExactStageFault fault = { "stage-created", FALSE };
  graph.checkpoint = fail_exact_stage_checkpoint_once;
  graph.checkpoint_data = &fault;
  g_assert_cmpint (wyl_fact_graph_directory_stage_create_exact (&graph,
      exact_operation_uuid, &stage), ==, WYRELOG_E_IO);
  g_assert_true (fault.fired);
  g_assert_cmpint (stage.fd, ==, -1);
  /* Failure never advertises a durable create, but it also never unlinks the
   * exact name by a potentially substituted pathname. */
  graph.checkpoint = NULL;
  graph.checkpoint_data = NULL;
  g_assert_cmpint (wyl_fact_graph_directory_stage_open_exact (&graph,
      exact_operation_uuid, &stage), ==, WYRELOG_E_OK);
  wyl_fact_graph_stage_clear (&stage);
  fault = (ExactStageFault) {
    "stage-create-parent-synced", FALSE
  };
  graph.checkpoint = fail_exact_stage_checkpoint_once;
  graph.checkpoint_data = &fault;
  g_assert_cmpint (wyl_fact_graph_directory_stage_create_exact (&graph,
      "01890f47-3c4b-7cc2-b8c4-dc0c0c070545", &stage), ==, WYRELOG_E_IO);
  g_assert_true (fault.fired);
  g_assert_cmpint (stage.fd, ==, -1);
  graph.checkpoint = NULL;
  graph.checkpoint_data = NULL;
  g_assert_cmpint (wyl_fact_graph_directory_stage_open_exact (&graph,
      "01890f47-3c4b-7cc2-b8c4-dc0c0c070545", &stage), ==, WYRELOG_E_OK);
  wyl_fact_graph_stage_clear (&stage);
  wyl_fact_graph_directory_clear (&graph);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
}

typedef struct
{
  const gchar *point;
  gboolean fired;
} PublishFault;

static wyrelog_error_t
fail_publish_checkpoint_once (const gchar *point, gpointer user_data)
{
  PublishFault *fault = user_data;
  if (!fault->fired && g_strcmp0 (point, fault->point) == 0) {
    fault->fired = TRUE;
    return WYRELOG_E_IO;
  }
  return WYRELOG_E_OK;
}

static void
test_posix_resolver_opens_nested_relative_regular_file (void)
{
  g_autofree gchar *root = make_root ();
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphRegularFile file = WYL_FACT_GRAPH_REGULAR_FILE_INIT;
  g_autofree gchar *tenant = g_build_filename (root, "tenant", NULL);
  g_autofree gchar *graph = g_build_filename (tenant, "graph", NULL);
  g_autofree gchar *legacy = g_build_filename (graph, "legacy", NULL);
  g_autofree gchar *nested = g_build_filename (legacy, "nested", NULL);
  g_autofree gchar *path = g_build_filename (nested, "facts.duckdb", NULL);

  g_assert_cmpint (g_mkdir (tenant, 0700), ==, 0);
  g_assert_cmpint (g_mkdir (graph, 0700), ==, 0);
  g_assert_cmpint (g_mkdir (legacy, 0700), ==, 0);
  g_assert_cmpint (g_mkdir (nested, 0700), ==, 0);
  g_assert_true (g_file_set_contents (path, "duck", 4, NULL));
  g_assert_cmpint (g_chmod (path, 0600), ==, 0);

  g_assert_true (wyl_fact_graph_relative_path_is_valid
        ("tenant/graph/legacy/nested/facts.duckdb"));
  static const gchar *invalid[] = {
    "", "/", ".", "..", "tenant//graph", "tenant/./graph",
    "tenant/../graph", "tenant\\graph", "tenant:graph",
    "tenant/graph/",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (invalid); i++)
    g_assert_false (wyl_fact_graph_relative_path_is_valid (invalid[i]));

  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_relative_regular (&resolver,
      "tenant/graph/legacy/nested/facts.duckdb", &file), ==, WYRELOG_E_OK);
  g_assert_cmpuint (file.size_bytes, ==, 4);
  gchar contents[5] = { 0 };
  g_assert_cmpint (read (file.fd, contents, 4), ==, 4);
  g_assert_cmpstr (contents, ==, "duck");
  wyl_fact_graph_regular_file_clear (&file);

  wyl_fact_graph_resolver_clear (&resolver);
  remove_tree (root);
}

static void
test_posix_resolver_rejects_hardlink_and_aliases (void)
{
  g_autofree gchar *root = make_root ();
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphRegularFile file = WYL_FACT_GRAPH_REGULAR_FILE_INIT;
  g_autofree gchar *tenant = g_build_filename (root, "tenant", NULL);
  g_autofree gchar *graph = g_build_filename (tenant, "graph", NULL);
  g_autofree gchar *legacy = g_build_filename (graph, "legacy", NULL);
  g_autofree gchar *path = g_build_filename (legacy, "facts.duckdb", NULL);
  g_autofree gchar *hardlink = g_build_filename (legacy, "facts-hard.duckdb",
          NULL);
  g_autofree gchar *branch_link = g_build_filename (graph, "legacy-link",
          NULL);
  g_autofree gchar *final_link = g_build_filename (legacy, "facts-link.duckdb",
          NULL);
  g_autofree gchar *outside = g_build_filename (root, "outside", NULL);

  g_assert_cmpint (g_mkdir (tenant, 0700), ==, 0);
  g_assert_cmpint (g_mkdir (graph, 0700), ==, 0);
  g_assert_cmpint (g_mkdir (legacy, 0700), ==, 0);
  g_assert_true (g_file_set_contents (path, "duck", 4, NULL));
  g_assert_cmpint (g_chmod (path, 0600), ==, 0);
  g_assert_cmpint (link (path, hardlink), ==, 0);

  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_relative_regular (&resolver,
      "tenant/graph/legacy/facts.duckdb", &file), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (g_unlink (hardlink), ==, 0);

  g_assert_true (g_file_set_contents (outside, "outside", -1, NULL));
  g_assert_cmpint (g_chmod (outside, 0600), ==, 0);
  g_assert_cmpint (symlink (outside, branch_link), ==, 0);
  g_assert_cmpint (wyl_fact_graph_resolver_open_relative_regular (&resolver,
      "tenant/graph/legacy-link/facts.duckdb", &file), ==,
      WYRELOG_E_POLICY);
  g_assert_cmpint (g_remove (branch_link), ==, 0);

  g_assert_cmpint (symlink (outside, final_link), ==, 0);
  g_assert_cmpint (wyl_fact_graph_resolver_open_relative_regular (&resolver,
      "tenant/graph/legacy/facts-link.duckdb", &file), ==,
      WYRELOG_E_POLICY);
  g_assert_cmpint (g_remove (final_link), ==, 0);

  wyl_fact_graph_regular_file_clear (&file);
  wyl_fact_graph_resolver_clear (&resolver);
  remove_tree (root);
}

static void
test_posix_resolver_publish_retries_converge (void)
{
  g_autofree gchar *root = make_root ();
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant", "graph"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &graph), ==, WYRELOG_E_OK);

  static const gchar *points[] = { "stage-linked", "stage-unlinked" };
  for (gsize i = 0; i < G_N_ELEMENTS (points); i++) {
    g_autofree gchar *final = g_strdup_printf ("facts-%zu.duckdb", i);
    WylFactGraphStage stage = WYL_FACT_GRAPH_STAGE_INIT;
    g_assert_cmpint (wyl_fact_graph_directory_stage_create (&graph, final,
        &stage), ==, WYRELOG_E_OK);
    PublishFault fault = {.point = points[i] };
    graph.checkpoint = fail_publish_checkpoint_once;
    graph.checkpoint_data = &fault;
    g_assert_cmpint (wyl_fact_graph_stage_publish (&graph, &stage), ==,
        WYRELOG_E_IO);
    g_assert_true (fault.fired);
    if (i == 0)
      g_assert_cmpint (wyl_fact_graph_stage_abort (&graph, &stage), ==,
          WYRELOG_E_POLICY);
    graph.checkpoint = NULL;
    graph.checkpoint_data = NULL;
    g_assert_cmpint (wyl_fact_graph_stage_publish (&graph, &stage), ==,
        WYRELOG_E_OK);
    g_assert_cmpint (stage.fd, ==, -1);
  }

  wyl_fact_graph_directory_clear (&graph);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
}

static void
test_posix_resolver_rejects_stage_tampering_and_cross_graph_use (void)
{
  g_autofree gchar *root = make_root ();
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphLocator locator_a = { 0 };
  WylFactGraphLocator locator_b = { 0 };
  WylFactGraphDirectory graph_a = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphDirectory graph_b = WYL_FACT_GRAPH_DIRECTORY_INIT;
  WylFactGraphStage stage = WYL_FACT_GRAPH_STAGE_INIT;
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator_a, "tenant", "a"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator_b, "tenant", "b"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator_a, TRUE, &graph_a), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator_b, TRUE, &graph_b), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_directory_stage_create (&graph_a,
      "facts.duckdb", &stage), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_stage_publish (&graph_b, &stage), ==,
      WYRELOG_E_INVALID);
  g_autofree gchar *valid_final = g_steal_pointer (&stage.final_basename);
  stage.final_basename = g_strdup ("../foreign");
  g_assert_cmpint (wyl_fact_graph_stage_publish (&graph_a, &stage), ==,
      WYRELOG_E_INVALID);
  g_free (stage.final_basename);
  stage.final_basename = g_steal_pointer (&valid_final);
  g_assert_cmpint (wyl_fact_graph_stage_abort (&graph_a, &stage), ==,
      WYRELOG_E_OK);

  wyl_fact_graph_stage_clear (&stage);
  wyl_fact_graph_directory_clear (&graph_b);
  wyl_fact_graph_directory_clear (&graph_a);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_graph_locator_clear (&locator_b);
  wyl_fact_graph_locator_clear (&locator_a);
  remove_tree (root);
}

typedef struct
{
  const gchar *expected_point;
  const gchar *target;
  const gchar *backup;
  const gchar *outside;
  gboolean directory;
  gboolean fired;
} ResolverRace;

static wyrelog_error_t
replace_at_resolver_checkpoint (const gchar *point, gpointer user_data)
{
  ResolverRace *race = user_data;
  if (g_strcmp0 (point, race->expected_point) != 0)
    return WYRELOG_E_OK;
  g_assert_false (race->fired);
  race->fired = TRUE;
  g_assert_cmpint (g_rename (race->target, race->backup), ==, 0);
  if (race->directory)
    g_assert_cmpint (g_mkdir (race->target, 0700), ==, 0);
  else
    g_assert_cmpint (symlink (race->outside, race->target), ==, 0);
  return WYRELOG_E_OK;
}

static void
restore_raced_target (ResolverRace *race)
{
  g_assert_true (race->fired);
  if (race->directory)
    g_assert_cmpint (g_rmdir (race->target), ==, 0);
  else
    g_assert_cmpint (g_remove (race->target), ==, 0);
  g_assert_cmpint (g_rename (race->backup, race->target), ==, 0);
}

static void
test_posix_resolver_checkpoint_replacements_fail_closed (void)
{
  g_autofree gchar *root = make_root ();
  WylFactGraphLocator locator = { 0 };
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant", "graph"),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &graph), ==, WYRELOG_E_OK);
  wyl_fact_graph_directory_clear (&graph);

  g_autofree gchar *tenant = g_build_filename (root,
          locator.tenant_component, NULL);
  g_autofree gchar *graph_path = g_build_filename (tenant,
          locator.graph_component, NULL);
  static const gchar *points[] = {
    "root-opened", "tenant-opened", "graph-opened",
  };
  const gchar *targets[] = { root, tenant, graph_path };
  for (gsize i = 0; i < G_N_ELEMENTS (points); i++) {
    g_autofree gchar *backup = g_strdup_printf ("%s-raced", targets[i]);
    ResolverRace race = {
      .expected_point = points[i],
      .target = targets[i],
      .backup = backup,
      .directory = TRUE,
    };
    wyl_fact_graph_resolver_set_checkpoint_for_test (&resolver,
        replace_at_resolver_checkpoint, &race);
    g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
        &locator, FALSE, &graph), ==, WYRELOG_E_POLICY);
    restore_raced_target (&race);
  }

  wyl_fact_graph_resolver_set_checkpoint_for_test (&resolver, NULL, NULL);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, FALSE, &graph), ==, WYRELOG_E_OK);
  g_autofree gchar *file = g_build_filename (graph_path, "facts.duckdb",
          NULL);
  g_assert_true (g_file_set_contents (file, "db", 2, NULL));
  g_assert_cmpint (g_chmod (file, 0600), ==, 0);
  g_autofree gchar *backup = g_strdup_printf ("%s-raced", file);
  g_autofree gchar *outside = g_build_filename (root, "outside", NULL);
  g_assert_true (g_file_set_contents (outside, "outside", -1, NULL));
  g_assert_cmpint (g_chmod (outside, 0600), ==, 0);
  ResolverRace file_race = {
    .expected_point = "file-opened",
    .target = file,
    .backup = backup,
    .outside = outside,
  };
  graph.checkpoint = replace_at_resolver_checkpoint;
  graph.checkpoint_data = &file_race;
  gint fd = -1;
  g_assert_cmpint (wyl_fact_graph_directory_open_file (&graph,
      "facts.duckdb", FALSE, &fd), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (fd, ==, -1);
  restore_raced_target (&file_race);

  wyl_fact_graph_directory_clear (&graph);
  wyl_fact_graph_resolver_clear (&resolver);
  wyl_fact_graph_locator_clear (&locator);
  remove_tree (root);
}
#endif

#ifndef G_OS_WIN32
static wyrelog_error_t
delete_fail_after_unlink (const gchar *point, gpointer data)
{
  guint *remaining = data;
  if (g_str_equal (point, "after_unlink") && --*remaining == 0)
    return WYRELOG_E_IO;
  return WYRELOG_E_OK;
}

static void
test_tenant_delete_manifest (void)
{
  for (guint fault = 1; fault <= 3; fault++) {
    g_autofree gchar *root = make_root ();
    g_autofree gchar *encoded = NULL;
    g_assert_cmpint (wyl_fact_graph_component_encode ("delete-tenant", &encoded), ==, WYRELOG_E_OK);
    g_autofree gchar *tenant = g_build_filename (root, encoded, NULL);
    g_autofree gchar *graph = g_build_filename (tenant, "graph", NULL);
    g_autofree gchar *file = g_build_filename (graph, "facts.duckdb", NULL);
    g_assert_cmpint (g_mkdir_with_parents (graph, 0700), ==, 0);
    g_assert_true (g_file_set_contents (file, "facts", -1, NULL));
    /* Keep both directories alive to guarantee distinct inodes: mkdir after
     * deleting the original may immediately reuse its inode. */
    g_autofree gchar *replacement = g_build_filename (root, "replacement", NULL);
    g_assert_cmpint (g_mkdir (replacement, 0700), ==, 0);
    struct stat original_stat = { 0 }, replacement_stat = { 0 };
    g_assert_cmpint (stat (tenant, &original_stat), ==, 0);
    g_assert_cmpint (stat (replacement, &replacement_stat), ==, 0);
    g_assert_true (original_stat.st_dev == replacement_stat.st_dev);
    g_assert_true (original_stat.st_ino != replacement_stat.st_ino);
    g_autofree gchar *sentinel = g_build_filename (replacement, "sentinel", NULL);
    g_assert_true (g_file_set_contents (sentinel, "preserve", -1, NULL));
    g_autoptr (WylFactRootWriterLease) lease = NULL;
    g_assert_cmpint (wyl_fact_root_writer_lease_acquire (root, &lease), ==, WYRELOG_E_OK);
    WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
    g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==, WYRELOG_E_OK);
    g_autofree gchar *manifest = NULL;
    g_assert_cmpint (wyl_fact_tenant_delete_manifest_prepare (&resolver, lease, "delete-tenant", &manifest), ==, WYRELOG_E_OK);
    g_autofree gchar *saved = g_build_filename (root, "saved-tenant", NULL);
    g_assert_cmpint (g_rename (tenant, saved), ==, 0);
    g_assert_cmpint (g_mkdir (tenant, 0700), ==, 0);
    g_assert_cmpint (wyl_fact_tenant_delete_manifest_resume (&resolver, lease, manifest, NULL, NULL), ==, WYRELOG_E_POLICY);
    g_assert_cmpint (g_rmdir (tenant), ==, 0);
    g_assert_cmpint (g_rename (saved, tenant), ==, 0);
    g_autofree gchar *link_path = g_build_filename (graph, "unsafe-link", NULL);
    g_assert_cmpint (symlink (root, link_path), ==, 0);
    g_autofree gchar *unsafe_manifest = NULL;
    g_assert_cmpint (wyl_fact_tenant_delete_manifest_prepare (&resolver, lease, "delete-tenant", &unsafe_manifest), ==, WYRELOG_E_POLICY);
    g_assert_null (unsafe_manifest);
    g_assert_cmpint (g_unlink (link_path), ==, 0);
    guint remaining = fault;
    g_assert_cmpint (wyl_fact_tenant_delete_manifest_resume (&resolver, lease, manifest, delete_fail_after_unlink, &remaining), ==, WYRELOG_E_IO);
    wyl_fact_graph_resolver_clear (&resolver);
    g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
    g_assert_cmpint (wyl_fact_root_writer_lease_acquire (root, &lease), ==, WYRELOG_E_OK);
    g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==, WYRELOG_E_OK);
    g_assert_cmpint (wyl_fact_tenant_delete_manifest_resume (&resolver, lease, manifest, NULL, NULL), ==, WYRELOG_E_OK);
    g_assert_false (g_file_test (tenant, G_FILE_TEST_EXISTS));
    g_assert_cmpint (wyl_fact_tenant_delete_manifest_resume (&resolver, lease, manifest, NULL, NULL), ==, WYRELOG_E_OK);
    g_assert_cmpint (g_rename (replacement, tenant), ==, 0);
    g_assert_cmpint (wyl_fact_tenant_delete_manifest_resume (&resolver, lease, manifest, NULL, NULL), ==, WYRELOG_E_POLICY);
    g_assert_true (g_file_test (tenant, G_FILE_TEST_IS_DIR));
    g_autofree gchar *moved_sentinel = g_build_filename (tenant, "sentinel", NULL);
    g_autofree gchar *contents = NULL;
    g_assert_true (g_file_get_contents (moved_sentinel, &contents, NULL, NULL));
    g_assert_cmpstr (contents, ==, "preserve");
    wyl_fact_graph_resolver_clear (&resolver);
    g_clear_pointer (&lease, wyl_fact_root_writer_lease_release);
    remove_tree (root);
  }
}
#endif

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/fact-graph-locator/encoding/vectors",
      test_encoding_vectors);
  g_test_add_func ("/fact-graph-locator/encoding/collisions",
      test_encoding_is_collision_free_for_candidates);
  g_test_add_func ("/fact-graph-locator/encoding/long",
      test_encoding_long_value);
  g_test_add_func ("/fact-graph-locator/encoding/reject-noncanonical",
      test_decoder_rejects_noncanonical_components);
  g_test_add_func ("/fact-graph-locator/metadata/owner-mode",
      test_owner_mode_contract);
#ifndef G_OS_WIN32
  g_test_add_func
    ("/fact-graph-locator/restore-inventory/stat-ignores-allocation",
      test_restore_inventory_stat_ignores_allocation);
#endif
  g_test_add_func ("/fact-graph-locator/locator/round-trip",
      test_locator_round_trip);
  g_test_add_func ("/fact-graph-locator/locator/reject-tampered",
      test_locator_rejects_manually_tampered_components);
#ifndef G_OS_WIN32
  g_test_add_func ("/fact-graph-locator/posix/tenant-delete", test_tenant_delete_manifest);
  g_test_add_func ("/fact-graph-locator/posix/create",
      test_posix_resolver_creates_validated_graph);
  g_test_add_func ("/fact-graph-locator/posix/symlinks",
      test_posix_resolver_rejects_symlinked_components);
  g_test_add_func ("/fact-graph-locator/posix/root-replacement",
      test_posix_resolver_rejects_root_replacement);
  g_test_add_func ("/fact-graph-locator/posix/type-mode",
      test_posix_resolver_rejects_wrong_type_and_mode);
  g_test_add_func ("/fact-graph-locator/posix/component-lengths",
      test_posix_resolver_component_length_boundaries);
  g_test_add_func ("/fact-graph-locator/posix/stage-publish",
      test_posix_resolver_stages_and_publishes_durably);
  g_test_add_func ("/fact-graph-locator/posix/stage-abort-substitution",
      test_posix_resolver_stage_abort_and_final_substitution);
  g_test_add_func ("/fact-graph-locator/posix/graph-replacement-file-mode",
      test_posix_resolver_rejects_graph_replacement_and_file_mode);
  g_test_add_func ("/fact-graph-locator/posix/relative-regular-nested",
      test_posix_resolver_opens_nested_relative_regular_file);
  g_test_add_func ("/fact-graph-locator/posix/relative-regular-rejects-aliases",
      test_posix_resolver_rejects_hardlink_and_aliases);
  g_test_add_func ("/fact-graph-locator/posix/no-overwrite-stage-replacement",
      test_posix_resolver_never_overwrites_final_or_replaced_stage);
  g_test_add_func ("/fact-graph-locator/posix/exact-stage-create-open-publish",
      test_posix_resolver_exact_stage_create_open_publish);
  g_test_add_func ("/fact-graph-locator/posix/exact-stage-conflicts-invalid",
      test_posix_resolver_exact_stage_rejects_conflicts_and_invalid_ids);
  g_test_add_func ("/fact-graph-locator/posix/exact-stage-adversarial",
      test_posix_resolver_exact_stage_adversarial_states);
  g_test_add_func ("/fact-graph-locator/posix/exact-stage-durability",
      test_posix_resolver_exact_stage_collision_and_durability);
  g_test_add_func ("/fact-graph-locator/posix/exact-stage-create-sync-failure",
      test_posix_resolver_exact_stage_create_sync_failure);
  g_test_add_func ("/fact-graph-locator/posix/provisioned-final-exact",
      test_posix_resolver_open_provisioned_final_exact);
  g_test_add_func ("/fact-graph-locator/posix/provisioned-pair-authority",
      test_posix_provisioned_pair_authority);
  g_test_add_func ("/fact-graph-locator/posix/pre-stage-inventory",
      test_posix_pre_stage_inventory);
  g_test_add_func ("/fact-graph-locator/posix/provisioned-restore-witness",
      test_posix_provisioned_restore_witness);
  g_test_add_func ("/fact-graph-locator/posix/identity-perturbation",
      test_identity_perturbation_misses_taken);
  g_test_add_func ("/fact-graph-locator/posix/provisioned-restore-dual-witness",
      test_posix_provisioned_restore_dual_witness);
  g_test_add_func ("/fact-graph-locator/posix/restore-companion-post-publish",
      test_posix_restore_companion_post_publish);
  g_test_add_func
    ("/fact-graph-locator/posix/provisioned-final-directory-replacement",
      test_posix_resolver_provisioned_final_rejects_directory_replacement);
  g_test_add_func ("/fact-graph-locator/posix/publish-retry",
      test_posix_resolver_publish_retries_converge);
  g_test_add_func ("/fact-graph-locator/posix/stage-binding",
      test_posix_resolver_rejects_stage_tampering_and_cross_graph_use);
  g_test_add_func ("/fact-graph-locator/posix/checkpoint-replacements",
      test_posix_resolver_checkpoint_replacements_fail_closed);
#endif
  return wyl_test_normalize_exit_status (g_test_run ());
}
