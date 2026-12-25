/* SPDX-License-Identifier: GPL-3.0-or-later */
#define _DARWIN_C_SOURCE
#include "test-exit-status.h"

#include <glib.h>
#include <glib/gstdio.h>

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/attr.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <uuid/uuid.h>

#include "fact/graph-locator-darwin-private.h"
#include "fact/graph-locator-private.h"

static const gchar operation_uuid[] =
    "01890f47-3c4b-7cc2-b8c4-dc0c0c070544";

typedef struct
{
  guint8 volume_uuid[16];
  guint64 file_id;
} DarwinIdentity;

typedef struct
{
  guint32 length;
  attribute_set_t returned;
  vol_capabilities_attr_t capabilities;
  uuid_t volume_uuid;
} VolumeAttributeBuffer;

typedef struct
{
  guint32 length;
  attribute_set_t returned;
  guint64 file_id;
} FileIdAttributeBuffer;

typedef struct
{
  gchar *root;
  gint root_fd;
  gint graph_fd;
  gint artifact_fd;
} ProbeFixture;

static gboolean
bytes_are_zero (const guint8 *bytes, gsize length)
{
  guint8 accumulator = 0;
  for (gsize i = 0; i < length; i++)
    accumulator |= bytes[i];
  return accumulator == 0;
}

static gboolean
write_exact (gint fd, const void *buffer, gsize length)
{
  const guint8 *cursor = buffer;
  while (length > 0) {
    ssize_t written = write (fd, cursor, length);
    if (written < 0 && errno == EINTR)
      continue;
    if (written <= 0)
      return FALSE;
    cursor += written;
    length -= (gsize) written;
  }
  return TRUE;
}

static gboolean
read_exact (gint fd, void *buffer, gsize length)
{
  guint8 *cursor = buffer;
  while (length > 0) {
    ssize_t received = read (fd, cursor, length);
    if (received < 0 && errno == EINTR)
      continue;
    if (received <= 0)
      return FALSE;
    cursor += received;
    length -= (gsize) received;
  }
  return TRUE;
}

static gboolean
volume_contract_for_fd (gint fd, guint8 out_uuid[16], guint32 *out_supported)
{
  struct attrlist attributes = {
    .bitmapcount = ATTR_BIT_MAP_COUNT,
    .commonattr = ATTR_CMN_RETURNED_ATTRS,
    .volattr = ATTR_VOL_INFO | ATTR_VOL_CAPABILITIES | ATTR_VOL_UUID,
  };
  VolumeAttributeBuffer buffer = { 0 };

  if (fgetattrlist (fd, &attributes, &buffer, sizeof buffer, 0) != 0
      || buffer.length != sizeof buffer
      || (buffer.returned.commonattr & ATTR_CMN_RETURNED_ATTRS) == 0
      || (buffer.returned.volattr
      & (ATTR_VOL_CAPABILITIES | ATTR_VOL_UUID))
      != (ATTR_VOL_CAPABILITIES | ATTR_VOL_UUID))
    return FALSE;

  const guint32 required = VOL_CAP_FMT_64BIT_OBJECT_IDS
      | VOL_CAP_FMT_PATH_FROM_ID;
  guint32 valid =
      buffer.capabilities.valid[VOL_CAPABILITIES_FORMAT];
  guint32 supported =
      buffer.capabilities.capabilities[VOL_CAPABILITIES_FORMAT];
  if ((valid & required) != required || (supported & required) != required
      || bytes_are_zero (buffer.volume_uuid, sizeof buffer.volume_uuid))
    return FALSE;

  memcpy (out_uuid, buffer.volume_uuid, 16);
  if (out_supported != NULL)
    *out_supported = supported;
  return TRUE;
}

static gboolean
file_id_for_fd (gint fd, guint64 *out_file_id)
{
  struct attrlist attributes = {
    .bitmapcount = ATTR_BIT_MAP_COUNT,
    .commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_FILEID,
  };
  FileIdAttributeBuffer buffer = { 0 };

  if (fgetattrlist (fd, &attributes, &buffer, sizeof buffer, 0) != 0
      || buffer.length != sizeof buffer
      || (buffer.returned.commonattr
      & (ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_FILEID))
      != (ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_FILEID)
      || buffer.file_id == 0)
    return FALSE;

  *out_file_id = buffer.file_id;
  return TRUE;
}

static gboolean
identity_for_fd (gint fd, DarwinIdentity *out_identity,
    guint32 *out_supported)
{
  DarwinIdentity identity = { 0 };
  if (!volume_contract_for_fd (fd, identity.volume_uuid, out_supported)
      || !file_id_for_fd (fd, &identity.file_id))
    return FALSE;
  *out_identity = identity;
  return TRUE;
}

static gboolean
identity_equal (const DarwinIdentity *left, const DarwinIdentity *right)
{
  return left->file_id == right->file_id
         && memcmp (left->volume_uuid, right->volume_uuid,
             sizeof left->volume_uuid) == 0;
}

static void
assert_production_evidence (gint graph_fd, gint artifact_fd,
    const DarwinIdentity *graph, const DarwinIdentity *artifact)
{
  WylFactGraphDarwinOperationEvidence evidence = { 0 };
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_capture (graph_fd,
      artifact_fd, operation_uuid, &evidence), ==, WYRELOG_E_OK);
  g_assert_cmpmem (evidence.bytes + 24, 16, graph->volume_uuid, 16);
  guint64 graph_be = GUINT64_TO_BE (graph->file_id);
  guint64 artifact_be = GUINT64_TO_BE (artifact->file_id);
  g_assert_cmpmem (evidence.bytes + 40, 8, &graph_be, 8);
  g_assert_cmpmem (evidence.bytes + 48, 8, &artifact_be, 8);
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_compare (graph_fd,
      artifact_fd, operation_uuid, &evidence), ==, WYRELOG_E_OK);
}

static ProbeFixture
fixture_create (void)
{
  g_autoptr (GError) error = NULL;
  ProbeFixture fixture = {
    .root_fd = -1,
    .graph_fd = -1,
    .artifact_fd = -1,
  };

  fixture.root = g_dir_make_tmp ("wyl-macos-object-identity-XXXXXX", &error);
  g_assert_no_error (error);
  g_assert_nonnull (fixture.root);
  g_assert_cmpint (g_chmod (fixture.root, 0700), ==, 0);

  fixture.root_fd = open (fixture.root,
          O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  g_assert_cmpint (fixture.root_fd, >=, 0);
  g_assert_cmpint (mkdirat (fixture.root_fd, "graph", 0700), ==, 0);
  fixture.graph_fd = openat (fixture.root_fd, "graph",
          O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  g_assert_cmpint (fixture.graph_fd, >=, 0);
  fixture.artifact_fd = openat (fixture.graph_fd, "facts.duckdb",
          O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
  g_assert_cmpint (fixture.artifact_fd, >=, 0);
  g_assert_true (write_exact (fixture.artifact_fd, "probe", 5));
  g_assert_cmpint (fsync (fixture.artifact_fd), ==, 0);
  g_assert_cmpint (fsync (fixture.graph_fd), ==, 0);
  return fixture;
}

static void
fixture_clear (ProbeFixture *fixture)
{
  if (fixture->artifact_fd >= 0)
    g_assert_cmpint (close (fixture->artifact_fd), ==, 0);
  if (fixture->graph_fd >= 0)
    g_assert_cmpint (close (fixture->graph_fd), ==, 0);
  if (fixture->root_fd >= 0)
    g_assert_cmpint (close (fixture->root_fd), ==, 0);
  g_assert_cmpint (g_rmdir (fixture->root), ==, 0);
  g_clear_pointer (&fixture->root, g_free);
  fixture->root_fd = -1;
  fixture->graph_fd = -1;
  fixture->artifact_fd = -1;
}

static void
test_hosted_volume_contract (void)
{
  ProbeFixture fixture = fixture_create ();
  DarwinIdentity graph = { 0 };
  DarwinIdentity artifact = { 0 };
  guint32 supported = 0;
  struct statfs filesystem = { 0 };

  g_assert_cmpint (fstatfs (fixture.graph_fd, &filesystem), ==, 0);
  g_assert_cmpstr (filesystem.f_fstypename, ==, "apfs");
  g_assert_true ((filesystem.f_flags & MNT_LOCAL) != 0);
  g_assert_true (identity_for_fd (fixture.graph_fd, &graph, &supported));
  g_assert_true (identity_for_fd (fixture.artifact_fd, &artifact, NULL));
  g_assert_cmpmem (graph.volume_uuid, sizeof graph.volume_uuid,
      artifact.volume_uuid, sizeof artifact.volume_uuid);
  g_assert_cmpuint (graph.file_id, !=, artifact.file_id);
  assert_production_evidence (fixture.graph_fd, fixture.artifact_fd, &graph,
      &artifact);

  g_test_message ("filesystem=%s format-capabilities=0x%08x "
      "identity=darwin-fileid64", filesystem.f_fstypename, supported);

  g_assert_cmpint (unlinkat (fixture.graph_fd, "facts.duckdb", 0), ==, 0);
  g_assert_cmpint (g_rmdir (fixture.root), !=, 0);
  g_assert_cmpint (unlinkat (fixture.root_fd, "graph", AT_REMOVEDIR), ==, 0);
  fixture_clear (&fixture);
}

/* #1303: the anchor observer reports the graph directory's own volume,
 * file ID, inode and device, and the live device classifies as no rebase. */
static void
test_anchor_observation (void)
{
  ProbeFixture fixture = fixture_create ();
  DarwinIdentity graph = { 0 };
  DarwinIdentity artifact = { 0 };
  struct stat graph_stat = { 0 };

  g_assert_true (identity_for_fd (fixture.graph_fd, &graph, NULL));
  g_assert_true (identity_for_fd (fixture.artifact_fd, &artifact, NULL));
  g_assert_cmpint (fstat (fixture.graph_fd, &graph_stat), ==, 0);

  WylFactGraphDarwinAnchorObservation observation;
  memset (&observation, 0xa5, sizeof observation);
  g_assert_cmpint (wyl_fact_graph_darwin_anchor_observe (fixture.graph_fd,
      &observation), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_darwin_volume_observation_validate
        (&observation.volume), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_darwin_file_id_observation_validate
        (&observation.graph_file_id), ==, WYRELOG_E_OK);
  g_assert_cmpmem (observation.volume.volume_uuid,
      sizeof observation.volume.volume_uuid, graph.volume_uuid,
      sizeof graph.volume_uuid);
  g_assert_cmpuint (observation.graph_file_id.file_id, ==, graph.file_id);
  g_assert_cmpuint (observation.graph_inode, ==, (guint64) graph_stat.st_ino);
  g_assert_cmpuint (observation.graph_device, ==,
      (guint64) graph_stat.st_dev);
  g_assert_false (observation.read_only);
  g_assert_false (observation.snapshot);

  WylFactGraphDarwinOperationEvidence evidence = { 0 };
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_capture (fixture.graph_fd,
      fixture.artifact_fd, operation_uuid, &evidence), ==, WYRELOG_E_OK);
  WylFactGraphDarwinDeviceLens lens = { 0 };
  g_assert_cmpint (wyl_fact_graph_darwin_lens_classify (&observation,
      &evidence, (guint64) graph_stat.st_dev, &lens), ==, WYRELOG_E_OK);
  g_assert_false (lens.active);

  g_assert_cmpint (wyl_fact_graph_darwin_anchor_observe (-1, &observation),
      ==, WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_fact_graph_darwin_anchor_observe (fixture.graph_fd,
      NULL), ==, WYRELOG_E_INVALID);

  g_assert_cmpint (unlinkat (fixture.graph_fd, "facts.duckdb", 0), ==, 0);
  g_assert_cmpint (unlinkat (fixture.root_fd, "graph", AT_REMOVEDIR), ==, 0);
  fixture_clear (&fixture);
}

typedef struct
{
  const gchar *fail_at;
  const gchar *replace_final_at;
  const gchar *replace_graph_at;
  WylFactGraphDirectory *graph;
  gboolean acted;
  GPtrArray *seen;
} DirectFinalCheckpoint;

static void
replace_final_with_foreign (DirectFinalCheckpoint *checkpoint)
{
  g_assert_nonnull (checkpoint->graph);
  g_assert_cmpint (unlinkat (checkpoint->graph->graph_fd, "facts.duckdb", 0),
      ==, 0);
  gint foreign = openat (checkpoint->graph->graph_fd, "facts.duckdb",
          O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
  g_assert_cmpint (foreign, >=, 0);
  g_assert_true (write_exact (foreign, "foreign", 7));
  g_assert_cmpint (fsync (foreign), ==, 0);
  g_assert_cmpint (close (foreign), ==, 0);
  checkpoint->acted = TRUE;
}

static void
replace_graph_with_foreign (DirectFinalCheckpoint *checkpoint)
{
  g_assert_nonnull (checkpoint->graph);
  g_assert_cmpint (renameat (checkpoint->graph->tenant_fd,
      checkpoint->graph->graph_component, checkpoint->graph->tenant_fd,
      "graph-held"), ==, 0);
  g_assert_cmpint (mkdirat (checkpoint->graph->tenant_fd,
      checkpoint->graph->graph_component, 0700), ==, 0);
  gint replacement = openat (checkpoint->graph->tenant_fd,
          checkpoint->graph->graph_component,
          O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  g_assert_cmpint (replacement, >=, 0);
  gint marker = openat (replacement, "foreign.keep",
          O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
  g_assert_cmpint (marker, >=, 0);
  g_assert_true (write_exact (marker, "foreign", 7));
  g_assert_cmpint (fsync (marker), ==, 0);
  g_assert_cmpint (close (marker), ==, 0);
  g_assert_cmpint (fsync (replacement), ==, 0);
  g_assert_cmpint (close (replacement), ==, 0);
  g_assert_cmpint (fsync (checkpoint->graph->tenant_fd), ==, 0);
  checkpoint->acted = TRUE;
}

static wyrelog_error_t
direct_final_checkpoint (const gchar *point, gpointer user_data)
{
  DirectFinalCheckpoint *checkpoint = user_data;
  g_ptr_array_add (checkpoint->seen, g_strdup (point));
  if (g_strcmp0 (point, checkpoint->replace_final_at) == 0)
    replace_final_with_foreign (checkpoint);
  if (g_strcmp0 (point, checkpoint->replace_graph_at) == 0)
    replace_graph_with_foreign (checkpoint);
  return g_strcmp0 (point, checkpoint->fail_at) == 0 ?
         WYRELOG_E_IO : WYRELOG_E_OK;
}

static void
remove_tree (const gchar *path)
{
  g_autoptr (GDir) directory = g_dir_open (path, 0, NULL);
  if (directory != NULL) {
    const gchar *name;
    while ((name = g_dir_read_name (directory)) != NULL) {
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

static gchar *
make_resolver_root (const gchar *template_name)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *created = g_dir_make_tmp (template_name, &error);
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
run_direct_final_case (const gchar *fail_at)
{
  g_autofree gchar *root =
      make_resolver_root ("wyl-macos-direct-final-XXXXXX");

  DirectFinalCheckpoint checkpoint = {
    .fail_at = fail_at,
    .seen = g_ptr_array_new_with_free_func (g_free),
  };
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  wyl_fact_graph_resolver_set_checkpoint_for_test (&resolver,
      direct_final_checkpoint, &checkpoint);
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant-provision",
      "graph-provision"), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver, &locator,
      TRUE, &graph), ==, WYRELOG_E_OK);
  g_ptr_array_set_size (checkpoint.seen, 0);

  WylFactGraphDarwinOperationEvidence evidence = { 0 };
  WylFactGraphRegularFile final = WYL_FACT_GRAPH_REGULAR_FILE_INIT;
  wyrelog_error_t rc =
      wyl_fact_graph_directory_create_darwin_provisioned_final (&graph,
          operation_uuid, &evidence, &final);
  g_assert_cmpint (rc, ==, fail_at == NULL ? WYRELOG_E_OK : WYRELOG_E_IO);

  g_autofree gchar *final_path =
      wyl_fact_graph_directory_descriptive_file (&graph, "facts.duckdb");
  g_autofree gchar *stage_basename =
      g_strdup_printf ("provision-%s.sqlite", operation_uuid);
  g_autofree gchar *stage_path =
      wyl_fact_graph_directory_descriptive_file (&graph, stage_basename);
  struct stat final_status;
  g_assert_cmpint (stat (final_path, &final_status), ==, 0);
  g_assert_true (S_ISREG (final_status.st_mode));
  g_assert_cmpuint (final_status.st_mode & 0777, ==, 0600);
  g_assert_cmpuint (final_status.st_nlink, ==, 1);
  g_assert_false (g_file_test (stage_path, G_FILE_TEST_EXISTS));

  if (fail_at == NULL) {
    const gchar *expected[] = {
      "darwin-final-created",
      "darwin-final-synced",
      "darwin-evidence-captured",
      "darwin-directory-synced",
    };
    g_assert_cmpuint (checkpoint.seen->len, ==, G_N_ELEMENTS (expected));
    for (gsize i = 0; i < G_N_ELEMENTS (expected); i++)
      g_assert_cmpstr (g_ptr_array_index (checkpoint.seen, i), ==, expected[i]);
    g_assert_cmpint (wyl_fact_graph_darwin_evidence_compare (graph.graph_fd,
        final.fd, operation_uuid, &evidence), ==, WYRELOG_E_OK);
    WylFactGraphDarwinOperationEvidence second_evidence = { 0 };
    WylFactGraphRegularFile second_final = WYL_FACT_GRAPH_REGULAR_FILE_INIT;
    g_assert_cmpint (
      wyl_fact_graph_directory_create_darwin_provisioned_final (&graph,
      operation_uuid, &second_evidence, &second_final), ==, WYRELOG_E_BUSY);
    g_assert_cmpint (stat (final_path, &final_status), ==, 0);
    g_assert_cmpuint (final_status.st_nlink, ==, 1);
  } else {
    const WylFactGraphDarwinOperationEvidence zero = { 0 };
    g_assert_cmpmem (&evidence, sizeof evidence, &zero, sizeof zero);
    g_assert_cmpint (final.fd, ==, -1);
  }

  wyl_fact_graph_regular_file_clear (&final);
  wyl_fact_graph_directory_clear (&graph);
  wyl_fact_graph_locator_clear (&locator);
  wyl_fact_graph_resolver_clear (&resolver);
  g_ptr_array_unref (checkpoint.seen);
  remove_tree (root);
}

static void
test_direct_final_contract (void)
{
  run_direct_final_case (NULL);
  const gchar *faults[] = {
    "darwin-final-created",
    "darwin-final-synced",
    "darwin-evidence-captured",
    "darwin-directory-synced",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (faults); i++)
    run_direct_final_case (faults[i]);
}

static void
run_direct_substitution_case (const gchar *action_at, gboolean replace_graph)
{
  g_autofree gchar *root =
      make_resolver_root ("wyl-macos-direct-substitution-XXXXXX");

  DirectFinalCheckpoint checkpoint = {
    .replace_final_at = replace_graph ? NULL : action_at,
    .replace_graph_at = replace_graph ? action_at : NULL,
    .seen = g_ptr_array_new_with_free_func (g_free),
  };
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  wyl_fact_graph_resolver_set_checkpoint_for_test (&resolver,
      direct_final_checkpoint, &checkpoint);
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant-provision",
      "graph-provision"), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver, &locator,
      TRUE, &graph), ==, WYRELOG_E_OK);
  checkpoint.graph = &graph;
  g_ptr_array_set_size (checkpoint.seen, 0);

  WylFactGraphDarwinOperationEvidence evidence = { 0 };
  WylFactGraphRegularFile final = WYL_FACT_GRAPH_REGULAR_FILE_INIT;
  g_assert_cmpint (
    wyl_fact_graph_directory_create_darwin_provisioned_final (&graph,
    operation_uuid, &evidence, &final), ==, WYRELOG_E_POLICY);
  const WylFactGraphDarwinOperationEvidence zero = { 0 };
  g_assert_true (checkpoint.acted);
  g_assert_cmpmem (&evidence, sizeof evidence, &zero, sizeof zero);
  g_assert_cmpint (final.fd, ==, -1);

  if (replace_graph) {
    gint replacement = openat (graph.tenant_fd, graph.graph_component,
            O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    g_assert_cmpint (replacement, >=, 0);
    gint marker = openat (replacement, "foreign.keep",
            O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    g_assert_cmpint (marker, >=, 0);
    g_assert_cmpint (close (marker), ==, 0);
    g_assert_cmpint (close (replacement), ==, 0);
    struct stat original_final;
    g_assert_cmpint (fstatat (graph.graph_fd, "facts.duckdb",
        &original_final, AT_SYMLINK_NOFOLLOW), ==, 0);
  } else {
    gint foreign = openat (graph.graph_fd, "facts.duckdb",
            O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    g_assert_cmpint (foreign, >=, 0);
    gchar contents[7];
    g_assert_true (read_exact (foreign, contents, sizeof contents));
    g_assert_cmpmem (contents, sizeof contents, "foreign", 7);
    g_assert_cmpint (close (foreign), ==, 0);
  }

  wyl_fact_graph_directory_clear (&graph);
  wyl_fact_graph_locator_clear (&locator);
  wyl_fact_graph_resolver_clear (&resolver);
  g_ptr_array_unref (checkpoint.seen);
  remove_tree (root);
}

static void
test_direct_final_substitution (void)
{
  run_direct_substitution_case ("darwin-final-synced", FALSE);
  run_direct_substitution_case ("darwin-evidence-captured", FALSE);
  run_direct_substitution_case ("darwin-directory-synced", FALSE);
  run_direct_substitution_case ("darwin-evidence-captured", TRUE);
  run_direct_substitution_case ("darwin-directory-synced", TRUE);
}

static void
run_direct_preexisting_case (gboolean legacy_stage)
{
  g_autofree gchar *root =
      make_resolver_root ("wyl-macos-direct-preexisting-XXXXXX");

  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant-provision",
      "graph-provision"), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver, &locator,
      TRUE, &graph), ==, WYRELOG_E_OK);

  g_autofree gchar *stage_basename =
      g_strdup_printf ("provision-%s.sqlite", operation_uuid);
  if (legacy_stage) {
    gint stage = openat (graph.graph_fd, stage_basename,
            O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    g_assert_cmpint (stage, >=, 0);
    g_assert_cmpint (close (stage), ==, 0);
  } else {
    g_assert_cmpint (symlinkat ("foreign-target", graph.graph_fd,
        "facts.duckdb"), ==, 0);
  }

  WylFactGraphDarwinOperationEvidence evidence = { 0 };
  WylFactGraphRegularFile final = WYL_FACT_GRAPH_REGULAR_FILE_INIT;
  g_assert_cmpint (
    wyl_fact_graph_directory_create_darwin_provisioned_final (&graph,
    operation_uuid, &evidence, &final), ==,
    legacy_stage ? WYRELOG_E_POLICY : WYRELOG_E_BUSY);
  const WylFactGraphDarwinOperationEvidence zero = { 0 };
  g_assert_cmpmem (&evidence, sizeof evidence, &zero, sizeof zero);
  g_assert_cmpint (final.fd, ==, -1);
  if (legacy_stage) {
    struct stat stage_status;
    g_assert_cmpint (fstatat (graph.graph_fd, stage_basename, &stage_status,
        AT_SYMLINK_NOFOLLOW), ==, 0);
    g_assert_cmpint (fstatat (graph.graph_fd, "facts.duckdb", &stage_status,
        AT_SYMLINK_NOFOLLOW), ==, -1);
    g_assert_cmpint (errno, ==, ENOENT);
  } else {
    gchar target[32] = { 0 };
    g_assert_cmpint (readlinkat (graph.graph_fd, "facts.duckdb", target,
        sizeof target), ==, 14);
    g_assert_cmpstr (target, ==, "foreign-target");
  }

  wyl_fact_graph_directory_clear (&graph);
  wyl_fact_graph_locator_clear (&locator);
  wyl_fact_graph_resolver_clear (&resolver);
  remove_tree (root);
}

static void
test_direct_final_preexisting_entries (void)
{
  run_direct_preexisting_case (FALSE);
  run_direct_preexisting_case (TRUE);
}

static void
test_descriptor_stability_and_replacement (void)
{
  ProbeFixture fixture = fixture_create ();
  DarwinIdentity graph = { 0 };
  DarwinIdentity artifact = { 0 };
  DarwinIdentity reopened = { 0 };
  DarwinIdentity child = { 0 };
  DarwinIdentity replacement = { 0 };
  DarwinIdentity replacement_graph = { 0 };

  g_assert_true (identity_for_fd (fixture.graph_fd, &graph, NULL));
  g_assert_true (identity_for_fd (fixture.artifact_fd, &artifact, NULL));

  g_assert_cmpint (close (fixture.artifact_fd), ==, 0);
  fixture.artifact_fd = -1;

  gint reopened_fd = openat (fixture.graph_fd, "facts.duckdb",
          O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  g_assert_cmpint (reopened_fd, >=, 0);
  g_assert_true (identity_for_fd (reopened_fd, &reopened, NULL));
  g_assert_true (identity_equal (&artifact, &reopened));
  g_assert_cmpint (close (reopened_fd), ==, 0);

  g_assert_cmpint (renameat (fixture.graph_fd, "facts.duckdb",
      fixture.graph_fd, "renamed.duckdb"), ==, 0);
  reopened_fd = openat (fixture.graph_fd, "renamed.duckdb",
          O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  g_assert_cmpint (reopened_fd, >=, 0);
  g_assert_true (identity_for_fd (reopened_fd, &reopened, NULL));
  g_assert_true (identity_equal (&artifact, &reopened));
  g_assert_cmpint (close (reopened_fd), ==, 0);
  g_assert_cmpint (renameat (fixture.graph_fd, "renamed.duckdb",
      fixture.graph_fd, "facts.duckdb"), ==, 0);

  gint pipe_fds[2] = { -1, -1 };
  g_assert_cmpint (pipe (pipe_fds), ==, 0);
  pid_t child_pid = fork ();
  g_assert_cmpint (child_pid, >=, 0);
  if (child_pid == 0) {
    (void) close (pipe_fds[0]);
    gint child_fd = openat (fixture.graph_fd, "facts.duckdb",
            O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    DarwinIdentity child_identity = { 0 };
    gboolean ok = child_fd >= 0
        && identity_for_fd (child_fd, &child_identity, NULL)
        && write_exact (pipe_fds[1], &child_identity, sizeof child_identity);
    if (child_fd >= 0)
      (void) close (child_fd);
    (void) close (pipe_fds[1]);
    WYL_TEST_EXIT(ok ? 0 : 1);
  }
  g_assert_cmpint (close (pipe_fds[1]), ==, 0);
  g_assert_true (read_exact (pipe_fds[0], &child, sizeof child));
  g_assert_cmpint (close (pipe_fds[0]), ==, 0);
  gint child_status = 0;
  g_assert_cmpint (waitpid (child_pid, &child_status, 0), ==, child_pid);
  g_assert_true (WIFEXITED (child_status));
  g_assert_cmpint (WEXITSTATUS (child_status), ==, 0);
  g_assert_true (identity_equal (&artifact, &child));

  g_assert_cmpint (unlinkat (fixture.graph_fd, "facts.duckdb", 0), ==, 0);
  gint replacement_fd = openat (fixture.graph_fd, "facts.duckdb",
          O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
  g_assert_cmpint (replacement_fd, >=, 0);
  g_assert_true (identity_for_fd (replacement_fd, &replacement, NULL));
  g_assert_cmpmem (artifact.volume_uuid, sizeof artifact.volume_uuid,
      replacement.volume_uuid, sizeof replacement.volume_uuid);
  g_assert_cmpuint (artifact.file_id, !=, replacement.file_id);
  g_assert_cmpint (close (replacement_fd), ==, 0);
  g_assert_cmpint (unlinkat (fixture.graph_fd, "facts.duckdb", 0), ==, 0);

  g_assert_cmpint (close (fixture.graph_fd), ==, 0);
  fixture.graph_fd = -1;
  g_assert_cmpint (unlinkat (fixture.root_fd, "graph", AT_REMOVEDIR), ==, 0);
  g_assert_cmpint (mkdirat (fixture.root_fd, "graph", 0700), ==, 0);
  gint replacement_graph_fd = openat (fixture.root_fd, "graph",
          O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  g_assert_cmpint (replacement_graph_fd, >=, 0);
  g_assert_true (identity_for_fd (replacement_graph_fd, &replacement_graph,
      NULL));
  g_assert_cmpmem (graph.volume_uuid, sizeof graph.volume_uuid,
      replacement_graph.volume_uuid, sizeof replacement_graph.volume_uuid);
  g_assert_cmpuint (graph.file_id, !=, replacement_graph.file_id);
  g_assert_cmpint (close (replacement_graph_fd), ==, 0);
  g_assert_cmpint (unlinkat (fixture.root_fd, "graph", AT_REMOVEDIR), ==, 0);
  fixture_clear (&fixture);
}

/* #1303: "/" on macOS 11 and later is the sealed system volume, a
 * read-only snapshot mount.  The anchor observer reports both flags from a
 * real mount, and the classifier refuses each one alone while accepting the
 * same observation with both cleared, so the evidence is not what refuses.
 * A restore onto a native snapshot mount is not exercised: creating or
 * mounting an APFS snapshot needs superuser and an Apple entitlement. */
static void
test_native_snapshot_mount (void)
{
  gint root_fd = open ("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  g_assert_cmpint (root_fd, >=, 0);

  WylFactGraphDarwinAnchorObservation observation = { 0 };
  wyrelog_error_t observed = wyl_fact_graph_darwin_anchor_observe (root_fd,
          &observation);
  struct statfs filesystem = { 0 };
  gint statfs_rc = fstatfs (root_fd, &filesystem);
  g_assert_cmpint (close (root_fd), ==, 0);
  g_assert_cmpint (statfs_rc, ==, 0);
  g_assert_cmpint (observed, ==, WYRELOG_E_OK);
  if (!observation.snapshot || !observation.read_only)
    g_test_message ("/ statfs f_flags=0x%08x snapshot=%d read_only=%d",
        (guint) filesystem.f_flags, observation.snapshot,
        observation.read_only);
  g_assert_true (observation.snapshot);
  g_assert_true (observation.read_only);

  /* The encoder wants a distinct artifact file ID; the classifier reads
   * only the volume UUID and the graph file ID. */
  WylFactGraphDarwinOperationEvidence evidence = { 0 };
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_encode (operation_uuid,
      observation.volume.volume_uuid, observation.graph_file_id.file_id,
      observation.graph_file_id.file_id + 1, &evidence), ==, WYRELOG_E_OK);
  guint64 recorded_device = observation.graph_device;
  WylFactGraphDarwinDeviceLens lens = { 0 };

  WylFactGraphDarwinAnchorObservation cleared = observation;
  cleared.snapshot = FALSE;
  cleared.read_only = FALSE;
  g_assert_cmpint (wyl_fact_graph_darwin_lens_classify (&cleared, &evidence,
      recorded_device, &lens), ==, WYRELOG_E_OK);
  g_assert_false (lens.active);

  WylFactGraphDarwinAnchorObservation snapshot_only = cleared;
  snapshot_only.snapshot = TRUE;
  g_assert_cmpint (wyl_fact_graph_darwin_lens_classify (&snapshot_only,
      &evidence, recorded_device, &lens), ==, WYRELOG_E_POLICY);

  WylFactGraphDarwinAnchorObservation read_only_only = cleared;
  read_only_only.read_only = TRUE;
  g_assert_cmpint (wyl_fact_graph_darwin_lens_classify (&read_only_only,
      &evidence, recorded_device, &lens), ==, WYRELOG_E_POLICY);
}

/* ------------------------------------------------------------------ */
/* provisioned restore witness (#1303 U3)                             */
/* ------------------------------------------------------------------ */

static const gchar witness_restore_uuid[] =
    "01890f47-3c4b-7cc2-b8c4-dc0c0c070546";
static const gchar witness_other_operation_uuid[] =
    "01890f47-3c4b-7cc2-b8c4-dc0c0c070548";

/* One ADR 0006 final per graph directory: the canonical name only, one
 * link, and the evidence captured from the held descriptors.  The old main
 * identity is the dev/ino the restore journal would pin. */
typedef struct
{
  gchar *root;
  WylFactGraphResolver resolver;
  WylFactGraphLocator locator;
  WylFactGraphDirectory graph;
  WylFactGraphDarwinOperationEvidence evidence;
  WylFactArtifactInventoryIdentity old_main;
  gchar *legacy_stage;
} WitnessFixture;

static void
witness_fixture_init (WitnessFixture *fixture, const gchar *graph_id,
    const gchar *provisioning_uuid)
{
  memset (fixture, 0, sizeof *fixture);
  fixture->root = make_resolver_root ("wyl-macos-restore-witness-XXXXXX");
  fixture->resolver = (WylFactGraphResolver) WYL_FACT_GRAPH_RESOLVER_INIT;
  fixture->graph = (WylFactGraphDirectory) WYL_FACT_GRAPH_DIRECTORY_INIT;
  g_assert_cmpint (wyl_fact_graph_resolver_open (fixture->root,
      &fixture->resolver), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_locator_init (&fixture->locator,
      "tenant-restore", graph_id), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&fixture->resolver,
      &fixture->locator, TRUE, &fixture->graph), ==, WYRELOG_E_OK);
  WylFactGraphRegularFile final = WYL_FACT_GRAPH_REGULAR_FILE_INIT;
  g_assert_cmpint (wyl_fact_graph_directory_create_darwin_provisioned_final
        (&fixture->graph, provisioning_uuid, &fixture->evidence, &final), ==,
      WYRELOG_E_OK);
  g_assert_true (write_exact (final.fd, "provisioned", 11));
  struct stat status;
  g_assert_cmpint (fstat (final.fd, &status), ==, 0);
  fixture->old_main = (WylFactArtifactInventoryIdentity) {
    .domain = (guint64) status.st_dev, .object = (guint64) status.st_ino,
  };
  wyl_fact_graph_regular_file_clear (&final);
  fixture->legacy_stage = g_strdup_printf ("provision-%s.sqlite",
          provisioning_uuid);
}

static void
witness_fixture_clear (WitnessFixture *fixture)
{
  wyl_fact_graph_directory_clear (&fixture->graph);
  wyl_fact_graph_locator_clear (&fixture->locator);
  wyl_fact_graph_resolver_clear (&fixture->resolver);
  remove_tree (fixture->root);
  g_clear_pointer (&fixture->root, g_free);
  g_clear_pointer (&fixture->legacy_stage, g_free);
}

static wyrelog_error_t
witness_open (WitnessFixture *fixture,
    const WylFactGraphDarwinOperationEvidence *evidence,
    const WylFactArtifactInventoryIdentity *old_main,
    WylFactGraphProvisionedRestoreSlot slot,
    WylFactGraphProvisionedRestoreWitness **out_witness)
{
  return wyl_fact_graph_provisioned_restore_witness_open_with_evidence
           (&fixture->graph, operation_uuid, evidence, witness_restore_uuid,
             old_main, slot, out_witness);
}

/* The evidence with one field changed, the volume UUID (24) or the graph
 * directory's file ID (40): it still decodes for uuid, so what refuses it is
 * the comparison with the object. */
static WylFactGraphDarwinOperationEvidence
evidence_flipped (const WylFactGraphDarwinOperationEvidence *evidence,
    const gchar *uuid, gsize offset)
{
  WylFactGraphDarwinOperationEvidence flipped = *evidence;
  flipped.bytes[offset] ^= 0x01u;
  WylFactGraphDarwinOperationEvidence decoded = { 0 };
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_decode (flipped.bytes,
      sizeof flipped.bytes, uuid, &decoded), ==, WYRELOG_E_OK);
  return flipped;
}

static void
assert_witness_open_refused (WitnessFixture *fixture,
    const WylFactGraphDarwinOperationEvidence *evidence,
    const WylFactArtifactInventoryIdentity *old_main,
    WylFactGraphProvisionedRestoreSlot slot, wyrelog_error_t expected)
{
  WylFactGraphProvisionedRestoreWitness *witness = NULL;
  g_assert_cmpint (witness_open (fixture, evidence, old_main, slot,
      &witness), ==, expected);
  g_assert_null (witness);
}

static WylFactGraphProvisionedRestoreWitness *
witness_open_ready (WitnessFixture *fixture)
{
  WylFactGraphProvisionedRestoreWitness *witness = NULL;
  g_assert_cmpint (witness_open (fixture, &fixture->evidence,
      &fixture->old_main, WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN,
      &witness), ==, WYRELOG_E_OK);
  g_assert_nonnull (witness);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &fixture->graph), ==, WYRELOG_E_OK);
  return witness;
}

static void
witness_create_extra_file (WitnessFixture *fixture, const gchar *name,
    mode_t mode)
{
  gint fd = openat (fixture->graph.graph_fd, name,
          O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC | O_NOFOLLOW, mode);
  g_assert_cmpint (fd, >=, 0);
  g_assert_true (write_exact (fd, "other", 5));
  g_assert_cmpint (close (fd), ==, 0);
}

static void
test_provisioned_restore_witness_evidence (void)
{
  WitnessFixture f;
  witness_fixture_init (&f, "graph-restore", operation_uuid);
  const guint8 *artifact_id = f.evidence.bytes + 48;
  guint64 evidenced_object = 0;
  for (gsize i = 0; i < 8; i++)
    evidenced_object = (evidenced_object << 8) | artifact_id[i];
  /* The journal pins st_ino; the evidence pins ATTR_CMN_FILEID.  APFS reports
   * the same number through both, which is what lets one witness satisfy
   * both the Linux-shaped identity pin and the Darwin evidence. */
  g_assert_cmpuint (evidenced_object, ==, f.old_main.object);

  /* The name-only opener never proves a Darwin main. */
  WylFactGraphProvisionedRestoreWitness *witness = NULL;
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_open (&f.graph,
      operation_uuid, witness_restore_uuid, &f.old_main,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, &witness), ==,
      WYRELOG_E_POLICY);
  g_assert_null (witness);

  /* Before any RETAIN nothing sits at this restore's rollback name, so the
   * rollback slot has no object to witness.  DUAL_COMPANION is never a
   * single-witness slot. */
  assert_witness_open_refused (&f, &f.evidence, &f.old_main,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK,
      WYRELOG_E_NOT_FOUND);
  assert_witness_open_refused (&f, &f.evidence, &f.old_main,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_DUAL_COMPANION, WYRELOG_E_INVALID);
  assert_witness_open_refused (&f, NULL, &f.old_main,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, WYRELOG_E_INVALID);

  /* Positive: open, revalidate twice, free. */
  witness = witness_open_ready (&f);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &f.graph), ==, WYRELOG_E_OK);
  wyl_fact_graph_provisioned_restore_witness_free (witness);

  /* Evidence that does not describe this object. */
  WylFactGraphDarwinOperationEvidence flipped = f.evidence;
  flipped.bytes[55] ^= 0x01u;
  assert_witness_open_refused (&f, &flipped, &f.old_main,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, WYRELOG_E_POLICY);
  flipped = evidence_flipped (&f.evidence, operation_uuid, 24);
  assert_witness_open_refused (&f, &flipped, &f.old_main,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, WYRELOG_E_POLICY);
  flipped = evidence_flipped (&f.evidence, operation_uuid, 40);
  assert_witness_open_refused (&f, &flipped, &f.old_main,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, WYRELOG_E_POLICY);
  WitnessFixture foreign_operation;
  witness_fixture_init (&foreign_operation, "graph-foreign-operation",
      witness_other_operation_uuid);
  assert_witness_open_refused (&f, &foreign_operation.evidence, &f.old_main,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, WYRELOG_E_POLICY);
  witness_fixture_clear (&foreign_operation);
  WitnessFixture foreign_graph;
  witness_fixture_init (&foreign_graph, "graph-foreign", operation_uuid);
  assert_witness_open_refused (&f, &foreign_graph.evidence, &f.old_main,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, WYRELOG_E_POLICY);
  /* A witness revalidated against another graph directory is refused. */
  witness = witness_open_ready (&f);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &foreign_graph.graph), ==, WYRELOG_E_POLICY);
  wyl_fact_graph_provisioned_restore_witness_free (witness);
  witness_fixture_clear (&foreign_graph);

  /* An identity pin that does not match the evidenced object. */
  WylFactArtifactInventoryIdentity shifted = f.old_main;
  shifted.object += 1;
  assert_witness_open_refused (&f, &f.evidence, &shifted,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, WYRELOG_E_POLICY);

  /* Hard link: a second name on the object fails both open and revalidate. */
  g_assert_cmpint (linkat (f.graph.graph_fd, "facts.duckdb", f.graph.graph_fd,
      "extra", 0), ==, 0);
  assert_witness_open_refused (&f, &f.evidence, &f.old_main,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, WYRELOG_E_POLICY);
  g_assert_cmpint (unlinkat (f.graph.graph_fd, "extra", 0), ==, 0);
  witness = witness_open_ready (&f);
  g_assert_cmpint (linkat (f.graph.graph_fd, "facts.duckdb", f.graph.graph_fd,
      "extra", 0), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &f.graph), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (unlinkat (f.graph.graph_fd, "extra", 0), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &f.graph), ==, WYRELOG_E_OK);
  wyl_fact_graph_provisioned_restore_witness_free (witness);

  g_autofree gchar *foreign_name = g_strdup_printf ("provision-%s.sqlite",
          witness_other_operation_uuid);
  const gchar *provision_names[] = { f.legacy_stage, foreign_name };
  for (guint i = 0; i < G_N_ELEMENTS (provision_names); i++) {
    const gchar *name = provision_names[i];
    witness = witness_open_ready (&f);
    witness_create_extra_file (&f, name, 0600);
    assert_witness_open_refused (&f, &f.evidence, &f.old_main,
        WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, WYRELOG_E_POLICY);
    g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
          (witness, &f.graph), ==, WYRELOG_E_POLICY);
    g_assert_cmpint (unlinkat (f.graph.graph_fd, name, 0), ==, 0);
    g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
          (witness, &f.graph), ==, WYRELOG_E_OK);
    wyl_fact_graph_provisioned_restore_witness_free (witness);
  }

  /* The exact ACTIVE name lookup also covers aliases on case-insensitive
   * volumes. Check what this fixture's filesystem resolves. */
  witness = witness_open_ready (&f);
  g_autofree gchar *case_alias = g_ascii_strup (f.legacy_stage, -1);
  witness_create_extra_file (&f, case_alias, 0600);
  struct stat alias = { 0 };
  gboolean aliases_active = fstatat (f.graph.graph_fd, f.legacy_stage, &alias,
          AT_SYMLINK_NOFOLLOW) == 0;
  if (!aliases_active)
    g_assert_cmpint (errno, ==, ENOENT);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &f.graph), ==,
      aliases_active ? WYRELOG_E_POLICY : WYRELOG_E_OK);
  g_assert_cmpint (unlinkat (f.graph.graph_fd, case_alias, 0), ==, 0);
  wyl_fact_graph_provisioned_restore_witness_free (witness);

  /* Mode: 0644 is refused at open and after open.  A foreign owner is
   * foreign-owner/ready-main-witness, through an interposed stat. */
  g_assert_cmpint (fchmodat (f.graph.graph_fd, "facts.duckdb", 0644,
      AT_SYMLINK_NOFOLLOW), ==, 0);
  assert_witness_open_refused (&f, &f.evidence, &f.old_main,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, WYRELOG_E_POLICY);
  g_assert_cmpint (fchmodat (f.graph.graph_fd, "facts.duckdb", 0600,
      AT_SYMLINK_NOFOLLOW), ==, 0);
  witness = witness_open_ready (&f);
  g_assert_cmpint (fchmodat (f.graph.graph_fd, "facts.duckdb", 0644,
      AT_SYMLINK_NOFOLLOW), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &f.graph), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (fchmodat (f.graph.graph_fd, "facts.duckdb", 0600,
      AT_SYMLINK_NOFOLLOW), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &f.graph), ==, WYRELOG_E_OK);
  wyl_fact_graph_provisioned_restore_witness_free (witness);

  /* Substitution: a new object under the canonical name is refused at open,
   * whichever identity the caller pins, and after open; a rename-away with
   * no replacement reports the absence rather than a policy breach. */
  g_assert_cmpint (renameat (f.graph.graph_fd, "facts.duckdb",
      f.graph.graph_fd, "parked"), ==, 0);
  witness_create_extra_file (&f, "facts.duckdb", 0600);
  struct stat substitute;
  g_assert_cmpint (fstatat (f.graph.graph_fd, "facts.duckdb", &substitute,
      AT_SYMLINK_NOFOLLOW), ==, 0);
  WylFactArtifactInventoryIdentity substitute_identity = {
    .domain = (guint64) substitute.st_dev,
    .object = (guint64) substitute.st_ino,
  };
  assert_witness_open_refused (&f, &f.evidence, &substitute_identity,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, WYRELOG_E_POLICY);
  assert_witness_open_refused (&f, &f.evidence, &f.old_main,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, WYRELOG_E_POLICY);
  g_assert_cmpint (unlinkat (f.graph.graph_fd, "facts.duckdb", 0), ==, 0);
  g_assert_cmpint (renameat (f.graph.graph_fd, "parked", f.graph.graph_fd,
      "facts.duckdb"), ==, 0);
  witness = witness_open_ready (&f);
  g_assert_cmpint (renameat (f.graph.graph_fd, "facts.duckdb",
      f.graph.graph_fd, "parked"), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &f.graph), ==, WYRELOG_E_NOT_FOUND);
  witness_create_extra_file (&f, "facts.duckdb", 0600);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &f.graph), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (unlinkat (f.graph.graph_fd, "facts.duckdb", 0), ==, 0);
  g_assert_cmpint (renameat (f.graph.graph_fd, "parked", f.graph.graph_fd,
      "facts.duckdb"), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &f.graph), ==, WYRELOG_E_OK);
  wyl_fact_graph_provisioned_restore_witness_free (witness);

  /* Symlink under the canonical name. */
  g_assert_cmpint (renameat (f.graph.graph_fd, "facts.duckdb",
      f.graph.graph_fd, "parked"), ==, 0);
  g_assert_cmpint (symlinkat ("parked", f.graph.graph_fd, "facts.duckdb"),
      ==, 0);
  assert_witness_open_refused (&f, &f.evidence, &f.old_main,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, WYRELOG_E_POLICY);
  g_assert_cmpint (unlinkat (f.graph.graph_fd, "facts.duckdb", 0), ==, 0);
  g_assert_cmpint (renameat (f.graph.graph_fd, "parked", f.graph.graph_fd,
      "facts.duckdb"), ==, 0);
  witness = witness_open_ready (&f);
  g_assert_cmpint (renameat (f.graph.graph_fd, "facts.duckdb",
      f.graph.graph_fd, "parked"), ==, 0);
  g_assert_cmpint (symlinkat ("parked", f.graph.graph_fd, "facts.duckdb"),
      ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &f.graph), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (unlinkat (f.graph.graph_fd, "facts.duckdb", 0), ==, 0);
  g_assert_cmpint (renameat (f.graph.graph_fd, "parked", f.graph.graph_fd,
      "facts.duckdb"), ==, 0);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &f.graph), ==, WYRELOG_E_OK);
  wyl_fact_graph_provisioned_restore_witness_free (witness);

  witness_fixture_clear (&f);
}

/* The old main after RETAIN: the same ADR 0006 final, renamed to this
 * restore's operation-derived rollback name (#1303 U5-1). */
static void
witness_rename (WitnessFixture *fixture, const gchar *from, const gchar *to)
{
  g_assert_cmpint (renameat (fixture->graph.graph_fd, from,
      fixture->graph.graph_fd, to), ==, 0);
}

static void
assert_rollback_revalidate (WitnessFixture *fixture,
    WylFactGraphProvisionedRestoreWitness *witness, wyrelog_error_t expected)
{
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &fixture->graph), ==, expected);
}

static void
test_provisioned_restore_witness_rollback (void)
{
  const WylFactGraphProvisionedRestoreSlot rollback_slot =
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK;
  WitnessFixture f;
  witness_fixture_init (&f, "graph-rollback", operation_uuid);
  g_autofree gchar *rollback = g_strdup_printf ("restore-%s.duckdb.superseded",
          witness_restore_uuid);
  g_autofree gchar *other_rollback =
      g_strdup_printf ("restore-%s.duckdb.superseded",
          witness_other_operation_uuid);
  witness_rename (&f, "facts.duckdb", rollback);

  /* READY_MAIN has nothing at the canonical name any more. */
  assert_witness_open_refused (&f, &f.evidence, &f.old_main,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, WYRELOG_E_NOT_FOUND);

  /* Positive with the main absent: open, revalidate twice, free. */
  WylFactGraphProvisionedRestoreWitness *witness = NULL;
  g_assert_cmpint (witness_open (&f, &f.evidence, &f.old_main, rollback_slot,
      &witness), ==, WYRELOG_E_OK);
  assert_rollback_revalidate (&f, witness, WYRELOG_E_OK);
  assert_rollback_revalidate (&f, witness, WYRELOG_E_OK);

  /* A different one-link main appearing later, as PUBLISH makes it, keeps
   * the witness valid. */
  witness_create_extra_file (&f, "facts.duckdb", 0600);
  assert_rollback_revalidate (&f, witness, WYRELOG_E_OK);
  wyl_fact_graph_provisioned_restore_witness_free (witness);
  witness = NULL;
  g_assert_cmpint (witness_open (&f, &f.evidence, &f.old_main, rollback_slot,
      &witness), ==, WYRELOG_E_OK);

  /* The main must be a one-link 0600 regular file. */
  g_assert_cmpint (linkat (f.graph.graph_fd, "facts.duckdb", f.graph.graph_fd,
      "main-link", 0), ==, 0);
  assert_rollback_revalidate (&f, witness, WYRELOG_E_POLICY);
  assert_witness_open_refused (&f, &f.evidence, &f.old_main, rollback_slot,
      WYRELOG_E_POLICY);
  g_assert_cmpint (unlinkat (f.graph.graph_fd, "main-link", 0), ==, 0);
  g_assert_cmpint (fchmodat (f.graph.graph_fd, "facts.duckdb", 0644,
      AT_SYMLINK_NOFOLLOW), ==, 0);
  assert_rollback_revalidate (&f, witness, WYRELOG_E_POLICY);
  g_assert_cmpint (fchmodat (f.graph.graph_fd, "facts.duckdb", 0600,
      AT_SYMLINK_NOFOLLOW), ==, 0);
  assert_rollback_revalidate (&f, witness, WYRELOG_E_OK);
  g_assert_cmpint (unlinkat (f.graph.graph_fd, "facts.duckdb", 0), ==, 0);
  g_assert_cmpint (symlinkat (rollback, f.graph.graph_fd, "facts.duckdb"),
      ==, 0);
  assert_rollback_revalidate (&f, witness, WYRELOG_E_POLICY);
  assert_witness_open_refused (&f, &f.evidence, &f.old_main, rollback_slot,
      WYRELOG_E_POLICY);
  g_assert_cmpint (unlinkat (f.graph.graph_fd, "facts.duckdb", 0), ==, 0);
  g_assert_cmpint (mkdirat (f.graph.graph_fd, "facts.duckdb", 0700), ==, 0);
  assert_rollback_revalidate (&f, witness, WYRELOG_E_POLICY);
  g_assert_cmpint (unlinkat (f.graph.graph_fd, "facts.duckdb", AT_REMOVEDIR),
      ==, 0);
  assert_rollback_revalidate (&f, witness, WYRELOG_E_OK);

  /* The main must not be the old object: a second name for it refuses on
   * the held link count, and moving it back to the canonical name leaves
   * nothing at the rollback name. */
  g_assert_cmpint (linkat (f.graph.graph_fd, rollback, f.graph.graph_fd,
      "facts.duckdb", 0), ==, 0);
  assert_rollback_revalidate (&f, witness, WYRELOG_E_POLICY);
  assert_witness_open_refused (&f, &f.evidence, &f.old_main, rollback_slot,
      WYRELOG_E_POLICY);
  g_assert_cmpint (unlinkat (f.graph.graph_fd, "facts.duckdb", 0), ==, 0);
  witness_rename (&f, rollback, "facts.duckdb");
  assert_rollback_revalidate (&f, witness, WYRELOG_E_NOT_FOUND);
  witness_rename (&f, "facts.duckdb", rollback);
  assert_rollback_revalidate (&f, witness, WYRELOG_E_OK);

  /* Only this restore's rollback name is witnessed: the same object under
   * another restore's rollback name is not looked up. */
  witness_rename (&f, rollback, other_rollback);
  assert_rollback_revalidate (&f, witness, WYRELOG_E_NOT_FOUND);
  assert_witness_open_refused (&f, &f.evidence, &f.old_main, rollback_slot,
      WYRELOG_E_NOT_FOUND);
  witness_rename (&f, other_rollback, rollback);
  assert_rollback_revalidate (&f, witness, WYRELOG_E_OK);

  /* A second link on the old object, the legacy stage name, and mode 0644
   * each refuse at open and after open. */
  g_assert_cmpint (linkat (f.graph.graph_fd, rollback, f.graph.graph_fd,
      "extra", 0), ==, 0);
  assert_rollback_revalidate (&f, witness, WYRELOG_E_POLICY);
  assert_witness_open_refused (&f, &f.evidence, &f.old_main, rollback_slot,
      WYRELOG_E_POLICY);
  g_assert_cmpint (unlinkat (f.graph.graph_fd, "extra", 0), ==, 0);
  witness_create_extra_file (&f, f.legacy_stage, 0600);
  assert_rollback_revalidate (&f, witness, WYRELOG_E_POLICY);
  assert_witness_open_refused (&f, &f.evidence, &f.old_main, rollback_slot,
      WYRELOG_E_POLICY);
  g_assert_cmpint (unlinkat (f.graph.graph_fd, f.legacy_stage, 0), ==, 0);
  g_assert_cmpint (fchmodat (f.graph.graph_fd, rollback, 0644,
      AT_SYMLINK_NOFOLLOW), ==, 0);
  assert_rollback_revalidate (&f, witness, WYRELOG_E_POLICY);
  assert_witness_open_refused (&f, &f.evidence, &f.old_main, rollback_slot,
      WYRELOG_E_POLICY);
  g_assert_cmpint (fchmodat (f.graph.graph_fd, rollback, 0600,
      AT_SYMLINK_NOFOLLOW), ==, 0);
  assert_rollback_revalidate (&f, witness, WYRELOG_E_OK);

  /* A substituted object at the rollback name refuses whichever identity
   * the caller pins: the journal pin by dev/ino, its own by evidence. */
  witness_rename (&f, rollback, "parked");
  witness_create_extra_file (&f, rollback, 0600);
  struct stat substitute;
  g_assert_cmpint (fstatat (f.graph.graph_fd, rollback, &substitute,
      AT_SYMLINK_NOFOLLOW), ==, 0);
  WylFactArtifactInventoryIdentity substitute_identity = {
    .domain = (guint64) substitute.st_dev,
    .object = (guint64) substitute.st_ino,
  };
  assert_rollback_revalidate (&f, witness, WYRELOG_E_POLICY);
  assert_witness_open_refused (&f, &f.evidence, &f.old_main, rollback_slot,
      WYRELOG_E_POLICY);
  assert_witness_open_refused (&f, &f.evidence, &substitute_identity,
      rollback_slot, WYRELOG_E_POLICY);
  g_assert_cmpint (unlinkat (f.graph.graph_fd, rollback, 0), ==, 0);
  witness_rename (&f, "parked", rollback);
  assert_rollback_revalidate (&f, witness, WYRELOG_E_OK);
  wyl_fact_graph_provisioned_restore_witness_free (witness);

  /* Evidence and pins that do not describe this object. */
  WylFactGraphDarwinOperationEvidence flipped = f.evidence;
  flipped.bytes[55] ^= 0x01u;
  assert_witness_open_refused (&f, &flipped, &f.old_main, rollback_slot,
      WYRELOG_E_POLICY);
  flipped = evidence_flipped (&f.evidence, operation_uuid, 24);
  assert_witness_open_refused (&f, &flipped, &f.old_main, rollback_slot,
      WYRELOG_E_POLICY);
  flipped = evidence_flipped (&f.evidence, operation_uuid, 40);
  assert_witness_open_refused (&f, &flipped, &f.old_main, rollback_slot,
      WYRELOG_E_POLICY);
  WylFactArtifactInventoryIdentity shifted = f.old_main;
  shifted.object += 1;
  assert_witness_open_refused (&f, &f.evidence, &shifted, rollback_slot,
      WYRELOG_E_POLICY);
  WitnessFixture foreign;
  witness_fixture_init (&foreign, "graph-rollback-foreign", operation_uuid);
  assert_witness_open_refused (&f, &foreign.evidence, &f.old_main,
      rollback_slot, WYRELOG_E_POLICY);
  witness = NULL;
  g_assert_cmpint (witness_open (&f, &f.evidence, &f.old_main, rollback_slot,
      &witness), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &foreign.graph), ==, WYRELOG_E_POLICY);
  wyl_fact_graph_provisioned_restore_witness_free (witness);
  witness_fixture_clear (&foreign);
  /* A foreign owner is foreign-owner/rollback-witness, through an
   * interposed stat. */
  witness_fixture_clear (&f);
}

typedef struct
{
  gint graph_fd;
  const gchar *rollback;
  guint acted;
} RollbackRace;

static wyrelog_error_t
rollback_race_checkpoint (const gchar *point, gpointer user_data)
{
  RollbackRace *race = user_data;
  if (g_strcmp0 (point, "darwin-restore-witness-rollback-bound") == 0
      && race->acted++ == 0)
    g_assert_cmpint (renameat (race->graph_fd, race->rollback, race->graph_fd,
        "facts.duckdb"), ==, 0);
  return WYRELOG_E_OK;
}

/* The rollback name moving onto an absent or staged `facts.duckdb` between
 * the pass's two name lookups keeps one link; only the pass's dev/ino
 * inequality refuses it (#1303 U5-2, ADR 0006 "Restore witness"). */
static void
test_provisioned_restore_witness_rollback_race (void)
{
  g_autofree gchar *rollback = g_strdup_printf ("restore-%s.duckdb.superseded",
          witness_restore_uuid);
  for (guint staged = 0; staged < 2; staged++) {
    WitnessFixture f;
    witness_fixture_init (&f, "graph-rollback-race", operation_uuid);
    witness_rename (&f, "facts.duckdb", rollback);
    if (staged)
      witness_create_extra_file (&f, "facts.duckdb", 0600);
    WylFactGraphProvisionedRestoreWitness *witness = NULL;
    g_assert_cmpint (witness_open (&f, &f.evidence, &f.old_main,
        WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK, &witness), ==,
        WYRELOG_E_OK);
    RollbackRace race = {
      .graph_fd = f.graph.graph_fd,
      .rollback = rollback,
    };
    f.graph.checkpoint = rollback_race_checkpoint;
    f.graph.checkpoint_data = &race;
    assert_rollback_revalidate (&f, witness, WYRELOG_E_POLICY);
    g_assert_cmpuint (race.acted, ==, 1);
    f.graph.checkpoint = NULL;
    f.graph.checkpoint_data = NULL;
    wyl_fact_graph_provisioned_restore_witness_free (witness);
    witness_fixture_clear (&f);
  }
}

/* ------------------------------------------------------------------ */

static const gchar replacement_uuid[] =
    "01890f47-3c4b-7cc2-b8c4-dc0c0c07054a";

/* Three full 64 KiB read chunks and a partial tail. */
#define REPLACEMENT_BYTES (3u * 65536u + 17u)
#define REPLACEMENT_READ "darwin-replacement-main-read"
#define REPLACEMENT_CHUNK "darwin-replacement-main-read-chunk"

typedef enum
{
  REPLACEMENT_RECORD,
  REPLACEMENT_SUBSTITUTE,
  REPLACEMENT_LINK,
  REPLACEMENT_CHMOD,
  REPLACEMENT_CREATE_LEGACY,
  REPLACEMENT_RENAME_AWAY,
  REPLACEMENT_SWAP_GRAPH,
  REPLACEMENT_FAIL,
  REPLACEMENT_TRUNCATE,
  REPLACEMENT_APPEND,
  REPLACEMENT_OVERWRITE,
} ReplacementAction;

/* The post-SYNC_PUBLISH_DIR shape of a macOS restore (#1303 U5-6): the old
 * provisioned main retained at this restore's rollback name, and the restore
 * stage the journal pinned published at `facts.duckdb`.  The checkpoint
 * records every point and performs one action at `act_at`. */
typedef struct
{
  gchar *root;
  WylFactGraphResolver resolver;
  WylFactGraphLocator locator;
  WylFactGraphDirectory graph;
  WylFactGraphDarwinOperationEvidence old_evidence;
  WylFactArtifactInventoryIdentity old_main;
  WylFactArtifactInventoryIdentity staged;
  guint64 logical_bytes;
  guint8 *content;
  gchar *checksum;
  gchar *legacy;
  gchar *rollback;
  GPtrArray *seen;
  const gchar *act_at;
  ReplacementAction action;
  guint hits;
} ReplacementFixture;

static WylFactArtifactInventoryIdentity
replacement_write_file (ReplacementFixture *fixture, const gchar *name)
{
  gint fd = openat (fixture->graph.graph_fd, name,
          O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
  g_assert_cmpint (fd, >=, 0);
  g_assert_true (write_exact (fd, fixture->content, fixture->logical_bytes));
  g_assert_cmpint (fsync (fd), ==, 0);
  struct stat status;
  g_assert_cmpint (fstat (fd, &status), ==, 0);
  g_assert_cmpint (close (fd), ==, 0);
  return (WylFactArtifactInventoryIdentity) {
           .domain = (guint64) status.st_dev,
           .object = (guint64) status.st_ino,
  };
}

static void
replacement_pwrite (ReplacementFixture *fixture, guint8 value, guint64 offset)
{
  gint fd = openat (fixture->graph.graph_fd, "facts.duckdb",
          O_RDWR | O_CLOEXEC | O_NOFOLLOW);
  g_assert_cmpint (fd, >=, 0);
  g_assert_cmpint (pwrite (fd, &value, 1, (off_t) offset), ==, 1);
  g_assert_cmpint (close (fd), ==, 0);
}

static void
replacement_rename (ReplacementFixture *fixture, const gchar *from,
    const gchar *to)
{
  g_assert_cmpint (renameat (fixture->graph.graph_fd, from,
      fixture->graph.graph_fd, to), ==, 0);
}

static void
replacement_unlink (ReplacementFixture *fixture, const gchar *name)
{
  g_assert_cmpint (unlinkat (fixture->graph.graph_fd, name, 0), ==, 0);
}

static wyrelog_error_t
replacement_checkpoint (const gchar *point, gpointer user_data)
{
  ReplacementFixture *fixture = user_data;
  g_ptr_array_add (fixture->seen, g_strdup (point));
  if (g_strcmp0 (point, fixture->act_at) != 0 || fixture->hits > 0)
    return WYRELOG_E_OK;
  fixture->hits++;
  gint graph_fd = fixture->graph.graph_fd;
  if (fixture->action == REPLACEMENT_SUBSTITUTE) {
    replacement_rename (fixture, "facts.duckdb", "parked");
    (void) replacement_write_file (fixture, "facts.duckdb");
  } else if (fixture->action == REPLACEMENT_LINK) {
    g_assert_cmpint (linkat (graph_fd, "facts.duckdb", graph_fd, "extra", 0),
        ==, 0);
  } else if (fixture->action == REPLACEMENT_CHMOD) {
    g_assert_cmpint (fchmodat (graph_fd, "facts.duckdb", 0644,
        AT_SYMLINK_NOFOLLOW), ==, 0);
  } else if (fixture->action == REPLACEMENT_CREATE_LEGACY) {
    (void) replacement_write_file (fixture, fixture->legacy);
  } else if (fixture->action == REPLACEMENT_RENAME_AWAY) {
    replacement_rename (fixture, "facts.duckdb", "parked");
  } else if (fixture->action == REPLACEMENT_SWAP_GRAPH) {
    DirectFinalCheckpoint swap = {.graph = &fixture->graph };
    replace_graph_with_foreign (&swap);
  } else if (fixture->action == REPLACEMENT_FAIL) {
    return WYRELOG_E_IO;
  } else if (fixture->action == REPLACEMENT_TRUNCATE) {
    gint fd = openat (graph_fd, "facts.duckdb",
            O_RDWR | O_CLOEXEC | O_NOFOLLOW);
    g_assert_cmpint (fd, >=, 0);
    g_assert_cmpint (ftruncate (fd, 1), ==, 0);
    g_assert_cmpint (close (fd), ==, 0);
  } else if (fixture->action == REPLACEMENT_APPEND) {
    replacement_pwrite (fixture, 0x5a, fixture->logical_bytes);
  } else if (fixture->action == REPLACEMENT_OVERWRITE) {
    replacement_pwrite (fixture, (guint8) (fixture->content[0] ^ 0xffu), 0);
  }
  return WYRELOG_E_OK;
}

static void
replacement_fixture_init (ReplacementFixture *fixture, const gchar *graph_id)
{
  memset (fixture, 0, sizeof *fixture);
  fixture->root = make_resolver_root ("wyl-macos-restore-replacement-XXXXXX");
  fixture->resolver = (WylFactGraphResolver) WYL_FACT_GRAPH_RESOLVER_INIT;
  fixture->graph = (WylFactGraphDirectory) WYL_FACT_GRAPH_DIRECTORY_INIT;
  g_assert_cmpint (wyl_fact_graph_resolver_open (fixture->root,
      &fixture->resolver), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_locator_init (&fixture->locator,
      "tenant-restore", graph_id), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&fixture->resolver,
      &fixture->locator, TRUE, &fixture->graph), ==, WYRELOG_E_OK);

  /* RETAIN: the old ADR 0006 final now sits at the rollback name. */
  WylFactGraphRegularFile final = WYL_FACT_GRAPH_REGULAR_FILE_INIT;
  g_assert_cmpint (wyl_fact_graph_directory_create_darwin_provisioned_final
        (&fixture->graph, operation_uuid, &fixture->old_evidence, &final), ==,
      WYRELOG_E_OK);
  g_assert_true (write_exact (final.fd, "provisioned", 11));
  struct stat status;
  g_assert_cmpint (fstat (final.fd, &status), ==, 0);
  fixture->old_main = (WylFactArtifactInventoryIdentity) {
    .domain = (guint64) status.st_dev, .object = (guint64) status.st_ino,
  };
  wyl_fact_graph_regular_file_clear (&final);
  fixture->rollback = g_strdup_printf ("restore-%s.duckdb.superseded",
          witness_restore_uuid);
  replacement_rename (fixture, "facts.duckdb", fixture->rollback);

  /* The restore stage, created exclusively and pinned by the journal.  The
   * checksum is computed here, independently of the locator. */
  fixture->logical_bytes = REPLACEMENT_BYTES;
  fixture->content = g_malloc (REPLACEMENT_BYTES);
  for (guint i = 0; i < REPLACEMENT_BYTES; i++)
    fixture->content[i] = (guint8) ((i * 31u + 7u) & 0xffu);
  g_autofree gchar *stage = g_strdup_printf ("restore-%s.duckdb",
          witness_restore_uuid);
  fixture->staged = replacement_write_file (fixture, stage);
  g_autofree gchar *hex = g_compute_checksum_for_data (G_CHECKSUM_SHA256,
          fixture->content, REPLACEMENT_BYTES);
  fixture->checksum = g_strconcat ("sha256:", hex, NULL);

  /* PUBLISH keeps the stage's device and inode; SYNC_PUBLISH_DIR. */
  replacement_rename (fixture, stage, "facts.duckdb");
  g_assert_cmpint (fsync (fixture->graph.graph_fd), ==, 0);
  fixture->legacy = g_strdup_printf ("provision-%s.sqlite", replacement_uuid);

  fixture->seen = g_ptr_array_new_with_free_func (g_free);
  fixture->graph.checkpoint = replacement_checkpoint;
  fixture->graph.checkpoint_data = fixture;
}

static void
replacement_fixture_clear (ReplacementFixture *fixture)
{
  fixture->graph.checkpoint = NULL;
  fixture->graph.checkpoint_data = NULL;
  wyl_fact_graph_directory_clear (&fixture->graph);
  wyl_fact_graph_locator_clear (&fixture->locator);
  wyl_fact_graph_resolver_clear (&fixture->resolver);
  remove_tree (fixture->root);
  g_clear_pointer (&fixture->root, g_free);
  g_clear_pointer (&fixture->content, g_free);
  g_clear_pointer (&fixture->checksum, g_free);
  g_clear_pointer (&fixture->legacy, g_free);
  g_clear_pointer (&fixture->rollback, g_free);
  g_clear_pointer (&fixture->seen, g_ptr_array_unref);
}

static guint
replacement_seen (ReplacementFixture *fixture, const gchar *point)
{
  guint count = 0;
  for (guint i = 0; i < fixture->seen->len; i++)
    if (g_strcmp0 (g_ptr_array_index (fixture->seen, i), point) == 0)
      count++;
  return count;
}

static guint
open_fd_count (void)
{
  g_autoptr (GDir) fds = g_dir_open ("/dev/fd", 0, NULL);
  g_assert_nonnull (fds);
  guint count = 0;
  while (g_dir_read_name (fds) != NULL)
    count++;
  return count;
}

static wyrelog_error_t
replacement_capture (ReplacementFixture *fixture,
    const WylFactArtifactInventoryIdentity *staged, guint64 logical_bytes,
    const gchar *checksum, WylFactGraphDarwinOperationEvidence *out_evidence)
{
  g_ptr_array_set_size (fixture->seen, 0);
  return wyl_fact_graph_directory_capture_darwin_replacement_evidence
           (&fixture->graph, replacement_uuid, staged, logical_bytes,
             checksum, out_evidence);
}

static wyrelog_error_t
replacement_compare (ReplacementFixture *fixture, const gchar *uuid,
    const WylFactArtifactInventoryIdentity *staged, guint64 logical_bytes,
    const gchar *checksum, const WylFactGraphDarwinOperationEvidence *expected)
{
  g_ptr_array_set_size (fixture->seen, 0);
  return wyl_fact_graph_directory_compare_darwin_replacement_evidence
           (&fixture->graph, uuid, staged, logical_bytes, checksum, expected);
}

/* A refusal leaves the output zeroed and closes every descriptor it
 * opened. */
static void
assert_capture_refused (ReplacementFixture *fixture,
    const WylFactArtifactInventoryIdentity *staged, guint64 logical_bytes,
    const gchar *checksum, wyrelog_error_t expected)
{
  WylFactGraphDarwinOperationEvidence evidence;
  memset (&evidence, 0xa5, sizeof evidence);
  guint fds = open_fd_count ();
  g_assert_cmpint (replacement_capture (fixture, staged, logical_bytes,
      checksum, &evidence), ==, expected);
  g_assert_cmpuint (open_fd_count (), ==, fds);
  g_assert_true (bytes_are_zero (evidence.bytes, sizeof evidence.bytes));
}

static gchar *
replacement_checksum_flipped (const gchar *checksum)
{
  gchar *flipped = g_strdup (checksum);
  gsize last = strlen (flipped) - 1;
  flipped[last] = flipped[last] == '0' ? '1' : '0';
  return flipped;
}

static guint64
replacement_artifact_file_id (const WylFactGraphDarwinOperationEvidence *e)
{
  guint64 value = 0;
  for (gsize i = 48; i < 56; i++)
    value = (value << 8) | e->bytes[i];
  return value;
}

static void
test_restore_replacement_evidence_capture (void)
{
  ReplacementFixture f;
  replacement_fixture_init (&f, "graph-replacement");
  WylFactGraphDarwinOperationEvidence evidence = { 0 };
  g_assert_cmpint (replacement_capture (&f, &f.staged, f.logical_bytes,
      f.checksum, &evidence), ==, WYRELOG_E_OK);

  /* One reopen, the cheap pins, four read chunks, then the capture. */
  g_assert_cmpuint (f.seen->len, ==, 6);
  g_assert_cmpstr (g_ptr_array_index (f.seen, 0), ==, "file-opened");
  for (guint i = 1; i < 5; i++)
    g_assert_cmpstr (g_ptr_array_index (f.seen, i), ==, REPLACEMENT_CHUNK);
  g_assert_cmpstr (g_ptr_array_index (f.seen, 5), ==, REPLACEMENT_READ);

  /* Version 1 evidence bound to the replacement UUID, not to the old
   * provisioning operation, naming the journal-pinned object. */
  WylFactGraphDarwinOperationEvidence decoded = { 0 };
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_decode (evidence.bytes,
      sizeof evidence.bytes, replacement_uuid, &decoded), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_decode (evidence.bytes,
      sizeof evidence.bytes, operation_uuid, &decoded), ==, WYRELOG_E_POLICY);
  g_assert_cmpuint (replacement_artifact_file_id (&evidence), ==,
      f.staged.object);
  g_assert_false (wyl_fact_graph_darwin_evidence_equal (&evidence,
      &f.old_evidence));
  gint fd = openat (f.graph.graph_fd, "facts.duckdb",
          O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  g_assert_cmpint (fd, >=, 0);
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_compare (f.graph.graph_fd,
      fd, replacement_uuid, &evidence), ==, WYRELOG_E_OK);
  g_assert_cmpint (close (fd), ==, 0);

  WylFactGraphDarwinOperationEvidence second = { 0 };
  g_assert_cmpint (replacement_capture (&f, &f.staged, f.logical_bytes,
      f.checksum, &second), ==, WYRELOG_E_OK);
  g_assert_true (wyl_fact_graph_darwin_evidence_equal (&evidence, &second));

  /* Nothing on disk moved: the retained old main still carries its own
   * evidence, the main holds the staged bytes, and no legacy name exists. */
  fd = openat (f.graph.graph_fd, f.rollback, O_RDONLY | O_CLOEXEC
          | O_NOFOLLOW);
  g_assert_cmpint (fd, >=, 0);
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_compare (f.graph.graph_fd,
      fd, operation_uuid, &f.old_evidence), ==, WYRELOG_E_OK);
  g_assert_cmpint (close (fd), ==, 0);
  fd = openat (f.graph.graph_fd, "facts.duckdb",
          O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  g_assert_cmpint (fd, >=, 0);
  g_autofree guint8 *bytes = g_malloc (REPLACEMENT_BYTES + 1);
  g_assert_true (read_exact (fd, bytes, REPLACEMENT_BYTES));
  g_assert_cmpint (read (fd, bytes + REPLACEMENT_BYTES, 1), ==, 0);
  g_assert_cmpint (close (fd), ==, 0);
  g_assert_cmpmem (bytes, REPLACEMENT_BYTES, f.content, REPLACEMENT_BYTES);
  struct stat status;
  g_assert_cmpint (fstatat (f.graph.graph_fd, f.legacy, &status,
      AT_SYMLINK_NOFOLLOW), !=, 0);
  g_assert_cmpint (errno, ==, ENOENT);
  replacement_fixture_clear (&f);
}

static void
test_restore_replacement_evidence_invalid (void)
{
  ReplacementFixture f;
  replacement_fixture_init (&f, "graph-replacement-invalid");
  WylFactArtifactInventoryIdentity bad;
  WylFactGraphDarwinOperationEvidence evidence;
  /* Any call reaching the reopen would count a hit here. */
  f.act_at = "file-opened";

  memset (&evidence, 0xa5, sizeof evidence);
  g_assert_cmpint (wyl_fact_graph_directory_capture_darwin_replacement_evidence
        (NULL, replacement_uuid, &f.staged, f.logical_bytes, f.checksum,
      &evidence), ==, WYRELOG_E_INVALID);
  g_assert_true (bytes_are_zero (evidence.bytes, sizeof evidence.bytes));
  assert_capture_refused (&f, NULL, f.logical_bytes, f.checksum,
      WYRELOG_E_INVALID);
  bad = f.staged;
  bad.domain = 0;
  assert_capture_refused (&f, &bad, f.logical_bytes, f.checksum,
      WYRELOG_E_INVALID);
  bad = f.staged;
  bad.object = 0;
  assert_capture_refused (&f, &bad, f.logical_bytes, f.checksum,
      WYRELOG_E_INVALID);
  bad = f.staged;
  bad.object_width = 1;
  assert_capture_refused (&f, &bad, f.logical_bytes, f.checksum,
      WYRELOG_E_INVALID);
  bad = f.staged;
  bad.object_bytes[0] = 1;
  assert_capture_refused (&f, &bad, f.logical_bytes, f.checksum,
      WYRELOG_E_INVALID);
  assert_capture_refused (&f, &f.staged, 0, f.checksum, WYRELOG_E_INVALID);
  assert_capture_refused (&f, &f.staged, G_MAXUINT64, f.checksum,
      WYRELOG_E_INVALID);
  assert_capture_refused (&f, &f.staged, (guint64) G_MAXINT64 + 1u,
      f.checksum, WYRELOG_E_INVALID);
  assert_capture_refused (&f, &f.staged, f.logical_bytes, NULL,
      WYRELOG_E_INVALID);
  g_autofree gchar *short_checksum = g_strndup (f.checksum, 70);
  assert_capture_refused (&f, &f.staged, f.logical_bytes, short_checksum,
      WYRELOG_E_INVALID);
  g_autofree gchar *long_checksum = g_strconcat (f.checksum, "0", NULL);
  assert_capture_refused (&f, &f.staged, f.logical_bytes, long_checksum,
      WYRELOG_E_INVALID);
  g_autofree gchar *upper_hex = g_ascii_strup (f.checksum + 7, -1);
  g_autofree gchar *upper = g_strconcat ("sha256:", upper_hex, NULL);
  g_assert_cmpstr (upper, !=, f.checksum);
  assert_capture_refused (&f, &f.staged, f.logical_bytes, upper,
      WYRELOG_E_INVALID);
  g_autofree gchar *sha512 = g_strconcat ("sha512:", f.checksum + 7, NULL);
  assert_capture_refused (&f, &f.staged, f.logical_bytes, sha512,
      WYRELOG_E_INVALID);
  g_autofree gchar *upper_uuid = g_ascii_strup (replacement_uuid, -1);
  memset (&evidence, 0xa5, sizeof evidence);
  g_assert_cmpint (wyl_fact_graph_directory_capture_darwin_replacement_evidence
        (&f.graph, upper_uuid, &f.staged, f.logical_bytes, f.checksum,
      &evidence), ==, WYRELOG_E_INVALID);
  g_assert_true (bytes_are_zero (evidence.bytes, sizeof evidence.bytes));
  /* Canonical but not UUIDv7: refused before any reopen (the legacy name
   * derivation rejects it too). */
  g_assert_cmpint (wyl_fact_graph_directory_capture_darwin_replacement_evidence
        (&f.graph, "01890f47-3c4b-4cc2-b8c4-dc0c0c07054a", &f.staged,
      f.logical_bytes, f.checksum, &evidence), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_fact_graph_directory_capture_darwin_replacement_evidence
        (&f.graph, replacement_uuid, &f.staged, f.logical_bytes, f.checksum,
      NULL), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (replacement_compare (&f, replacement_uuid, &f.staged,
      f.logical_bytes, f.checksum, NULL), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (replacement_compare (&f, replacement_uuid, &bad,
      f.logical_bytes, f.checksum, &f.old_evidence), ==, WYRELOG_E_INVALID);
  /* None of these reached the reopen. */
  g_assert_cmpuint (f.hits, ==, 0);
  f.act_at = NULL;

  /* The fixture itself is acceptable. */
  g_assert_cmpint (replacement_capture (&f, &f.staged, f.logical_bytes,
      f.checksum, &evidence), ==, WYRELOG_E_OK);
  replacement_fixture_clear (&f);
}

/* Pin mismatches before the call.  The nlink 2, mode 0644 and symlink
 * cases are refused by the reopen itself; the pass-level link and mode
 * checks are reached only by the LINK and CHMOD race actions, so those
 * stay. */
static void
test_restore_replacement_evidence_pins (void)
{
  ReplacementFixture f;
  replacement_fixture_init (&f, "graph-replacement-pins");
  WylFactArtifactInventoryIdentity shifted;

  /* A remount or reboot may change the device number; it is compared, not
   * relaxed (ADR 0006).  The cheap pins refuse before any read. */
  shifted = f.staged;
  shifted.domain ^= 1;
  assert_capture_refused (&f, &shifted, f.logical_bytes, f.checksum,
      WYRELOG_E_POLICY);
  g_assert_cmpuint (replacement_seen (&f, "file-opened"), ==, 1);
  g_assert_cmpuint (replacement_seen (&f, REPLACEMENT_CHUNK), ==, 0);
  shifted = f.staged;
  shifted.object += 1;
  assert_capture_refused (&f, &shifted, f.logical_bytes, f.checksum,
      WYRELOG_E_POLICY);
  g_assert_cmpuint (replacement_seen (&f, REPLACEMENT_CHUNK), ==, 0);
  assert_capture_refused (&f, &f.staged, f.logical_bytes + 1, f.checksum,
      WYRELOG_E_POLICY);
  g_assert_cmpuint (replacement_seen (&f, REPLACEMENT_CHUNK), ==, 0);
  assert_capture_refused (&f, &f.staged, f.logical_bytes - 1, f.checksum,
      WYRELOG_E_POLICY);
  g_assert_cmpuint (replacement_seen (&f, REPLACEMENT_CHUNK), ==, 0);

  /* Content: a different checksum, or the same pins over changed bytes. */
  g_autofree gchar *flipped = replacement_checksum_flipped (f.checksum);
  assert_capture_refused (&f, &f.staged, f.logical_bytes, flipped,
      WYRELOG_E_POLICY);
  g_assert_cmpuint (replacement_seen (&f, REPLACEMENT_CHUNK), ==, 4);
  g_assert_cmpuint (replacement_seen (&f, REPLACEMENT_READ), ==, 0);
  replacement_pwrite (&f, (guint8) (f.content[70000] ^ 0xffu), 70000);
  assert_capture_refused (&f, &f.staged, f.logical_bytes, f.checksum,
      WYRELOG_E_POLICY);
  g_assert_cmpuint (replacement_seen (&f, REPLACEMENT_CHUNK), ==, 4);
  replacement_pwrite (&f, f.content[70000], 70000);

  /* Link count, mode and symlink: refused by the reopen. */
  g_assert_cmpint (linkat (f.graph.graph_fd, "facts.duckdb", f.graph.graph_fd,
      "extra", 0), ==, 0);
  assert_capture_refused (&f, &f.staged, f.logical_bytes, f.checksum,
      WYRELOG_E_POLICY);
  replacement_unlink (&f, "extra");
  g_assert_cmpint (fchmodat (f.graph.graph_fd, "facts.duckdb", 0644,
      AT_SYMLINK_NOFOLLOW), ==, 0);
  assert_capture_refused (&f, &f.staged, f.logical_bytes, f.checksum,
      WYRELOG_E_POLICY);
  g_assert_cmpint (fchmodat (f.graph.graph_fd, "facts.duckdb", 0600,
      AT_SYMLINK_NOFOLLOW), ==, 0);
  replacement_rename (&f, "facts.duckdb", "parked");
  g_assert_cmpint (symlinkat ("parked", f.graph.graph_fd, "facts.duckdb"),
      ==, 0);
  assert_capture_refused (&f, &f.staged, f.logical_bytes, f.checksum,
      WYRELOG_E_POLICY);
  replacement_unlink (&f, "facts.duckdb");

  /* An absent main is reported as absent. */
  assert_capture_refused (&f, &f.staged, f.logical_bytes, f.checksum,
      WYRELOG_E_NOT_FOUND);
  replacement_rename (&f, "parked", "facts.duckdb");

  /* The replacement's legacy stage name is refused before any reopen. */
  (void) replacement_write_file (&f, f.legacy);
  assert_capture_refused (&f, &f.staged, f.logical_bytes, f.checksum,
      WYRELOG_E_POLICY);
  g_assert_cmpuint (replacement_seen (&f, "file-opened"), ==, 0);
  replacement_unlink (&f, f.legacy);

  /* A same-bytes substitute under the journal's pins.  The same substitute
   * under its own pins is not a refusal case: choosing pins is the
   * journal's job, and capture accepts matching pins by design. */
  replacement_rename (&f, "facts.duckdb", "parked");
  (void) replacement_write_file (&f, "facts.duckdb");
  assert_capture_refused (&f, &f.staged, f.logical_bytes, f.checksum,
      WYRELOG_E_POLICY);
  replacement_unlink (&f, "facts.duckdb");
  replacement_rename (&f, "parked", "facts.duckdb");

  /* Another graph directory holding the same bytes. */
  ReplacementFixture foreign;
  replacement_fixture_init (&foreign, "graph-replacement-foreign");
  assert_capture_refused (&foreign, &f.staged, f.logical_bytes, f.checksum,
      WYRELOG_E_POLICY);
  replacement_fixture_clear (&foreign);

  WylFactGraphDarwinOperationEvidence evidence = { 0 };
  g_assert_cmpint (replacement_capture (&f, &f.staged, f.logical_bytes,
      f.checksum, &evidence), ==, WYRELOG_E_OK);
  replacement_fixture_clear (&f);
}

/* One change during the proof, each from a fresh fixture.  The read point
 * follows the capture, so these also cover the capture's window. */
static void
test_restore_replacement_evidence_race (void)
{
  static const struct
  {
    const gchar *at;
    ReplacementAction action;
    wyrelog_error_t expected;
  } cases[] = {
    {REPLACEMENT_READ, REPLACEMENT_SUBSTITUTE, WYRELOG_E_POLICY},
    {REPLACEMENT_READ, REPLACEMENT_LINK, WYRELOG_E_POLICY},
    {REPLACEMENT_READ, REPLACEMENT_CHMOD, WYRELOG_E_POLICY},
    {REPLACEMENT_READ, REPLACEMENT_CREATE_LEGACY, WYRELOG_E_POLICY},
    {REPLACEMENT_READ, REPLACEMENT_RENAME_AWAY, WYRELOG_E_POLICY},
    {REPLACEMENT_READ, REPLACEMENT_SWAP_GRAPH, WYRELOG_E_POLICY},
    {REPLACEMENT_READ, REPLACEMENT_FAIL, WYRELOG_E_IO},
    {REPLACEMENT_CHUNK, REPLACEMENT_FAIL, WYRELOG_E_IO},
    {REPLACEMENT_CHUNK, REPLACEMENT_TRUNCATE, WYRELOG_E_POLICY},
    {REPLACEMENT_CHUNK, REPLACEMENT_APPEND, WYRELOG_E_POLICY},
    {REPLACEMENT_CHUNK, REPLACEMENT_OVERWRITE, WYRELOG_E_POLICY},
  };
  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++) {
    ReplacementFixture f;
    replacement_fixture_init (&f, "graph-replacement-race");
    f.act_at = cases[i].at;
    f.action = cases[i].action;
    g_test_message ("race case %" G_GSIZE_FORMAT, i);
    assert_capture_refused (&f, &f.staged, f.logical_bytes, f.checksum,
        cases[i].expected);
    g_assert_cmpuint (f.hits, ==, 1);
    /* The first short read refuses; nothing past it is hashed. */
    if (cases[i].action == REPLACEMENT_TRUNCATE)
      g_assert_cmpuint (replacement_seen (&f, REPLACEMENT_CHUNK), ==, 1);
    replacement_fixture_clear (&f);
  }
}

static void
test_restore_replacement_evidence_compare (void)
{
  ReplacementFixture f;
  replacement_fixture_init (&f, "graph-replacement-compare");
  WylFactGraphDarwinOperationEvidence evidence = { 0 };
  g_assert_cmpint (replacement_capture (&f, &f.staged, f.logical_bytes,
      f.checksum, &evidence), ==, WYRELOG_E_OK);
  for (guint i = 0; i < 2; i++)
    g_assert_cmpint (replacement_compare (&f, replacement_uuid, &f.staged,
        f.logical_bytes, f.checksum, &evidence), ==, WYRELOG_E_OK);

  WylFactGraphDarwinOperationEvidence altered = evidence;
  altered.bytes[55] ^= 0x01u;
  g_assert_cmpint (replacement_compare (&f, replacement_uuid, &f.staged,
      f.logical_bytes, f.checksum, &altered), ==, WYRELOG_E_POLICY);
  altered = evidence_flipped (&evidence, replacement_uuid, 24);
  g_assert_cmpint (replacement_compare (&f, replacement_uuid, &f.staged,
      f.logical_bytes, f.checksum, &altered), ==, WYRELOG_E_POLICY);
  altered = evidence_flipped (&evidence, replacement_uuid, 40);
  g_assert_cmpint (replacement_compare (&f, replacement_uuid, &f.staged,
      f.logical_bytes, f.checksum, &altered), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (replacement_compare (&f, replacement_uuid, &f.staged,
      f.logical_bytes, f.checksum, &f.old_evidence), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (replacement_compare (&f, witness_other_operation_uuid,
      &f.staged, f.logical_bytes, f.checksum, &evidence), ==,
      WYRELOG_E_POLICY);

  /* Evidence for the same replacement UUID naming another object: every
   * pin and the full read pass, and the evidence comparison refuses. */
  ReplacementFixture foreign;
  replacement_fixture_init (&foreign, "graph-replacement-compare-foreign");
  WylFactGraphDarwinOperationEvidence foreign_evidence = { 0 };
  g_assert_cmpint (replacement_capture (&foreign, &foreign.staged,
      foreign.logical_bytes, foreign.checksum, &foreign_evidence), ==,
      WYRELOG_E_OK);
  replacement_fixture_clear (&foreign);
  g_assert_cmpint (replacement_compare (&f, replacement_uuid, &f.staged,
      f.logical_bytes, f.checksum, &foreign_evidence), ==, WYRELOG_E_POLICY);
  g_assert_cmpuint (replacement_seen (&f, REPLACEMENT_CHUNK), ==, 4);
  g_assert_cmpuint (replacement_seen (&f, REPLACEMENT_READ), ==, 0);

  /* The journal pins are still required alongside matching evidence. */
  WylFactArtifactInventoryIdentity shifted = f.staged;
  shifted.domain ^= 1;
  g_assert_cmpint (replacement_compare (&f, replacement_uuid, &shifted,
      f.logical_bytes, f.checksum, &evidence), ==, WYRELOG_E_POLICY);
  g_autofree gchar *flipped = replacement_checksum_flipped (f.checksum);
  g_assert_cmpint (replacement_compare (&f, replacement_uuid, &f.staged,
      f.logical_bytes, flipped, &evidence), ==, WYRELOG_E_POLICY);

  /* Compare never recaptures: a same-bytes substitute under its own pins
   * would be captured, yet the recorded evidence refuses it. */
  replacement_rename (&f, "facts.duckdb", "parked");
  WylFactArtifactInventoryIdentity substitute =
      replacement_write_file (&f, "facts.duckdb");
  WylFactGraphDarwinOperationEvidence substitute_evidence = { 0 };
  g_assert_cmpint (replacement_capture (&f, &substitute, f.logical_bytes,
      f.checksum, &substitute_evidence), ==, WYRELOG_E_OK);
  g_assert_cmpint (replacement_compare (&f, replacement_uuid, &substitute,
      f.logical_bytes, f.checksum, &evidence), ==, WYRELOG_E_POLICY);
  replacement_unlink (&f, "facts.duckdb");
  replacement_rename (&f, "parked", "facts.duckdb");
  g_assert_cmpint (replacement_compare (&f, replacement_uuid, &f.staged,
      f.logical_bytes, f.checksum, &evidence), ==, WYRELOG_E_OK);
  replacement_fixture_clear (&f);
}

/* One change during the compare, each from a fresh fixture after a clean
 * capture (#1303 U5-6 finding 4): the compare reads the bytes the capture
 * read, so a writer between the two passes is refused there too. */
static void
test_restore_replacement_evidence_compare_race (void)
{
  static const struct
  {
    const gchar *at;
    ReplacementAction action;
  } cases[] = {
    {REPLACEMENT_READ, REPLACEMENT_SUBSTITUTE},
    {REPLACEMENT_READ, REPLACEMENT_RENAME_AWAY},
    {REPLACEMENT_CHUNK, REPLACEMENT_OVERWRITE},
    {REPLACEMENT_CHUNK, REPLACEMENT_APPEND},
  };
  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++) {
    ReplacementFixture f;
    replacement_fixture_init (&f, "graph-replacement-compare-race");
    WylFactGraphDarwinOperationEvidence evidence = { 0 };
    g_assert_cmpint (replacement_capture (&f, &f.staged, f.logical_bytes,
        f.checksum, &evidence), ==, WYRELOG_E_OK);
    f.act_at = cases[i].at;
    f.action = cases[i].action;
    g_test_message ("compare race case %" G_GSIZE_FORMAT, i);
    guint fds = open_fd_count ();
    g_assert_cmpint (replacement_compare (&f, replacement_uuid, &f.staged,
        f.logical_bytes, f.checksum, &evidence), ==, WYRELOG_E_POLICY);
    g_assert_cmpuint (open_fd_count (), ==, fds);
    g_assert_cmpuint (f.hits, ==, 1);
    replacement_fixture_clear (&f);
  }

  /* The primitive reports an absent main as absent; the commit authority
   * maps that to a refusal after SYNC_PUBLISH_DIR. */
  ReplacementFixture f;
  replacement_fixture_init (&f, "graph-replacement-compare-absent");
  WylFactGraphDarwinOperationEvidence evidence = { 0 };
  g_assert_cmpint (replacement_capture (&f, &f.staged, f.logical_bytes,
      f.checksum, &evidence), ==, WYRELOG_E_OK);
  replacement_rename (&f, "facts.duckdb", "parked");
  g_assert_cmpint (replacement_compare (&f, replacement_uuid, &f.staged,
      f.logical_bytes, f.checksum, &evidence), ==, WYRELOG_E_NOT_FOUND);
  replacement_rename (&f, "parked", "facts.duckdb");
  g_assert_cmpint (replacement_compare (&f, replacement_uuid, &f.staged,
      f.logical_bytes, f.checksum, &evidence), ==, WYRELOG_E_OK);
  replacement_fixture_clear (&f);
}

/* Included here, after the _exit site tests/test-exit-status-sites.json
 * pins by line, so that site does not move. */
#include "fact/root-writer-lease-private.h"

/* The two entry points over one post-publication namespace proof: the
 * graph one, with a reserved replacement, and the unreserved one, which a
 * tenant restore uses before any replacement exists (#1303 U6-4a). */
typedef enum
{
  SHAPE_ENTRY_GRAPH,
  SHAPE_ENTRY_UNRESERVED,
} ShapeEntry;

typedef struct
{
  ReplacementFixture fixture;
  WylFactRootWriterLease *lease;
  gchar *graph_path;
  gchar *outside;
  ShapeEntry entry;
} ShapeFixture;

static void
shape_fixture_init (ShapeFixture *s)
{
  replacement_fixture_init (&s->fixture, "graph-darwin-post-publish");
  s->lease = NULL;
  g_assert_cmpint (wyl_fact_root_writer_lease_acquire (s->fixture.root,
      &s->lease), ==, WYRELOG_E_OK);
  s->graph_path = wyl_fact_graph_directory_descriptive_path
        (&s->fixture.graph);
  g_assert_nonnull (s->graph_path);
  s->outside = g_build_filename (s->fixture.root, "parked-outside", NULL);
  s->entry = SHAPE_ENTRY_GRAPH;
}

static void
shape_fixture_clear (ShapeFixture *s)
{
  g_clear_pointer (&s->lease, wyl_fact_root_writer_lease_release);
  g_clear_pointer (&s->graph_path, g_free);
  g_clear_pointer (&s->outside, g_free);
  replacement_fixture_clear (&s->fixture);
}

static wyrelog_error_t
shape_open_with (ShapeFixture *s, WylFactRootWriterLease *lease,
    const WylFactGraphDarwinOperationEvidence *old_evidence,
    const gchar *replacement, const WylFactArtifactInventoryIdentity *old_main,
    const WylFactArtifactInventoryIdentity *staged, guint64 logical_bytes)
{
  ReplacementFixture *f = &s->fixture;
  /* The unreserved entry takes no replacement and ignores this one. */
  if (s->entry == SHAPE_ENTRY_UNRESERVED)
    return wyl_fact_graph_restore_darwin_unreserved_post_publish_shape_open
             (&f->resolver, &f->graph, lease, operation_uuid, old_evidence,
               witness_restore_uuid, old_main, staged, logical_bytes);
  return wyl_fact_graph_restore_darwin_post_publish_shape_open
           (&f->resolver, &f->graph, lease, operation_uuid, old_evidence,
             witness_restore_uuid, replacement, old_main, staged,
             logical_bytes);
}

/* The expected code, with no descriptor left behind. */
static void
assert_shape (ShapeFixture *s, wyrelog_error_t expected)
{
  ReplacementFixture *f = &s->fixture;
  guint fds = open_fd_count ();
  g_assert_cmpint (shape_open_with (s, s->lease, &f->old_evidence,
      replacement_uuid, &f->old_main, &f->staged, f->logical_bytes), ==,
      expected);
  g_assert_cmpuint (open_fd_count (), ==, fds);
}

/* Moves a graph entry out of the graph directory, so its absence does not
 * leave an unlisted name behind. */
static void
shape_park (ShapeFixture *s, const gchar *name)
{
  g_assert_cmpint (renameat (s->fixture.graph.graph_fd, name, AT_FDCWD,
      s->outside), ==, 0);
}

static void
shape_unpark (ShapeFixture *s, const gchar *name)
{
  g_assert_cmpint (renameat (AT_FDCWD, s->outside, s->fixture.graph.graph_fd,
      name), ==, 0);
}

static void
shape_write (ShapeFixture *s, const gchar *name, const void *bytes,
    gsize length, mode_t mode)
{
  gint fd = openat (s->fixture.graph.graph_fd, name,
          O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
  g_assert_cmpint (fd, >=, 0);
  g_assert_true (write_exact (fd, bytes, length));
  g_assert_cmpint (fchmod (fd, mode), ==, 0);
  g_assert_cmpint (close (fd), ==, 0);
}

/* A name the namespace must not hold: refused, and accepted again once it
 * is gone. */
static void
assert_shape_refuses_name (ShapeFixture *s, const gchar *name)
{
  g_test_message ("unlisted name %s", name);
  shape_write (s, name, "x", 1, 0600);
  assert_shape (s, WYRELOG_E_POLICY);
  replacement_unlink (&s->fixture, name);
  assert_shape (s, WYRELOG_E_OK);
}

/* The namespace proof both entries share, run through s->entry. */
static void
shape_suite (ShapeFixture *s)
{
  ReplacementFixture *f = &s->fixture;
  assert_shape (s, WYRELOG_E_OK);
  assert_shape (s, WYRELOG_E_OK);

  /* Argument shape. */
  WylFactArtifactInventoryIdentity bad = f->staged;
  g_assert_cmpint (shape_open_with (s, NULL, &f->old_evidence,
      replacement_uuid, &f->old_main, &f->staged, f->logical_bytes), ==,
      WYRELOG_E_INVALID);
  g_assert_cmpint (shape_open_with (s, s->lease, NULL, replacement_uuid,
      &f->old_main, &f->staged, f->logical_bytes), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (shape_open_with (s, s->lease, &f->old_evidence,
      replacement_uuid, &f->old_main, &f->old_main, f->logical_bytes), ==,
      WYRELOG_E_INVALID);
  /* Only the graph entry takes a replacement: absent, the old operation's
   * own or non-canonical. */
  if (s->entry == SHAPE_ENTRY_GRAPH) {
    g_assert_cmpint (shape_open_with (s, s->lease, &f->old_evidence, NULL,
        &f->old_main, &f->staged, f->logical_bytes), ==, WYRELOG_E_INVALID);
    g_assert_cmpint (shape_open_with (s, s->lease, &f->old_evidence,
        operation_uuid, &f->old_main, &f->staged, f->logical_bytes), ==,
        WYRELOG_E_INVALID);
    g_assert_cmpint (shape_open_with (s, s->lease, &f->old_evidence,
        "01890f47-3c4b-4cc2-b8c4-dc0c0c07054a", &f->old_main, &f->staged,
        f->logical_bytes), ==, WYRELOG_E_INVALID);
  }
  /* No restore UUID, so no stage or rollback name to derive. */
  g_assert_cmpint (s->entry == SHAPE_ENTRY_UNRESERVED
      ? wyl_fact_graph_restore_darwin_unreserved_post_publish_shape_open
        (&f->resolver, &f->graph, s->lease, operation_uuid, &f->old_evidence,
      NULL, &f->old_main, &f->staged, f->logical_bytes)
      : wyl_fact_graph_restore_darwin_post_publish_shape_open (&f->resolver,
      &f->graph, s->lease, operation_uuid, &f->old_evidence, NULL,
      replacement_uuid, &f->old_main, &f->staged, f->logical_bytes), ==,
      WYRELOG_E_INVALID);
  bad.object = 0;
  g_assert_cmpint (shape_open_with (s, s->lease, &f->old_evidence,
      replacement_uuid, &f->old_main, &bad, f->logical_bytes), ==,
      WYRELOG_E_INVALID);

  /* At most the lock besides the two mains, one-link 0600 and owned. */
  shape_write (s, "facts.duckdb.lock", "", 0, 0600);
  assert_shape (s, WYRELOG_E_OK);
  g_assert_cmpint (fchmodat (f->graph.graph_fd, "facts.duckdb.lock", 0644,
      AT_SYMLINK_NOFOLLOW), ==, 0);
  assert_shape (s, WYRELOG_E_POLICY);
  g_assert_cmpint (fchmodat (f->graph.graph_fd, "facts.duckdb.lock", 0600,
      AT_SYMLINK_NOFOLLOW), ==, 0);
  assert_shape (s, WYRELOG_E_OK);
  /* A second link to the lock outside the directory: only the inventory
   * sees that one. */
  g_assert_cmpint (linkat (f->graph.graph_fd, "facts.duckdb.lock", AT_FDCWD,
      s->outside, 0), ==, 0);
  assert_shape (s, WYRELOG_E_POLICY);
  g_assert_cmpint (g_unlink (s->outside), ==, 0);
  assert_shape (s, WYRELOG_E_OK);
  replacement_unlink (f, "facts.duckdb.lock");
  g_assert_cmpint (linkat (f->graph.graph_fd, "facts.duckdb",
      f->graph.graph_fd, "facts.duckdb.lock", 0), ==, 0);
  assert_shape (s, WYRELOG_E_POLICY);
  replacement_unlink (f, "facts.duckdb.lock");
  assert_shape (s, WYRELOG_E_OK);

  /* Every other name: a sidecar, the restore stage and both provisioning
   * legacy names. */
  g_autofree gchar *stage = g_strdup_printf ("restore-%s.duckdb",
          witness_restore_uuid);
  g_autofree gchar *old_legacy = g_strdup_printf ("provision-%s.sqlite",
          operation_uuid);
  assert_shape_refuses_name (s, "facts.duckdb.wal");
  assert_shape_refuses_name (s, stage);
  assert_shape_refuses_name (s, f->legacy);
  assert_shape_refuses_name (s, old_legacy);

  /* The new main: absent, or a same-bytes object on a new inode. */
  shape_park (s, "facts.duckdb");
  assert_shape (s, WYRELOG_E_POLICY);
  (void) replacement_write_file (f, "facts.duckdb");
  assert_shape (s, WYRELOG_E_POLICY);
  replacement_unlink (f, "facts.duckdb");
  shape_unpark (s, "facts.duckdb");
  assert_shape (s, WYRELOG_E_OK);

  /* The old main: a same-bytes object at the rollback name, or absent.
   * The witness reports the absence as such; the commit authority maps it
   * to a refusal. */
  shape_park (s, f->rollback);
  shape_write (s, f->rollback, "provisioned", 11, 0600);
  assert_shape (s, WYRELOG_E_POLICY);
  replacement_unlink (f, f->rollback);
  assert_shape (s, WYRELOG_E_NOT_FOUND);
  shape_unpark (s, f->rollback);
  assert_shape (s, WYRELOG_E_OK);

  /* Pins: old evidence naming another volume, the new main's device and
   * its logical size. */
  WylFactGraphDarwinOperationEvidence flipped = f->old_evidence;
  flipped.bytes[24] ^= 0xffu;
  g_assert_cmpint (shape_open_with (s, s->lease, &flipped, replacement_uuid,
      &f->old_main, &f->staged, f->logical_bytes), ==, WYRELOG_E_POLICY);
  WylFactArtifactInventoryIdentity shifted = f->staged;
  shifted.domain ^= 1;
  g_assert_cmpint (shape_open_with (s, s->lease, &f->old_evidence,
      replacement_uuid, &f->old_main, &shifted, f->logical_bytes), ==,
      WYRELOG_E_POLICY);
  g_assert_cmpint (shape_open_with (s, s->lease, &f->old_evidence,
      replacement_uuid, &f->old_main, &f->staged, f->logical_bytes + 1), ==,
      WYRELOG_E_POLICY);
  assert_shape (s, WYRELOG_E_OK);

  /* Read-only throughout: the mains kept their objects and bytes. */
  struct stat status;
  g_assert_cmpint (fstatat (f->graph.graph_fd, "facts.duckdb", &status,
      AT_SYMLINK_NOFOLLOW), ==, 0);
  g_assert_cmpuint ((guint64) status.st_ino, ==, f->staged.object);
  g_assert_cmpint (fstatat (f->graph.graph_fd, f->rollback, &status,
      AT_SYMLINK_NOFOLLOW), ==, 0);
  g_assert_cmpuint ((guint64) status.st_ino, ==, f->old_main.object);
  WylFactGraphDarwinOperationEvidence evidence = { 0 };
  g_assert_cmpint (replacement_capture (f, &f->staged, f->logical_bytes,
      f->checksum, &evidence), ==, WYRELOG_E_OK);
}

static void
test_restore_darwin_post_publish_shape (void)
{
  ShapeFixture s;
  shape_fixture_init (&s);
  shape_suite (&s);
  shape_fixture_clear (&s);
}

/* The RETAINED_ROLLBACK witness on its own, as the shape opens it, to tell
 * which of the shape's two proofs refuses a name. */
static wyrelog_error_t
shape_witness_open (ShapeFixture *s)
{
  ReplacementFixture *f = &s->fixture;
  WylFactGraphProvisionedRestoreWitness *witness = NULL;
  wyrelog_error_t rc =
      wyl_fact_graph_provisioned_restore_witness_open_with_evidence
        (&f->graph, operation_uuid, &f->old_evidence, witness_restore_uuid,
          &f->old_main, WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK,
          &witness);
  if (witness != NULL)
    wyl_fact_graph_provisioned_restore_witness_free (witness);
  return rc;
}

/* The witness and the published shape both refuse provisioning entries. */
static void
assert_shape_refuses_legacy (ShapeFixture *s, const gchar *name)
{
  g_test_message ("legacy name %s", name);
  shape_write (s, name, "x", 1, 0600);
  g_assert_cmpint (shape_witness_open (s), ==, WYRELOG_E_POLICY);
  assert_shape (s, WYRELOG_E_POLICY);
  replacement_unlink (&s->fixture, name);
  g_assert_cmpint (shape_witness_open (s), ==, WYRELOG_E_OK);
  assert_shape (s, WYRELOG_E_OK);
}

/* The tenant form (#1303 U6-4a): the same namespace proof before any
 * replacement is reserved, so every provision-*.sqlite name is foreign. */
static void
test_restore_darwin_unreserved_post_publish_shape (void)
{
  ShapeFixture s;
  shape_fixture_init (&s);
  s.entry = SHAPE_ENTRY_UNRESERVED;
  ReplacementFixture *f = &s.fixture;
  shape_suite (&s);

  /* The witness refuses the old, foreign and would-be replacement names. */
  g_autofree gchar *old_legacy = g_strdup_printf ("provision-%s.sqlite",
          operation_uuid);
  /* A canonical UUID no fixture provisions or reserves. */
  static const gchar foreign[] =
      "provision-01890f47-3c4b-7cc2-b8c4-dc0c0c07054e.sqlite";
  assert_shape_refuses_legacy (&s, old_legacy);
  assert_shape_refuses_legacy (&s, foreign);
  assert_shape_refuses_legacy (&s, f->legacy);

  /* The old provisioning UUID still derives the witness's legacy name:
   * absent or non-canonical is INVALID.  That every INVALID precedes the
   * first filesystem access is the guard's ordering rule
   * (E_DARWIN_UNRESERVED_SHAPE in tests/test-darwin-restore-bind-wiring.py),
   * not something these calls can observe. */
  static const gchar *bad_old[] = {
    NULL, "01890F47-3C4B-7CC2-B8C4-DC0C0C070544", "not-a-uuid",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (bad_old); i++)
    g_assert_cmpint
      (wyl_fact_graph_restore_darwin_unreserved_post_publish_shape_open
          (&f->resolver, &f->graph, s.lease, bad_old[i], &f->old_evidence,
        witness_restore_uuid, &f->old_main, &f->staged, f->logical_bytes),
        ==, WYRELOG_E_INVALID);
  assert_shape (&s, WYRELOG_E_OK);
  shape_fixture_clear (&s);
}

/* ------------------------------------------------------------------ */
/* Darwin selected cleanup (#1303 U5-9)                               */
/* ------------------------------------------------------------------ */

#define CLEANUP_TERMINAL_POINT "darwin-selected-cleanup-terminal"
#define CLEANUP_BEFORE_UNLINK "restore-selected-darwin-before-rollback-unlink"
#define CLEANUP_PROVED "restore-selected-darwin-rollback-proved"
#define CLEANUP_AFTER_UNLINK "restore-selected-darwin-after-rollback-unlink"
#define CLEANUP_AFTER_SYNC "restore-selected-darwin-after-final-dir-sync"

typedef enum
{
  CLEANUP_NONE,
  CLEANUP_FAIL,
  CLEANUP_SUBSTITUTE_ROLLBACK,
  CLEANUP_LINK_ROLLBACK,
  CLEANUP_LINK_ROLLBACK_INSIDE,
  CLEANUP_REMOVE_ROLLBACK,
  CLEANUP_RESTORE_ROLLBACK,
  CLEANUP_STRAY,
} CleanupAction;

/* Records the restore-selected-darwin-* points of one call, in order, and
 * performs one action at act_at. */
typedef struct
{
  ShapeFixture *shape;
  GPtrArray *seen;
  const gchar *act_at;
  CleanupAction action;
  guint hits;
} CleanupProbe;

static wyrelog_error_t
cleanup_checkpoint (const gchar *point, gpointer user_data)
{
  CleanupProbe *probe = user_data;
  ShapeFixture *s = probe->shape;
  if (g_str_has_prefix (point, "restore-selected-darwin-"))
    g_ptr_array_add (probe->seen, g_strdup (point));
  if (g_strcmp0 (point, probe->act_at) != 0 || probe->hits++ > 0)
    return WYRELOG_E_OK;
  if (probe->action == CLEANUP_FAIL)
    return WYRELOG_E_IO;
  if (probe->action == CLEANUP_SUBSTITUTE_ROLLBACK) {
    /* The original leaves the graph directory; a one-link 0600 object of
     * the same bytes takes its name. */
    shape_park (s, s->fixture.rollback);
    shape_write (s, s->fixture.rollback, "provisioned", 11, 0600);
  } else if (probe->action == CLEANUP_LINK_ROLLBACK) {
    g_assert_cmpint (linkat (s->fixture.graph.graph_fd, s->fixture.rollback,
        AT_FDCWD, s->outside, 0), ==, 0);
  } else if (probe->action == CLEANUP_LINK_ROLLBACK_INSIDE) {
    g_assert_cmpint (linkat (s->fixture.graph.graph_fd, s->fixture.rollback,
        s->fixture.graph.graph_fd, "rollback-link", 0), ==, 0);
  } else if (probe->action == CLEANUP_REMOVE_ROLLBACK) {
    shape_park (s, s->fixture.rollback);
  } else if (probe->action == CLEANUP_RESTORE_ROLLBACK) {
    shape_unpark (s, s->fixture.rollback);
  } else if (probe->action == CLEANUP_STRAY) {
    shape_write (s, "facts.duckdb.wal", "x", 1, 0600);
  }
  return WYRELOG_E_OK;
}

static void
cleanup_probe_start (CleanupProbe *probe, ShapeFixture *s,
    const gchar *act_at, CleanupAction action)
{
  if (probe->seen == NULL)
    probe->seen = g_ptr_array_new_with_free_func (g_free);
  g_ptr_array_set_size (probe->seen, 0);
  probe->shape = s;
  probe->act_at = act_at;
  probe->action = action;
  probe->hits = 0;
  s->fixture.graph.checkpoint = cleanup_checkpoint;
  s->fixture.graph.checkpoint_data = probe;
}

static void
cleanup_probe_stop (CleanupProbe *probe, ShapeFixture *s)
{
  s->fixture.graph.checkpoint = replacement_checkpoint;
  s->fixture.graph.checkpoint_data = &s->fixture;
  g_clear_pointer (&probe->seen, g_ptr_array_unref);
}

/* The exact ordered point list, NULL-terminated. */
static void
assert_cleanup_points (const CleanupProbe *probe,
    const gchar *const *expected)
{
  guint count = 0;
  while (expected[count] != NULL)
    count++;
  for (guint i = 0; i < probe->seen->len; i++)
    g_test_message ("cleanup point %u: %s", i,
        (const gchar *) g_ptr_array_index (probe->seen, i));
  g_assert_cmpuint (probe->seen->len, ==, count);
  for (guint i = 0; i < count; i++)
    g_assert_cmpstr (g_ptr_array_index (probe->seen, i), ==, expected[i]);
}

static wyrelog_error_t
cleanup_shape_with (ShapeFixture *s,
    const WylFactGraphDarwinOperationEvidence *old_evidence,
    const WylFactArtifactInventoryIdentity *old_main,
    const WylFactArtifactInventoryIdentity *staged, guint64 logical_bytes,
    WylFactGraphRestoreSelectedCleanupShape *out_shape)
{
  ReplacementFixture *f = &s->fixture;
  return wyl_fact_graph_restore_darwin_selected_cleanup_shape_open
           (&f->resolver, &f->graph, s->lease, operation_uuid, old_evidence,
             witness_restore_uuid, replacement_uuid, old_main, staged,
             logical_bytes, out_shape);
}

/* The expected code and shape, with no descriptor left behind. */
static void
assert_cleanup_shape (ShapeFixture *s, wyrelog_error_t expected,
    WylFactGraphRestoreSelectedCleanupShape expected_shape)
{
  ReplacementFixture *f = &s->fixture;
  WylFactGraphRestoreSelectedCleanupShape shape =
      WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_PARTIAL;
  guint fds = open_fd_count ();
  g_assert_cmpint (cleanup_shape_with (s, &f->old_evidence, &f->old_main,
      &f->staged, f->logical_bytes, &shape), ==, expected);
  g_assert_cmpuint (open_fd_count (), ==, fds);
  g_assert_cmpint (shape, ==, expected == WYRELOG_E_OK ? expected_shape
      : WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID);
}

static wyrelog_error_t
cleanup_execute_with (ShapeFixture *s,
    const WylFactGraphDarwinOperationEvidence *old_evidence,
    const WylFactArtifactInventoryIdentity *old_main,
    const WylFactArtifactInventoryIdentity *staged)
{
  ReplacementFixture *f = &s->fixture;
  guint fds = open_fd_count ();
  wyrelog_error_t rc = wyl_fact_graph_restore_darwin_selected_cleanup_execute
        (&f->resolver, &f->graph, s->lease, operation_uuid, old_evidence,
          witness_restore_uuid, replacement_uuid, old_main, staged,
          f->logical_bytes);
  g_assert_cmpuint (open_fd_count (), ==, fds);
  return rc;
}

static wyrelog_error_t
cleanup_execute (ShapeFixture *s)
{
  ReplacementFixture *f = &s->fixture;
  return cleanup_execute_with (s, &f->old_evidence, &f->old_main, &f->staged);
}

/* The object at a path outside the graph directory: identity and links. */
static void
assert_outside_object (const gchar *path,
    const WylFactArtifactInventoryIdentity *identity, nlink_t links)
{
  struct stat status;
  g_assert_cmpint (lstat (path, &status), ==, 0);
  g_assert_cmpuint ((guint64) status.st_dev, ==, identity->domain);
  g_assert_cmpuint ((guint64) status.st_ino, ==, identity->object);
  g_assert_cmpuint (status.st_nlink, ==, links);
}

static gboolean
graph_name_exists (ShapeFixture *s, const gchar *name)
{
  struct stat status;
  return fstatat (s->fixture.graph.graph_fd, name, &status,
             AT_SYMLINK_NOFOLLOW) == 0;
}

static void
test_restore_darwin_selected_cleanup_shape (void)
{
  const WylFactGraphRestoreSelectedCleanupShape dual =
      WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL;
  const WylFactGraphRestoreSelectedCleanupShape terminal =
      WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL;
  ShapeFixture s;
  shape_fixture_init (&s);
  ReplacementFixture *f = &s.fixture;
  assert_cleanup_shape (&s, WYRELOG_E_OK, dual);
  assert_cleanup_shape (&s, WYRELOG_E_OK, dual);

  /* Argument shape. */
  WylFactGraphRestoreSelectedCleanupShape shape =
      WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL;
  g_assert_cmpint (cleanup_shape_with (&s, &f->old_evidence, &f->old_main,
      &f->staged, f->logical_bytes, NULL), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (cleanup_shape_with (&s, NULL, &f->old_main, &f->staged,
      f->logical_bytes, &shape), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (shape, ==, WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID);
  g_assert_cmpint (cleanup_shape_with (&s, &f->old_evidence, &f->old_main,
      &f->old_main, f->logical_bytes, &shape), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_fact_graph_restore_darwin_selected_cleanup_shape_open
        (&f->resolver, &f->graph, NULL, operation_uuid, &f->old_evidence,
      witness_restore_uuid, replacement_uuid, &f->old_main, &f->staged,
      f->logical_bytes, &shape), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_fact_graph_restore_darwin_selected_cleanup_shape_open
        (&f->resolver, &f->graph, s.lease, operation_uuid, &f->old_evidence,
      witness_restore_uuid, operation_uuid, &f->old_main, &f->staged,
      f->logical_bytes, &shape), ==, WYRELOG_E_INVALID);

  /* DUAL refuses what the post-publication proof refuses: an unlisted
   * name, a provisioning legacy name, the stage, a substituted rollback
   * object, evidence naming another volume and a changed device. */
  g_autofree gchar *stage = g_strdup_printf ("restore-%s.duckdb",
          witness_restore_uuid);
  g_autofree gchar *old_legacy = g_strdup_printf ("provision-%s.sqlite",
          operation_uuid);
  const gchar *const unlisted[] = {
    "facts.duckdb.wal", stage, f->legacy, old_legacy,
  };
  for (guint i = 0; i < G_N_ELEMENTS (unlisted); i++) {
    g_test_message ("dual: unlisted name %s", unlisted[i]);
    shape_write (&s, unlisted[i], "x", 1, 0600);
    assert_cleanup_shape (&s, WYRELOG_E_POLICY, dual);
    replacement_unlink (f, unlisted[i]);
  }
  assert_cleanup_shape (&s, WYRELOG_E_OK, dual);
  shape_park (&s, f->rollback);
  shape_write (&s, f->rollback, "provisioned", 11, 0600);
  assert_cleanup_shape (&s, WYRELOG_E_POLICY, dual);
  replacement_unlink (f, f->rollback);
  shape_unpark (&s, f->rollback);
  WylFactGraphDarwinOperationEvidence flipped = f->old_evidence;
  flipped.bytes[24] ^= 0xffu;
  g_assert_cmpint (cleanup_shape_with (&s, &flipped, &f->old_main,
      &f->staged, f->logical_bytes, &shape), ==, WYRELOG_E_POLICY);
  WylFactArtifactInventoryIdentity shifted_old = f->old_main;
  shifted_old.domain ^= 1;
  g_assert_cmpint (cleanup_shape_with (&s, &f->old_evidence, &shifted_old,
      &f->staged, f->logical_bytes, &shape), ==, WYRELOG_E_POLICY);
  WylFactArtifactInventoryIdentity shifted_new = f->staged;
  shifted_new.domain ^= 1;
  g_assert_cmpint (cleanup_shape_with (&s, &f->old_evidence, &f->old_main,
      &shifted_new, f->logical_bytes, &shape), ==, WYRELOG_E_POLICY);
  assert_cleanup_shape (&s, WYRELOG_E_OK, dual);

  /* TERMINAL: the rollback name gone, the new main and at most a lock. */
  shape_park (&s, f->rollback);
  assert_cleanup_shape (&s, WYRELOG_E_OK, terminal);
  shape_write (&s, "facts.duckdb.lock", "", 0, 0600);
  assert_cleanup_shape (&s, WYRELOG_E_OK, terminal);
  replacement_unlink (f, "facts.duckdb.lock");
  for (guint i = 0; i < G_N_ELEMENTS (unlisted); i++) {
    g_test_message ("terminal: unlisted name %s", unlisted[i]);
    shape_write (&s, unlisted[i], "x", 1, 0600);
    assert_cleanup_shape (&s, WYRELOG_E_POLICY, terminal);
    replacement_unlink (f, unlisted[i]);
  }
  assert_cleanup_shape (&s, WYRELOG_E_OK, terminal);

  /* The old main renamed onto the lock name is a one-link 0600 file the
   * inventory would otherwise admit there. */
  shape_unpark (&s, "facts.duckdb.lock");
  assert_cleanup_shape (&s, WYRELOG_E_POLICY, terminal);
  shape_park (&s, "facts.duckdb.lock");
  assert_cleanup_shape (&s, WYRELOG_E_OK, terminal);

  /* The new main pinned by device, inode and size. */
  g_assert_cmpint (cleanup_shape_with (&s, &f->old_evidence, &f->old_main,
      &shifted_new, f->logical_bytes, &shape), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (shape, ==, WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID);
  g_assert_cmpint (cleanup_shape_with (&s, &f->old_evidence, &f->old_main,
      &f->staged, f->logical_bytes + 1, &shape), ==, WYRELOG_E_POLICY);
  g_autofree gchar *parked_new = g_build_filename (f->root, "parked-new",
          NULL);
  g_assert_cmpint (renameat (f->graph.graph_fd, "facts.duckdb", AT_FDCWD,
      parked_new), ==, 0);
  assert_cleanup_shape (&s, WYRELOG_E_POLICY, terminal);
  (void) replacement_write_file (f, "facts.duckdb");
  assert_cleanup_shape (&s, WYRELOG_E_POLICY, terminal);
  replacement_unlink (f, "facts.duckdb");
  g_assert_cmpint (renameat (AT_FDCWD, parked_new, f->graph.graph_fd,
      "facts.duckdb"), ==, 0);
  assert_cleanup_shape (&s, WYRELOG_E_OK, terminal);

  /* A rollback name that appears once TERMINAL is classified is refused
   * by the TERMINAL inventory itself. */
  CleanupProbe probe = { 0 };
  cleanup_probe_start (&probe, &s, CLEANUP_TERMINAL_POINT,
      CLEANUP_RESTORE_ROLLBACK);
  assert_cleanup_shape (&s, WYRELOG_E_POLICY, terminal);
  g_assert_cmpuint (probe.hits, ==, 1);
  cleanup_probe_stop (&probe, &s);
  assert_cleanup_shape (&s, WYRELOG_E_OK, dual);

  /* Read-only throughout. */
  struct stat status;
  g_assert_cmpint (fstatat (f->graph.graph_fd, "facts.duckdb", &status,
      AT_SYMLINK_NOFOLLOW), ==, 0);
  g_assert_cmpuint ((guint64) status.st_ino, ==, f->staged.object);
  g_assert_cmpint (fstatat (f->graph.graph_fd, f->rollback, &status,
      AT_SYMLINK_NOFOLLOW), ==, 0);
  g_assert_cmpuint ((guint64) status.st_ino, ==, f->old_main.object);
  shape_fixture_clear (&s);
}

static void
test_restore_darwin_selected_cleanup_execute (void)
{
  const gchar *const dual_points[] = {
    CLEANUP_BEFORE_UNLINK, CLEANUP_PROVED, CLEANUP_AFTER_UNLINK,
    CLEANUP_AFTER_SYNC, NULL,
  };
  const gchar *const terminal_points[] = { CLEANUP_AFTER_SYNC, NULL };
  const gchar *const none[] = { NULL };
  const WylFactGraphRestoreSelectedCleanupShape terminal =
      WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL;
  CleanupProbe probe = { 0 };

  /* DUAL to TERMINAL, then idempotent on TERMINAL; the new main keeps the
   * evidence captured before the cleanup. */
  {
    ShapeFixture s;
    shape_fixture_init (&s);
    ReplacementFixture *f = &s.fixture;
    WylFactGraphDarwinOperationEvidence stored = { 0 };
    g_assert_cmpint (replacement_capture (f, &f->staged, f->logical_bytes,
        f->checksum, &stored), ==, WYRELOG_E_OK);
    cleanup_probe_start (&probe, &s, NULL, CLEANUP_NONE);
    g_assert_cmpint (cleanup_execute (&s), ==, WYRELOG_E_OK);
    assert_cleanup_points (&probe, dual_points);
    g_assert_false (graph_name_exists (&s, f->rollback));
    cleanup_probe_start (&probe, &s, NULL, CLEANUP_NONE);
    g_assert_cmpint (cleanup_execute (&s), ==, WYRELOG_E_OK);
    assert_cleanup_points (&probe, terminal_points);
    cleanup_probe_stop (&probe, &s);
    assert_cleanup_shape (&s, WYRELOG_E_OK, terminal);
    /* TERMINAL with the new main's device changed. */
    WylFactArtifactInventoryIdentity shifted_new = f->staged;
    shifted_new.domain ^= 1;
    g_assert_cmpint (cleanup_execute_with (&s, &f->old_evidence,
        &f->old_main, &shifted_new), ==, WYRELOG_E_POLICY);
    WylFactGraphDarwinOperationEvidence evidence = { 0 };
    g_assert_cmpint (replacement_capture (f, &f->staged, f->logical_bytes,
        f->checksum, &evidence), ==, WYRELOG_E_OK);
    g_assert_true (wyl_fact_graph_darwin_evidence_equal (&evidence, &stored));
    shape_fixture_clear (&s);
  }

  /* Pins that refuse before anything is unlinked: either main's device,
   * and rebuilt evidence naming another volume. */
  {
    ShapeFixture s;
    shape_fixture_init (&s);
    ReplacementFixture *f = &s.fixture;
    WylFactArtifactInventoryIdentity shifted_old = f->old_main;
    shifted_old.domain ^= 1;
    WylFactArtifactInventoryIdentity shifted_new = f->staged;
    shifted_new.domain ^= 1;
    WylFactGraphDarwinOperationEvidence flipped = f->old_evidence;
    flipped.bytes[24] ^= 0xffu;
    cleanup_probe_start (&probe, &s, NULL, CLEANUP_NONE);
    g_assert_cmpint (cleanup_execute_with (&s, &f->old_evidence,
        &shifted_old, &f->staged), ==, WYRELOG_E_POLICY);
    g_assert_cmpint (cleanup_execute_with (&s, &f->old_evidence,
        &f->old_main, &shifted_new), ==, WYRELOG_E_POLICY);
    g_assert_cmpint (cleanup_execute_with (&s, &flipped, &f->old_main,
        &f->staged), ==, WYRELOG_E_POLICY);
    assert_cleanup_points (&probe, none);
    cleanup_probe_stop (&probe, &s);
    assert_cleanup_shape (&s, WYRELOG_E_OK,
        WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL);
    shape_fixture_clear (&s);
  }

  /* A substitute put at the rollback name before the held revalidation is
   * refused there, and nothing is unlinked. */
  {
    ShapeFixture s;
    shape_fixture_init (&s);
    ReplacementFixture *f = &s.fixture;
    cleanup_probe_start (&probe, &s, CLEANUP_BEFORE_UNLINK,
        CLEANUP_SUBSTITUTE_ROLLBACK);
    g_assert_cmpint (cleanup_execute (&s), ==, WYRELOG_E_POLICY);
    const gchar *const before[] = { CLEANUP_BEFORE_UNLINK, NULL };
    assert_cleanup_points (&probe, before);
    cleanup_probe_stop (&probe, &s);
    g_assert_true (graph_name_exists (&s, f->rollback));
    assert_outside_object (s.outside, &f->old_main, 1);
    replacement_unlink (f, f->rollback);
    shape_unpark (&s, f->rollback);
    g_assert_cmpint (cleanup_execute (&s), ==, WYRELOG_E_OK);
    shape_fixture_clear (&s);
  }

  /* A substitute swapped in after the last revalidation is what unlinkat
   * removes; the held object keeps its link outside the directory, so the
   * step refuses.  The namespace is TERMINAL and the next call proves it
   * and succeeds: the evidence-proved object has no name in the graph
   * directory. */
  {
    ShapeFixture s;
    shape_fixture_init (&s);
    ReplacementFixture *f = &s.fixture;
    cleanup_probe_start (&probe, &s, CLEANUP_PROVED,
        CLEANUP_SUBSTITUTE_ROLLBACK);
    g_assert_cmpint (cleanup_execute (&s), ==, WYRELOG_E_POLICY);
    const gchar *const proved[] = {
      CLEANUP_BEFORE_UNLINK, CLEANUP_PROVED, NULL,
    };
    assert_cleanup_points (&probe, proved);
    g_assert_false (graph_name_exists (&s, f->rollback));
    assert_outside_object (s.outside, &f->old_main, 1);
    cleanup_probe_start (&probe, &s, NULL, CLEANUP_NONE);
    g_assert_cmpint (cleanup_execute (&s), ==, WYRELOG_E_OK);
    assert_cleanup_points (&probe, terminal_points);
    cleanup_probe_stop (&probe, &s);
    assert_outside_object (s.outside, &f->old_main, 1);
    shape_fixture_clear (&s);
  }

  /* A second link made after the last revalidation: unlinkat removes the
   * evidence-proved object's rollback name, but the object keeps a link,
   * so the step refuses; the retry finds TERMINAL and succeeds, and the
   * object outside the directory is left alone. */
  {
    ShapeFixture s;
    shape_fixture_init (&s);
    ReplacementFixture *f = &s.fixture;
    cleanup_probe_start (&probe, &s, CLEANUP_PROVED, CLEANUP_LINK_ROLLBACK);
    g_assert_cmpint (cleanup_execute (&s), ==, WYRELOG_E_POLICY);
    g_assert_false (graph_name_exists (&s, f->rollback));
    assert_outside_object (s.outside, &f->old_main, 1);
    cleanup_probe_start (&probe, &s, NULL, CLEANUP_NONE);
    g_assert_cmpint (cleanup_execute (&s), ==, WYRELOG_E_OK);
    assert_cleanup_points (&probe, terminal_points);
    cleanup_probe_stop (&probe, &s);
    assert_outside_object (s.outside, &f->old_main, 1);
    shape_fixture_clear (&s);
  }

  /* The rollback name removed after the last revalidation: unlinkat finds
   * no name, which the locator reports as NOT_FOUND.  The namespace is
   * TERMINAL and the retry succeeds on that proof alone, with the old main
   * alive outside the graph directory. */
  {
    ShapeFixture s;
    shape_fixture_init (&s);
    ReplacementFixture *f = &s.fixture;
    cleanup_probe_start (&probe, &s, CLEANUP_PROVED, CLEANUP_REMOVE_ROLLBACK);
    g_assert_cmpint (cleanup_execute (&s), ==, WYRELOG_E_NOT_FOUND);
    const gchar *const proved[] = {
      CLEANUP_BEFORE_UNLINK, CLEANUP_PROVED, NULL,
    };
    assert_cleanup_points (&probe, proved);
    g_assert_false (graph_name_exists (&s, f->rollback));
    assert_outside_object (s.outside, &f->old_main, 1);
    cleanup_probe_stop (&probe, &s);
    assert_cleanup_shape (&s, WYRELOG_E_OK, terminal);
    cleanup_probe_start (&probe, &s, NULL, CLEANUP_NONE);
    g_assert_cmpint (cleanup_execute (&s), ==, WYRELOG_E_OK);
    assert_cleanup_points (&probe, terminal_points);
    cleanup_probe_stop (&probe, &s);
    assert_outside_object (s.outside, &f->old_main, 1);
    shape_fixture_clear (&s);
  }

  /* A second link inside the graph directory after the last revalidation:
   * the unlink leaves the held object that link, so the step refuses, and
   * the retry's TERMINAL proof refuses the unlisted name, an operator wedge
   * until the name is gone. */
  {
    ShapeFixture s;
    shape_fixture_init (&s);
    ReplacementFixture *f = &s.fixture;
    cleanup_probe_start (&probe, &s, CLEANUP_PROVED,
        CLEANUP_LINK_ROLLBACK_INSIDE);
    g_assert_cmpint (cleanup_execute (&s), ==, WYRELOG_E_POLICY);
    const gchar *const proved[] = {
      CLEANUP_BEFORE_UNLINK, CLEANUP_PROVED, NULL,
    };
    assert_cleanup_points (&probe, proved);
    g_assert_false (graph_name_exists (&s, f->rollback));
    struct stat status;
    g_assert_cmpint (fstatat (f->graph.graph_fd, "rollback-link", &status,
        AT_SYMLINK_NOFOLLOW), ==, 0);
    g_assert_cmpuint ((guint64) status.st_ino, ==, f->old_main.object);
    g_assert_cmpuint (status.st_nlink, ==, 1);
    cleanup_probe_stop (&probe, &s);
    assert_cleanup_shape (&s, WYRELOG_E_POLICY,
        WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID);
    cleanup_probe_start (&probe, &s, NULL, CLEANUP_NONE);
    g_assert_cmpint (cleanup_execute (&s), ==, WYRELOG_E_POLICY);
    assert_cleanup_points (&probe, none);
    g_assert_true (graph_name_exists (&s, "rollback-link"));
    replacement_unlink (f, "rollback-link");
    cleanup_probe_start (&probe, &s, NULL, CLEANUP_NONE);
    g_assert_cmpint (cleanup_execute (&s), ==, WYRELOG_E_OK);
    assert_cleanup_points (&probe, terminal_points);
    cleanup_probe_stop (&probe, &s);
    shape_fixture_clear (&s);
  }

  /* A stray name after the unlink: the final TERMINAL proof refuses, and
   * the next call succeeds once it is gone.  A seam failure passes
   * through. */
  {
    ShapeFixture s;
    shape_fixture_init (&s);
    ReplacementFixture *f = &s.fixture;
    cleanup_probe_start (&probe, &s, CLEANUP_AFTER_UNLINK, CLEANUP_STRAY);
    g_assert_cmpint (cleanup_execute (&s), ==, WYRELOG_E_POLICY);
    assert_cleanup_points (&probe, dual_points);
    g_assert_false (graph_name_exists (&s, f->rollback));
    replacement_unlink (f, "facts.duckdb.wal");
    cleanup_probe_start (&probe, &s, CLEANUP_AFTER_SYNC, CLEANUP_FAIL);
    g_assert_cmpint (cleanup_execute (&s), ==, WYRELOG_E_IO);
    cleanup_probe_start (&probe, &s, NULL, CLEANUP_NONE);
    g_assert_cmpint (cleanup_execute (&s), ==, WYRELOG_E_OK);
    assert_cleanup_points (&probe, terminal_points);
    cleanup_probe_stop (&probe, &s);
    shape_fixture_clear (&s);
  }
}

/* The live graph after promotion (#1303 U6-11): TERMINAL with the main
 * proved by the replacement evidence through the held directory, at any
 * size and whatever device the journal recorded for the old main. */
#define PUBLISHED_TERMINAL_POINT "darwin-published-terminal"

typedef struct
{
  ShapeFixture shape;
  WylFactGraphDarwinOperationEvidence evidence;
  gchar *outside;
  guint hits;
  gboolean substitute;
} PublishedFixture;

/* TERMINAL: the replacement evidence captured on the published main, then
 * the rollback name parked outside the graph directory. */
static void
published_fixture_init (PublishedFixture *p)
{
  shape_fixture_init (&p->shape);
  ReplacementFixture *f = &p->shape.fixture;
  g_assert_cmpint (replacement_capture (f, &f->staged, f->logical_bytes,
      f->checksum, &p->evidence), ==, WYRELOG_E_OK);
  shape_park (&p->shape, f->rollback);
  p->outside = g_build_filename (f->root, "published-outside", NULL);
  p->hits = 0;
  p->substitute = FALSE;
}

static void
published_fixture_clear (PublishedFixture *p)
{
  g_clear_pointer (&p->outside, g_free);
  shape_fixture_clear (&p->shape);
}

static wyrelog_error_t
published_prove_with (PublishedFixture *p, WylFactRootWriterLease *lease,
    const gchar *replacement,
    const WylFactGraphDarwinOperationEvidence *evidence,
    const WylFactArtifactInventoryIdentity *old_main)
{
  ReplacementFixture *f = &p->shape.fixture;
  g_ptr_array_set_size (f->seen, 0);
  guint fds = open_fd_count ();
  wyrelog_error_t rc = wyl_fact_graph_restore_darwin_published_terminal_prove
        (&f->resolver, &f->graph, lease, replacement, evidence, old_main);
  g_assert_cmpuint (open_fd_count (), ==, fds);
  return rc;
}

/* The expected code, with no descriptor left behind. */
static void
assert_published (PublishedFixture *p, wyrelog_error_t expected)
{
  ReplacementFixture *f = &p->shape.fixture;
  g_assert_cmpint (published_prove_with (p, p->shape.lease, replacement_uuid,
      &p->evidence, &f->old_main), ==, expected);
}

/* A name the live namespace must not hold: refused, and accepted again once
 * it is gone. */
static void
assert_published_refuses_name (PublishedFixture *p, const gchar *name)
{
  g_test_message ("published: unlisted name %s", name);
  shape_write (&p->shape, name, "x", 1, 0600);
  assert_published (p, WYRELOG_E_POLICY);
  replacement_unlink (&p->shape.fixture, name);
  assert_published (p, WYRELOG_E_OK);
}

static void
test_published_terminal_ok (void)
{
  PublishedFixture p;
  published_fixture_init (&p);
  ReplacementFixture *f = &p.shape.fixture;
  assert_published (&p, WYRELOG_E_OK);
  g_assert_cmpuint (replacement_seen (f, PUBLISHED_TERMINAL_POINT), ==, 1);
  assert_published (&p, WYRELOG_E_OK);
  /* At most the lock beside the main. */
  shape_write (&p.shape, "facts.duckdb.lock", "", 0, 0600);
  assert_published (&p, WYRELOG_E_OK);
  /* A seam failure passes through. */
  f->act_at = PUBLISHED_TERMINAL_POINT;
  f->action = REPLACEMENT_FAIL;
  assert_published (&p, WYRELOG_E_IO);
  assert_published (&p, WYRELOG_E_OK);
  /* Read-only: the main kept its object and bytes. */
  struct stat status;
  g_assert_cmpint (fstatat (f->graph.graph_fd, "facts.duckdb", &status,
      AT_SYMLINK_NOFOLLOW), ==, 0);
  g_assert_cmpuint ((guint64) status.st_ino, ==, f->staged.object);
  g_assert_cmpuint ((guint64) status.st_size, ==, f->logical_bytes);
  /* The graph directory swapped at the point: the held descriptor's own
   * namespace is unchanged, so only the final authority sees it. */
  f->act_at = PUBLISHED_TERMINAL_POINT;
  f->action = REPLACEMENT_SWAP_GRAPH;
  f->hits = 0;
  assert_published (&p, WYRELOG_E_POLICY);
  g_assert_cmpuint (f->hits, ==, 1);
  published_fixture_clear (&p);
}

/* A live graph grows: bytes appended to the same object are accepted. */
static void
test_published_terminal_grown (void)
{
  PublishedFixture p;
  published_fixture_init (&p);
  ReplacementFixture *f = &p.shape.fixture;
  assert_published (&p, WYRELOG_E_OK);
  replacement_pwrite (f, 0x5a, f->logical_bytes);
  replacement_pwrite (f, 0xa5, f->logical_bytes + 65536);
  struct stat status;
  g_assert_cmpint (fstatat (f->graph.graph_fd, "facts.duckdb", &status,
      AT_SYMLINK_NOFOLLOW), ==, 0);
  g_assert_cmpuint ((guint64) status.st_ino, ==, f->staged.object);
  g_assert_cmpuint ((guint64) status.st_size, ==, f->logical_bytes + 65537);
  assert_published (&p, WYRELOG_E_OK);
  published_fixture_clear (&p);
}

/* A remount or reboot may change the device the journal recorded: the
 * proof never compares it, including for the lock. */
static void
test_published_terminal_device (void)
{
  PublishedFixture p;
  published_fixture_init (&p);
  ReplacementFixture *f = &p.shape.fixture;
  WylFactArtifactInventoryIdentity shifted_old = f->old_main;
  shifted_old.domain ^= 1;
  g_assert_cmpint (published_prove_with (&p, p.shape.lease, replacement_uuid,
      &p.evidence, &shifted_old), ==, WYRELOG_E_OK);
  shape_write (&p.shape, "facts.duckdb.lock", "", 0, 0600);
  g_assert_cmpint (published_prove_with (&p, p.shape.lease, replacement_uuid,
      &p.evidence, &shifted_old), ==, WYRELOG_E_OK);
  replacement_unlink (f, "facts.duckdb.lock");
  /* The old main at the lock name is refused by its file ID alone. */
  shape_unpark (&p.shape, "facts.duckdb.lock");
  g_assert_cmpint (published_prove_with (&p, p.shape.lease, replacement_uuid,
      &p.evidence, &shifted_old), ==, WYRELOG_E_POLICY);
  shape_park (&p.shape, "facts.duckdb.lock");
  g_assert_cmpint (published_prove_with (&p, p.shape.lease, replacement_uuid,
      &p.evidence, &shifted_old), ==, WYRELOG_E_OK);
  published_fixture_clear (&p);
}

/* The rollback name reappearing, before the proof or at its point. */
static void
test_published_terminal_rollback (void)
{
  PublishedFixture p;
  published_fixture_init (&p);
  ReplacementFixture *f = &p.shape.fixture;
  shape_unpark (&p.shape, f->rollback);
  assert_published (&p, WYRELOG_E_POLICY);
  shape_park (&p.shape, f->rollback);
  assert_published (&p, WYRELOG_E_OK);
  CleanupProbe probe = { 0 };
  cleanup_probe_start (&probe, &p.shape, PUBLISHED_TERMINAL_POINT,
      CLEANUP_RESTORE_ROLLBACK);
  assert_published (&p, WYRELOG_E_POLICY);
  g_assert_cmpuint (probe.hits, ==, 1);
  cleanup_probe_stop (&probe, &p.shape);
  shape_park (&p.shape, f->rollback);
  assert_published (&p, WYRELOG_E_OK);
  published_fixture_clear (&p);
}

static void
test_published_terminal_stray (void)
{
  PublishedFixture p;
  published_fixture_init (&p);
  assert_published (&p, WYRELOG_E_OK);
  assert_published_refuses_name (&p, "facts.duckdb.wal");
  /* A WAL appearing at the point is refused by the inventory. */
  CleanupProbe probe = { 0 };
  cleanup_probe_start (&probe, &p.shape, PUBLISHED_TERMINAL_POINT,
      CLEANUP_STRAY);
  assert_published (&p, WYRELOG_E_POLICY);
  g_assert_cmpuint (probe.hits, ==, 1);
  cleanup_probe_stop (&probe, &p.shape);
  replacement_unlink (&p.shape.fixture, "facts.duckdb.wal");
  assert_published (&p, WYRELOG_E_OK);
  published_fixture_clear (&p);
}

/* Every other name: an extra file, the restore stage and both provisioning
 * legacy names. */
static void
test_published_terminal_extra (void)
{
  PublishedFixture p;
  published_fixture_init (&p);
  ReplacementFixture *f = &p.shape.fixture;
  g_autofree gchar *stage = g_strdup_printf ("restore-%s.duckdb",
          witness_restore_uuid);
  g_autofree gchar *old_legacy = g_strdup_printf ("provision-%s.sqlite",
          operation_uuid);
  assert_published (&p, WYRELOG_E_OK);
  assert_published_refuses_name (&p, "extra");
  assert_published_refuses_name (&p, stage);
  assert_published_refuses_name (&p, f->legacy);
  assert_published_refuses_name (&p, old_legacy);
  published_fixture_clear (&p);
}

/* The old main renamed onto the lock name is a one-link 0600 file the
 * inventory would otherwise admit there. */
static void
test_published_terminal_old_lock (void)
{
  PublishedFixture p;
  published_fixture_init (&p);
  assert_published (&p, WYRELOG_E_OK);
  shape_unpark (&p.shape, "facts.duckdb.lock");
  assert_published (&p, WYRELOG_E_POLICY);
  shape_park (&p.shape, "facts.duckdb.lock");
  assert_published (&p, WYRELOG_E_OK);
  published_fixture_clear (&p);
}

/* A second link outside the graph directory, to the main or to the lock:
 * only the open sees the first and only the inventory the second. */
static void
test_published_terminal_links (void)
{
  PublishedFixture p;
  published_fixture_init (&p);
  ReplacementFixture *f = &p.shape.fixture;
  assert_published (&p, WYRELOG_E_OK);
  g_assert_cmpint (linkat (f->graph.graph_fd, "facts.duckdb", AT_FDCWD,
      p.outside, 0), ==, 0);
  assert_published (&p, WYRELOG_E_POLICY);
  g_assert_cmpint (g_unlink (p.outside), ==, 0);
  assert_published (&p, WYRELOG_E_OK);
  shape_write (&p.shape, "facts.duckdb.lock", "", 0, 0600);
  g_assert_cmpint (linkat (f->graph.graph_fd, "facts.duckdb.lock", AT_FDCWD,
      p.outside, 0), ==, 0);
  assert_published (&p, WYRELOG_E_POLICY);
  g_assert_cmpint (g_unlink (p.outside), ==, 0);
  assert_published (&p, WYRELOG_E_OK);
  /* The lock's mode, as the main's. */
  g_assert_cmpint (fchmodat (f->graph.graph_fd, "facts.duckdb.lock", 0644,
      AT_SYMLINK_NOFOLLOW), ==, 0);
  assert_published (&p, WYRELOG_E_POLICY);
  g_assert_cmpint (fchmodat (f->graph.graph_fd, "facts.duckdb.lock", 0600,
      AT_SYMLINK_NOFOLLOW), ==, 0);
  assert_published (&p, WYRELOG_E_OK);
  published_fixture_clear (&p);
}

/* At the point, the main leaves the graph directory and, when
 * p->substitute, a one-link 0600 object of the same bytes on another file
 * ID takes its name. */
static wyrelog_error_t
published_substitute_checkpoint (const gchar *point, gpointer user_data)
{
  PublishedFixture *p = user_data;
  ReplacementFixture *f = &p->shape.fixture;
  if (g_strcmp0 (point, PUBLISHED_TERMINAL_POINT) != 0 || p->hits++ > 0)
    return WYRELOG_E_OK;
  g_assert_cmpint (renameat (f->graph.graph_fd, "facts.duckdb", AT_FDCWD,
      p->outside), ==, 0);
  if (p->substitute)
    g_assert_cmpuint (replacement_write_file (f, "facts.duckdb").object, !=,
        f->staged.object);
  return WYRELOG_E_OK;
}

/* The main absent, or a same-bytes object on another file ID: before the
 * proof, or at its point, after the evidence compare. */
static void
test_published_terminal_substituted (void)
{
  PublishedFixture p;
  published_fixture_init (&p);
  ReplacementFixture *f = &p.shape.fixture;
  g_assert_cmpint (renameat (f->graph.graph_fd, "facts.duckdb", AT_FDCWD,
      p.outside), ==, 0);
  assert_published (&p, WYRELOG_E_POLICY);
  g_assert_cmpuint (replacement_write_file (f, "facts.duckdb").object, !=,
      f->staged.object);
  assert_published (&p, WYRELOG_E_POLICY);
  replacement_unlink (f, "facts.duckdb");
  g_assert_cmpint (renameat (AT_FDCWD, p.outside, f->graph.graph_fd,
      "facts.duckdb"), ==, 0);
  assert_published (&p, WYRELOG_E_OK);
  /* Swapped after the evidence compare: the name no longer names the
   * proved descriptor, and nothing else in the namespace changed. */
  p.hits = 0;
  p.substitute = TRUE;
  f->graph.checkpoint = published_substitute_checkpoint;
  f->graph.checkpoint_data = &p;
  assert_published (&p, WYRELOG_E_POLICY);
  g_assert_cmpuint (p.hits, ==, 1);
  f->graph.checkpoint = replacement_checkpoint;
  f->graph.checkpoint_data = f;
  replacement_unlink (f, "facts.duckdb");
  g_assert_cmpint (renameat (AT_FDCWD, p.outside, f->graph.graph_fd,
      "facts.duckdb"), ==, 0);
  assert_published (&p, WYRELOG_E_OK);
  /* Moved out after the evidence compare, with nothing at its name: the
   * namespace no longer holds the main. */
  p.hits = 0;
  p.substitute = FALSE;
  f->graph.checkpoint = published_substitute_checkpoint;
  f->graph.checkpoint_data = &p;
  assert_published (&p, WYRELOG_E_POLICY);
  g_assert_cmpuint (p.hits, ==, 1);
  f->graph.checkpoint = replacement_checkpoint;
  f->graph.checkpoint_data = f;
  g_assert_cmpint (renameat (AT_FDCWD, p.outside, f->graph.graph_fd,
      "facts.duckdb"), ==, 0);
  assert_published (&p, WYRELOG_E_OK);
  published_fixture_clear (&p);
}

/* Evidence naming another volume, or decoding against another operation. */
static void
test_published_terminal_evidence (void)
{
  PublishedFixture p;
  published_fixture_init (&p);
  ReplacementFixture *f = &p.shape.fixture;
  WylFactGraphDarwinOperationEvidence flipped = p.evidence;
  flipped.bytes[24] ^= 0xffu;
  g_assert_cmpint (published_prove_with (&p, p.shape.lease, replacement_uuid,
      &flipped, &f->old_main), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (published_prove_with (&p, p.shape.lease, replacement_uuid,
      &f->old_evidence, &f->old_main), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (published_prove_with (&p, p.shape.lease, operation_uuid,
      &p.evidence, &f->old_main), ==, WYRELOG_E_POLICY);
  g_assert_cmpuint (replacement_seen (f, PUBLISHED_TERMINAL_POINT), ==, 0);
  assert_published (&p, WYRELOG_E_OK);
  published_fixture_clear (&p);
}

/* Argument shape, refused before any filesystem access. */
static void
test_published_terminal_invalid (void)
{
  PublishedFixture p;
  published_fixture_init (&p);
  ReplacementFixture *f = &p.shape.fixture;
  WylFactRootWriterLease *lease = p.shape.lease;
  g_assert_cmpint (wyl_fact_graph_restore_darwin_published_terminal_prove
        (NULL, &f->graph, lease, replacement_uuid, &p.evidence,
      &f->old_main), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_fact_graph_restore_darwin_published_terminal_prove
        (&f->resolver, NULL, lease, replacement_uuid, &p.evidence,
      &f->old_main), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (published_prove_with (&p, NULL, replacement_uuid,
      &p.evidence, &f->old_main), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (published_prove_with (&p, lease, NULL, &p.evidence,
      &f->old_main), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (published_prove_with (&p, lease,
      "01890f47-3c4b-4cc2-b8c4-dc0c0c07054a", &p.evidence, &f->old_main), ==,
      WYRELOG_E_INVALID);
  g_assert_cmpint (published_prove_with (&p, lease, replacement_uuid, NULL,
      &f->old_main), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (published_prove_with (&p, lease, replacement_uuid,
      &p.evidence, NULL), ==, WYRELOG_E_INVALID);
  WylFactArtifactInventoryIdentity bad = f->old_main;
  bad.object = 0;
  g_assert_cmpint (published_prove_with (&p, lease, replacement_uuid,
      &p.evidence, &bad), ==, WYRELOG_E_INVALID);
  bad = f->old_main;
  bad.object_width = 16;
  g_assert_cmpint (published_prove_with (&p, lease, replacement_uuid,
      &p.evidence, &bad), ==, WYRELOG_E_INVALID);
  g_assert_cmpuint (replacement_seen (f, PUBLISHED_TERMINAL_POINT), ==, 0);
  assert_published (&p, WYRELOG_E_OK);
  published_fixture_clear (&p);
}

/* A lease for another fact root: refused by the first authority check,
 * before the main is opened or the point is reached. */
static void
test_published_terminal_authority (void)
{
  PublishedFixture p;
  published_fixture_init (&p);
  ReplacementFixture *f = &p.shape.fixture;
  gchar *other_root = make_resolver_root ("wyl-macos-published-other-XXXXXX");
  WylFactRootWriterLease *other = NULL;
  g_assert_cmpint (wyl_fact_root_writer_lease_acquire (other_root, &other),
      ==, WYRELOG_E_OK);
  g_assert_cmpint (published_prove_with (&p, other, replacement_uuid,
      &p.evidence, &f->old_main), ==, WYRELOG_E_POLICY);
  g_assert_cmpuint (replacement_seen (f, PUBLISHED_TERMINAL_POINT), ==, 0);
  g_clear_pointer (&other, wyl_fact_root_writer_lease_release);
  remove_tree (other_root);
  g_free (other_root);
  assert_published (&p, WYRELOG_E_OK);
  g_assert_cmpuint (replacement_seen (f, PUBLISHED_TERMINAL_POINT), ==, 1);
  published_fixture_clear (&p);
}

/* A FIFO at the lock name is one link, 0600 and owned, but not a regular
 * file. */
static void
test_published_terminal_lock_type (void)
{
  PublishedFixture p;
  published_fixture_init (&p);
  ReplacementFixture *f = &p.shape.fixture;
  assert_published (&p, WYRELOG_E_OK);
  g_assert_cmpint (mkfifoat (f->graph.graph_fd, "facts.duckdb.lock", 0600),
      ==, 0);
  struct stat status;
  g_assert_cmpint (fstatat (f->graph.graph_fd, "facts.duckdb.lock", &status,
      AT_SYMLINK_NOFOLLOW), ==, 0);
  g_assert_true (S_ISFIFO (status.st_mode));
  g_assert_cmpuint (status.st_nlink, ==, 1);
  g_assert_cmpuint (status.st_mode & 07777, ==, 0600);
  assert_published (&p, WYRELOG_E_POLICY);
  replacement_unlink (f, "facts.duckdb.lock");
  assert_published (&p, WYRELOG_E_OK);
  published_fixture_clear (&p);
}

/* ------------------------------------------------------------------ */
/* remount anchor (#1303)                                             */
/* ------------------------------------------------------------------ */

/* A remount renumbers st_dev.  The model: the journal recorded a device R
 * that differs from the live one, while the volume UUID and every file ID
 * stay put. */
static guint64
remount_recorded_device (const WylFactGraphDirectory *graph)
{
  return graph->graph_device ^ G_GUINT64_CONSTANT (0x5a000000);
}

static WylFactArtifactInventoryIdentity
remount_recorded (const WylFactArtifactInventoryIdentity *live,
    guint64 recorded_device)
{
  WylFactArtifactInventoryIdentity recorded = *live;
  recorded.domain = recorded_device;
  return recorded;
}

/* Field by field: the struct has padding, which a memory compare reads. */
static void
assert_lens_equal (const WylFactGraphDarwinDeviceLens *lens,
    const WylFactGraphDarwinDeviceLens *expected)
{
  g_assert_cmpint (lens->active, ==, expected->active);
  g_assert_cmpuint (lens->recorded, ==, expected->recorded);
  g_assert_cmpuint (lens->live, ==, expected->live);
}

static void
assert_lens_inactive (const WylFactGraphDirectory *graph)
{
  const WylFactGraphDarwinDeviceLens zero = { 0 };
  assert_lens_equal (&graph->darwin_lens, &zero);
}

static WylFactGraphDarwinOperationEvidence
remount_evidence_with (const WylFactGraphDarwinOperationEvidence *source,
    gsize offset, guint8 flip)
{
  WylFactGraphDarwinOperationEvidence decoded = { 0 };
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_decode (source->bytes,
      sizeof source->bytes, operation_uuid, &decoded), ==, WYRELOG_E_OK);
  guint8 volume[16];
  memcpy (volume, decoded.bytes + 24, sizeof volume);
  guint64 graph_id = 0;
  guint64 artifact_id = 0;
  for (gsize i = 0; i < 8; i++) {
    graph_id = (graph_id << 8) | decoded.bytes[40 + i];
    artifact_id = (artifact_id << 8) | decoded.bytes[48 + i];
  }
  if (offset == 24)
    volume[15] ^= flip;
  else
    graph_id ^= (guint64) flip << 40;
  WylFactGraphDarwinOperationEvidence evidence = { 0 };
  g_assert_cmpint (wyl_fact_graph_darwin_evidence_encode (operation_uuid,
      volume, graph_id, artifact_id, &evidence), ==, WYRELOG_E_OK);
  return evidence;
}

static void
test_remount_anchor (void)
{
  WitnessFixture f;
  witness_fixture_init (&f, "graph-remount-anchor", operation_uuid);
  const guint64 live = f.graph.graph_device;
  const guint64 recorded = remount_recorded_device (&f.graph);

  /* Evidence for another volume or another graph directory. */
  WylFactGraphDarwinOperationEvidence foreign_volume =
      remount_evidence_with (&f.evidence, 24, 1);
  WylFactGraphDarwinOperationEvidence foreign_graph =
      remount_evidence_with (&f.evidence, 40, 1);
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&f.graph,
      operation_uuid, &foreign_volume, recorded), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&f.graph,
      operation_uuid, &foreign_graph, recorded), ==, WYRELOG_E_POLICY);
  /* Evidence decodes only against its own operation. */
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&f.graph,
      witness_restore_uuid, &f.evidence, recorded), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&f.graph,
      operation_uuid, NULL, recorded), ==, WYRELOG_E_INVALID);
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (NULL,
      operation_uuid, &f.evidence, recorded), ==, WYRELOG_E_INVALID);
  assert_lens_inactive (&f.graph);

  /* No recorded device (no main, no stage): nothing to anchor. */
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&f.graph, NULL,
      NULL, 0), ==, WYRELOG_E_OK);
  assert_lens_inactive (&f.graph);

  /* A rebase activates the lens; the same anchor again is idempotent and a
   * different recorded device is refused. */
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&f.graph,
      operation_uuid, &f.evidence, recorded), ==, WYRELOG_E_OK);
  g_assert_true (f.graph.darwin_lens.active);
  g_assert_cmpuint (f.graph.darwin_lens.recorded, ==, recorded);
  g_assert_cmpuint (f.graph.darwin_lens.live, ==, live);
  WylFactGraphDarwinDeviceLens lens = f.graph.darwin_lens;
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&f.graph,
      operation_uuid, &f.evidence, recorded), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&f.graph,
      operation_uuid, &f.evidence, recorded + 1), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&f.graph,
      operation_uuid, &f.evidence, live), ==, WYRELOG_E_POLICY);
  assert_lens_equal (&f.graph.darwin_lens, &lens);
  /* No recorded device on an anchored directory changes nothing. */
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&f.graph, NULL,
      NULL, 0), ==, WYRELOG_E_OK);
  assert_lens_equal (&f.graph.darwin_lens, &lens);

  /* A directory anchored on its live device keeps an inactive lens and
   * refuses a later rebase. */
  WylFactGraphDirectory same = WYL_FACT_GRAPH_DIRECTORY_INIT;
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&f.resolver,
      &f.locator, FALSE, &same), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&same,
      operation_uuid, &f.evidence, live), ==, WYRELOG_E_OK);
  assert_lens_inactive (&same);
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&same,
      operation_uuid, &f.evidence, live), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&same,
      operation_uuid, &f.evidence, recorded), ==, WYRELOG_E_POLICY);
  assert_lens_inactive (&same);
  wyl_fact_graph_directory_clear (&same);

  /* The held descriptor must still be the directory's pinned object. */
  WylFactGraphDirectory moved = WYL_FACT_GRAPH_DIRECTORY_INIT;
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&f.resolver,
      &f.locator, FALSE, &moved), ==, WYRELOG_E_OK);
  moved.graph_inode++;
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&moved,
      operation_uuid, &f.evidence, recorded), ==, WYRELOG_E_POLICY);
  moved.graph_inode--;
  moved.graph_device++;
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&moved,
      operation_uuid, &f.evidence, recorded), ==, WYRELOG_E_POLICY);
  moved.graph_device--;
  assert_lens_inactive (&moved);
  wyl_fact_graph_directory_clear (&moved);
  witness_fixture_clear (&f);
}

/* The witness reads recorded identities through the lens; the negative
 * rollback compare still refuses the old main renamed onto facts.duckdb. */
static void
test_remount_witness (void)
{
  const WylFactGraphProvisionedRestoreSlot rollback_slot =
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK;
  g_autofree gchar *rollback = g_strdup_printf ("restore-%s.duckdb.superseded",
          witness_restore_uuid);
  WitnessFixture f;
  witness_fixture_init (&f, "graph-remount-witness", operation_uuid);
  const guint64 device = remount_recorded_device (&f.graph);
  WylFactArtifactInventoryIdentity old_main =
      remount_recorded (&f.old_main, device);

  /* Unanchored, the recorded device is foreign: today's refusal. */
  assert_witness_open_refused (&f, &f.evidence, &old_main,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, WYRELOG_E_POLICY);

  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&f.graph,
      operation_uuid, &f.evidence, device), ==, WYRELOG_E_OK);
  WylFactGraphProvisionedRestoreWitness *witness = NULL;
  g_assert_cmpint (witness_open (&f, &f.evidence, &old_main,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, &witness), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &f.graph), ==, WYRELOG_E_OK);
  wyl_fact_graph_provisioned_restore_witness_free (witness);

  witness_rename (&f, "facts.duckdb", rollback);
  witness = NULL;
  g_assert_cmpint (witness_open (&f, &f.evidence, &old_main, rollback_slot,
      &witness), ==, WYRELOG_E_OK);
  assert_rollback_revalidate (&f, witness, WYRELOG_E_OK);
  witness_create_extra_file (&f, "facts.duckdb", 0600);
  assert_rollback_revalidate (&f, witness, WYRELOG_E_OK);
  g_assert_cmpint (unlinkat (f.graph.graph_fd, "facts.duckdb", 0), ==, 0);

  /* The rename between the pass's two lookups: only the live-space
   * inequality refuses it. */
  RollbackRace race = {
    .graph_fd = f.graph.graph_fd,
    .rollback = rollback,
  };
  f.graph.checkpoint = rollback_race_checkpoint;
  f.graph.checkpoint_data = &race;
  assert_rollback_revalidate (&f, witness, WYRELOG_E_POLICY);
  g_assert_cmpuint (race.acted, ==, 1);
  f.graph.checkpoint = NULL;
  f.graph.checkpoint_data = NULL;
  wyl_fact_graph_provisioned_restore_witness_free (witness);
  witness_fixture_clear (&f);
}

static wyrelog_error_t
remount_reader_open (WylFactGraphDirectory *graph,
    const WylFactArtifactInventoryIdentity *stage)
{
  WylFactGraphRestoreStageReader *reader = NULL;
  wyrelog_error_t rc = wyl_fact_graph_directory_restore_stage_reader_open_exact
        (graph, witness_restore_uuid, stage, &reader);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_restore_stage_reader_revalidate (reader);
  if (reader != NULL)
    wyl_fact_graph_restore_stage_reader_free (reader);
  return rc;
}

/* The restore inventory and stage reader translate the journal's recorded
 * identities once at entry and report the recorded inputs unchanged. */
static void
test_remount_inventory_and_reader (void)
{
  WitnessFixture f;
  witness_fixture_init (&f, "graph-remount-inventory", operation_uuid);
  WylFactRootWriterLease *lease = NULL;
  g_assert_cmpint (wyl_fact_root_writer_lease_acquire (f.root, &lease), ==,
      WYRELOG_E_OK);
  WylFactGraphStage created = WYL_FACT_GRAPH_STAGE_INIT;
  g_assert_cmpint (wyl_fact_graph_directory_restore_stage_create_exact
        (&f.graph, witness_restore_uuid, &created), ==, WYRELOG_E_OK);
  struct stat status;
  g_assert_cmpint (fstat (created.fd, &status), ==, 0);
  wyl_fact_graph_stage_clear (&created);
  const WylFactArtifactInventoryIdentity live_stage = {
    .domain = (guint64) status.st_dev, .object = (guint64) status.st_ino,
  };
  const guint64 device = remount_recorded_device (&f.graph);
  WylFactArtifactInventoryIdentity stage = remount_recorded (&live_stage,
          device);
  WylFactArtifactInventoryIdentity main = remount_recorded (&f.old_main,
          device);

  /* Unanchored: the recorded device is foreign. */
  g_assert_cmpint (remount_reader_open (&f.graph, &stage), ==,
      WYRELOG_E_POLICY);
  WylFactGraphProvisionedPair *pair = NULL;
  g_assert_cmpint
    (wyl_fact_graph_directory_open_darwin_provisioned_pair_exact_with_evidence
        (&f.graph, operation_uuid, &f.evidence, &pair), ==, WYRELOG_E_OK);
  WylFactGraphRestoreInventory inventory = { 0 };
  g_assert_cmpint (wyl_fact_graph_directory_restore_inventory (&f.resolver,
      &f.graph, lease, pair, witness_restore_uuid, &stage, &main,
      &inventory), ==, WYRELOG_E_POLICY);
  WylFactArtifactInventoryIdentity minted = { 0 };
  g_assert_cmpint (wyl_fact_graph_provisioned_pair_main_identity (pair,
      &minted), ==, WYRELOG_E_OK);
  g_assert_cmpuint (minted.domain, ==, f.old_main.domain);
  wyl_fact_graph_provisioned_pair_free (pair);

  /* Anchored before the pair: everything accepts, in recorded space. */
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&f.graph,
      operation_uuid, &f.evidence, device), ==, WYRELOG_E_OK);
  g_assert_cmpint (remount_reader_open (&f.graph, &stage), ==, WYRELOG_E_OK);
  pair = NULL;
  g_assert_cmpint
    (wyl_fact_graph_directory_open_darwin_provisioned_pair_exact_with_evidence
        (&f.graph, operation_uuid, &f.evidence, &pair), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_provisioned_pair_main_identity (pair,
      &minted), ==, WYRELOG_E_OK);
  g_assert_true (wyl_fact_artifact_inventory_identity_equal (&minted,
      &main));
  g_assert_cmpint (wyl_fact_graph_directory_restore_inventory (&f.resolver,
      &f.graph, lease, pair, witness_restore_uuid, &stage, &main,
      &inventory), ==, WYRELOG_E_OK);
  g_assert_true (wyl_fact_artifact_inventory_identity_equal
        (&inventory.stage_identity, &stage));
  g_assert_true (wyl_fact_artifact_inventory_identity_equal
        (&inventory.main_identity, &main));

  /* A substituted stage: a copy at the same name has a new file ID. */
  g_autofree gchar *stage_name = g_strdup_printf ("restore-%s.duckdb",
          witness_restore_uuid);
  witness_create_extra_file (&f, "stage-copy", 0600);
  witness_rename (&f, "stage-copy", stage_name);
  g_assert_cmpint (remount_reader_open (&f.graph, &stage), ==,
      WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_fact_graph_directory_restore_inventory (&f.resolver,
      &f.graph, lease, pair, witness_restore_uuid, &stage, &main,
      &inventory), ==, WYRELOG_E_POLICY);
  wyl_fact_graph_provisioned_pair_free (pair);
  wyl_fact_root_writer_lease_release (lease);
  witness_fixture_clear (&f);
}

/* A graph with no main and no stage records no device: the anchor is
 * skipped and the pre-stage inventory still works. */
static void
test_remount_absent_main (void)
{
  g_autofree gchar *root = make_resolver_root ("wyl-macos-remount-XXXXXX");
  WylFactGraphResolver resolver = WYL_FACT_GRAPH_RESOLVER_INIT;
  WylFactGraphLocator locator = { 0 };
  WylFactGraphDirectory graph = WYL_FACT_GRAPH_DIRECTORY_INIT;
  g_assert_cmpint (wyl_fact_graph_resolver_open (root, &resolver), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_locator_init (&locator, "tenant-restore",
      "graph-remount-absent"), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&resolver,
      &locator, TRUE, &graph), ==, WYRELOG_E_OK);
  WylFactRootWriterLease *lease = NULL;
  g_assert_cmpint (wyl_fact_root_writer_lease_acquire (root, &lease), ==,
      WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&graph, NULL,
      NULL, 0), ==, WYRELOG_E_OK);
  assert_lens_inactive (&graph);
  const WylFactArtifactInventoryIdentity absent = { 0 };
  WylFactGraphPreStageInventory inventory = { 0 };
  g_assert_cmpint (wyl_fact_graph_directory_pre_stage_inventory (&resolver,
      &graph, lease, NULL, &absent, &inventory), ==, WYRELOG_E_OK);
  g_assert_false (inventory.main_present);
  wyl_fact_root_writer_lease_release (lease);
  wyl_fact_graph_directory_clear (&graph);
  wyl_fact_graph_locator_clear (&locator);
  wyl_fact_graph_resolver_clear (&resolver);
  remove_tree (root);
}

/* The published replacement and the post-publication namespace, both
 * proved against recorded identities. */
static void
test_remount_replacement_and_shape (void)
{
  ShapeFixture s;
  shape_fixture_init (&s);
  ReplacementFixture *f = &s.fixture;
  const guint64 device = remount_recorded_device (&f->graph);
  WylFactArtifactInventoryIdentity old_main = remount_recorded (&f->old_main,
          device);
  WylFactArtifactInventoryIdentity staged = remount_recorded (&f->staged,
          device);
  WylFactGraphDarwinOperationEvidence captured = { 0 };

  g_assert_cmpint (wyl_fact_graph_directory_capture_darwin_replacement_evidence
        (&f->graph, replacement_uuid, &staged, f->logical_bytes, f->checksum,
      &captured), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (shape_open_with (&s, s.lease, &f->old_evidence,
      replacement_uuid, &old_main, &staged, f->logical_bytes), ==,
      WYRELOG_E_POLICY);

  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&f->graph,
      operation_uuid, &f->old_evidence, device), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_directory_capture_darwin_replacement_evidence
        (&f->graph, replacement_uuid, &staged, f->logical_bytes, f->checksum,
      &captured), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_directory_compare_darwin_replacement_evidence
        (&f->graph, replacement_uuid, &staged, f->logical_bytes, f->checksum,
      &captured), ==, WYRELOG_E_OK);
  g_assert_cmpint (shape_open_with (&s, s.lease, &f->old_evidence,
      replacement_uuid, &old_main, &staged, f->logical_bytes), ==,
      WYRELOG_E_OK);
  WylFactGraphRestoreSelectedCleanupShape shape =
      WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID;
  g_assert_cmpint (wyl_fact_graph_restore_darwin_selected_cleanup_shape_open
        (&f->resolver, &f->graph, s.lease, operation_uuid, &f->old_evidence,
      witness_restore_uuid, replacement_uuid, &old_main, &staged,
      f->logical_bytes, &shape), ==, WYRELOG_E_OK);
  g_assert_cmpint (shape, ==, WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL);
  /* TERMINAL: the rollback name is gone; facts.duckdb is still staged. */
  shape_park (&s, f->rollback);
  g_assert_cmpint (wyl_fact_graph_restore_darwin_selected_cleanup_shape_open
        (&f->resolver, &f->graph, s.lease, operation_uuid, &f->old_evidence,
      witness_restore_uuid, replacement_uuid, &old_main, &staged,
      f->logical_bytes, &shape), ==, WYRELOG_E_OK);
  g_assert_cmpint (shape, ==,
      WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL);
  shape_unpark (&s, f->rollback);
  shape_fixture_clear (&s);
}

/* A pair opened before the anchor keeps an inactive lens and would mint
 * its main live; the restore inventories refuse it until it is reopened. */
static void
test_remount_stale_pair (void)
{
  WitnessFixture f;
  witness_fixture_init (&f, "graph-remount-stale-pair", operation_uuid);
  WylFactRootWriterLease *lease = NULL;
  g_assert_cmpint (wyl_fact_root_writer_lease_acquire (f.root, &lease), ==,
      WYRELOG_E_OK);
  WylFactGraphStage created = WYL_FACT_GRAPH_STAGE_INIT;
  g_assert_cmpint (wyl_fact_graph_directory_restore_stage_create_exact
        (&f.graph, witness_restore_uuid, &created), ==, WYRELOG_E_OK);
  struct stat status;
  g_assert_cmpint (fstat (created.fd, &status), ==, 0);
  wyl_fact_graph_stage_clear (&created);
  const WylFactArtifactInventoryIdentity live_stage = {
    .domain = (guint64) status.st_dev, .object = (guint64) status.st_ino,
  };
  const guint64 device = remount_recorded_device (&f.graph);
  WylFactArtifactInventoryIdentity stage = remount_recorded (&live_stage,
          device);
  WylFactArtifactInventoryIdentity main = remount_recorded (&f.old_main,
          device);

  WylFactGraphProvisionedPair *pair = NULL;
  g_assert_cmpint
    (wyl_fact_graph_directory_open_darwin_provisioned_pair_exact_with_evidence
        (&f.graph, operation_uuid, &f.evidence, &pair), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&f.graph,
      operation_uuid, &f.evidence, device), ==, WYRELOG_E_OK);
  WylFactArtifactInventoryIdentity minted = { 0 };
  g_assert_cmpint (wyl_fact_graph_provisioned_pair_main_identity (pair,
      &minted), ==, WYRELOG_E_OK);
  g_assert_cmpuint (minted.domain, ==, f.old_main.domain);
  WylFactGraphRestoreInventory inventory = { 0 };
  g_assert_cmpint (wyl_fact_graph_directory_restore_inventory (&f.resolver,
      &f.graph, lease, pair, witness_restore_uuid, &stage, &main,
      &inventory), ==, WYRELOG_E_POLICY);
  WylFactGraphPreStageInventory pre_stage = { 0 };
  g_assert_cmpint (wyl_fact_graph_directory_pre_stage_inventory (&f.resolver,
      &f.graph, lease, pair, &minted, &pre_stage), ==, WYRELOG_E_POLICY);
  wyl_fact_graph_provisioned_pair_free (pair);

  /* Reopened after the anchor, the pair carries the lens. */
  pair = NULL;
  g_assert_cmpint
    (wyl_fact_graph_directory_open_darwin_provisioned_pair_exact_with_evidence
        (&f.graph, operation_uuid, &f.evidence, &pair), ==, WYRELOG_E_OK);
  g_assert_cmpint (wyl_fact_graph_directory_restore_inventory (&f.resolver,
      &f.graph, lease, pair, witness_restore_uuid, &stage, &main,
      &inventory), ==, WYRELOG_E_OK);
  wyl_fact_graph_provisioned_pair_free (pair);
  wyl_fact_root_writer_lease_release (lease);
  witness_fixture_clear (&f);
}

/* A refused restore inventory must leave no partial result. */
static void
assert_restore_inventory_refused (WitnessFixture *f,
    WylFactRootWriterLease *lease, WylFactGraphProvisionedPair *pair,
    const WylFactArtifactInventoryIdentity *stage,
    const WylFactArtifactInventoryIdentity *main, const gchar *what)
{
  g_test_message ("restore inventory refuses %s", what);
  WylFactGraphRestoreInventory inventory;
  WylFactGraphRestoreInventory zero = { 0 };
  memset (&inventory, 0xA5, sizeof inventory);
  g_assert_cmpint (wyl_fact_graph_directory_restore_inventory (&f->resolver,
      &f->graph, lease, pair, witness_restore_uuid, stage, main,
      &inventory), ==, WYRELOG_E_POLICY);
  g_assert_cmpmem (&inventory, sizeof inventory, &zero, sizeof zero);
}

static void
assert_restore_inventory_ok (WitnessFixture *f,
    WylFactRootWriterLease *lease, WylFactGraphProvisionedPair *pair,
    const WylFactArtifactInventoryIdentity *stage,
    const WylFactArtifactInventoryIdentity *main)
{
  WylFactGraphRestoreInventory inventory = { 0 };
  g_assert_cmpint (wyl_fact_graph_directory_restore_inventory (&f->resolver,
      &f->graph, lease, pair, witness_restore_uuid, stage, main,
      &inventory), ==, WYRELOG_E_OK);
  g_assert_true (inventory.main_present);
  g_assert_true (wyl_fact_artifact_inventory_identity_equal
        (&inventory.stage_identity, stage));
  g_assert_true (wyl_fact_artifact_inventory_identity_equal
        (&inventory.main_identity, main));
}

/* The Darwin restore inventory over an evidence pair, in the identity space
 * the caller passes: live when unanchored, recorded after the anchor. */
static void
restore_inventory_refusals_run (WitnessFixture *f,
    WylFactRootWriterLease *lease,
    const WylFactArtifactInventoryIdentity *stage,
    const WylFactArtifactInventoryIdentity *main)
{
  WylFactGraphProvisionedPair *pair = NULL;
  g_assert_cmpint
    (wyl_fact_graph_directory_open_darwin_provisioned_pair_exact_with_evidence
        (&f->graph, operation_uuid, &f->evidence, &pair), ==, WYRELOG_E_OK);
  assert_restore_inventory_ok (f, lease, pair, stage, main);

  /* (a) A main the pair does not hold, by file ID or by device: refused
   * by the authority compare of the expected main with the pair, then
   * again by the capture's identity compare.  After the anchor a main on
   * another device is refused before both, by the exact lens. */
  WylFactArtifactInventoryIdentity wrong = *main;
  wrong.object++;
  assert_restore_inventory_refused (f, lease, pair, stage, &wrong,
      "a main with another file ID");
  wrong = *main;
  wrong.domain ^= G_GUINT64_CONSTANT (0x00a50000);
  assert_restore_inventory_refused (f, lease, pair, stage, &wrong,
      "a main on another device");

  /* (a') A stage other than the one at the operation-derived name: refused
   * by the capture's identity compare alone. */
  wrong = *stage;
  wrong.object++;
  assert_restore_inventory_refused (f, lease, pair, &wrong, main,
      "a stage with another file ID");
  wrong = *stage;
  wrong.domain ^= G_GUINT64_CONSTANT (0x00a50000);
  assert_restore_inventory_refused (f, lease, pair, &wrong, main,
      "a stage on another device");

  /* (b) An entry outside the fixed slots: refused by the capture's
   * enumeration. */
  witness_create_extra_file (f, "foreign", 0600);
  assert_restore_inventory_refused (f, lease, pair, stage, main,
      "an extra entry");
  g_assert_cmpint (unlinkat (f->graph.graph_fd, "foreign", 0), ==, 0);
  /* (b'') A WAL beside the main is a name outside the slots too. */
  witness_create_extra_file (f, "facts.duckdb.wal", 0600);
  assert_restore_inventory_refused (f, lease, pair, stage, main,
      "facts.duckdb.wal");
  g_assert_cmpint (unlinkat (f->graph.graph_fd, "facts.duckdb.wal", 0), ==,
      0);

  /* (b') A second link to the main, made outside the graph directory so no
   * extra name is enumerated: refused first by pair revalidation, then
   * again by the capture's link count check. */
  g_autofree gchar *main_link = g_build_filename (f->root, "main-link", NULL);
  g_assert_cmpint (linkat (f->graph.graph_fd, "facts.duckdb", AT_FDCWD,
      main_link, 0), ==, 0);
  assert_restore_inventory_refused (f, lease, pair, stage, main,
      "a second link to the main");
  g_assert_cmpint (unlink (main_link), ==, 0);

  assert_restore_inventory_ok (f, lease, pair, stage, main);
  wyl_fact_graph_provisioned_pair_free (pair);
}

/* The Darwin refusals of the restore inventory over an evidence pair, on
 * the same device and after a remount anchor.  A pair opened before the
 * anchor is remount/stale-pair. */
static void
test_restore_inventory_refusals (void)
{
  WitnessFixture f;
  witness_fixture_init (&f, "graph-restore-inventory-refusals",
      operation_uuid);
  WylFactRootWriterLease *lease = NULL;
  g_assert_cmpint (wyl_fact_root_writer_lease_acquire (f.root, &lease), ==,
      WYRELOG_E_OK);
  WylFactGraphStage created = WYL_FACT_GRAPH_STAGE_INIT;
  g_assert_cmpint (wyl_fact_graph_directory_restore_stage_create_exact
        (&f.graph, witness_restore_uuid, &created), ==, WYRELOG_E_OK);
  struct stat status;
  g_assert_cmpint (fstat (created.fd, &status), ==, 0);
  wyl_fact_graph_stage_clear (&created);
  const WylFactArtifactInventoryIdentity live_stage = {
    .domain = (guint64) status.st_dev, .object = (guint64) status.st_ino,
  };

  g_test_message ("unanchored, live identities");
  restore_inventory_refusals_run (&f, lease, &live_stage, &f.old_main);

  g_test_message ("anchored, recorded identities");
  const guint64 device = remount_recorded_device (&f.graph);
  WylFactArtifactInventoryIdentity stage = remount_recorded (&live_stage,
          device);
  WylFactArtifactInventoryIdentity main = remount_recorded (&f.old_main,
          device);
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&f.graph,
      operation_uuid, &f.evidence, device), ==, WYRELOG_E_OK);
  restore_inventory_refusals_run (&f, lease, &stage, &main);

  wyl_fact_root_writer_lease_release (lease);
  witness_fixture_clear (&f);
}

static WylFactArtifactInventoryIdentity
live_space_stage (WitnessFixture *f)
{
  WylFactGraphStage created = WYL_FACT_GRAPH_STAGE_INIT;
  g_assert_cmpint (wyl_fact_graph_directory_restore_stage_create_exact
        (&f->graph, witness_restore_uuid, &created), ==, WYRELOG_E_OK);
  struct stat status;
  g_assert_cmpint (fstat (created.fd, &status), ==, 0);
  wyl_fact_graph_stage_clear (&created);
  return (WylFactArtifactInventoryIdentity) {
           .domain = (guint64) status.st_dev,
           .object = (guint64) status.st_ino,
  };
}

/* After the anchor a caller identity must be recorded: one already on the
 * live device is refused rather than passing the lens unchanged, because
 * nothing later could tell it from a translated one.  A journal identity
 * cannot be swapped for a live one. */
static void
test_remount_inventory_live_space (void)
{
  WitnessFixture f;
  witness_fixture_init (&f, "graph-remount-live-space", operation_uuid);
  WylFactRootWriterLease *lease = NULL;
  g_assert_cmpint (wyl_fact_root_writer_lease_acquire (f.root, &lease), ==,
      WYRELOG_E_OK);
  const WylFactArtifactInventoryIdentity live_stage = live_space_stage (&f);
  const guint64 device = remount_recorded_device (&f.graph);
  WylFactArtifactInventoryIdentity stage = remount_recorded (&live_stage,
          device);
  WylFactArtifactInventoryIdentity main = remount_recorded (&f.old_main,
          device);
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&f.graph,
      operation_uuid, &f.evidence, device), ==, WYRELOG_E_OK);
  WylFactGraphProvisionedPair *pair = NULL;
  g_assert_cmpint
    (wyl_fact_graph_directory_open_darwin_provisioned_pair_exact_with_evidence
        (&f.graph, operation_uuid, &f.evidence, &pair), ==, WYRELOG_E_OK);

  assert_restore_inventory_ok (&f, lease, pair, &stage, &main);
  assert_restore_inventory_refused (&f, lease, pair, &live_stage, &main,
      "a live stage beside a recorded main");
  assert_restore_inventory_refused (&f, lease, pair, &stage, &f.old_main,
      "a live main beside a recorded stage");
  assert_restore_inventory_refused (&f, lease, pair, &live_stage,
      &f.old_main, "a live stage and a live main");
  assert_restore_inventory_ok (&f, lease, pair, &stage, &main);

  /* Presence is decided on the untranslated main: a main without a pair
   * is INVALID even when the main is live, and an absent main is not
   * translated at all. */
  WylFactGraphRestoreInventory shape = { 0 };
  g_assert_cmpint (wyl_fact_graph_directory_restore_inventory (&f.resolver,
      &f.graph, lease, NULL, witness_restore_uuid, &stage, &f.old_main,
      &shape), ==, WYRELOG_E_INVALID);
  g_autofree gchar *parked = g_build_filename (f.root, "parked-main", NULL);
  g_assert_cmpint (renameat (f.graph.graph_fd, "facts.duckdb", AT_FDCWD,
      parked), ==, 0);
  const WylFactArtifactInventoryIdentity absent = { 0 };
  g_assert_cmpint (wyl_fact_graph_directory_restore_inventory (&f.resolver,
      &f.graph, lease, NULL, witness_restore_uuid, &stage, &absent,
      &shape), ==, WYRELOG_E_OK);
  g_assert_false (shape.main_present);
  g_assert_cmpint (renameat (AT_FDCWD, parked, f.graph.graph_fd,
      "facts.duckdb"), ==, 0);
  assert_restore_inventory_ok (&f, lease, pair, &stage, &main);

  /* The pre-stage form, with the stage gone. */
  g_autofree gchar *stage_name = g_strdup_printf ("restore-%s.duckdb",
          witness_restore_uuid);
  g_assert_cmpint (unlinkat (f.graph.graph_fd, stage_name, 0), ==, 0);
  WylFactGraphPreStageInventory pre_stage;
  WylFactGraphPreStageInventory zero = { 0 };
  g_test_message ("pre-stage inventory refuses a live main");
  memset (&pre_stage, 0xA5, sizeof pre_stage);
  g_assert_cmpint (wyl_fact_graph_directory_pre_stage_inventory (&f.resolver,
      &f.graph, lease, pair, &f.old_main, &pre_stage), ==, WYRELOG_E_POLICY);
  g_assert_cmpmem (&pre_stage, sizeof pre_stage, &zero, sizeof zero);
  g_assert_cmpint (wyl_fact_graph_directory_pre_stage_inventory (&f.resolver,
      &f.graph, lease, pair, &main, &pre_stage), ==, WYRELOG_E_OK);
  g_assert_true (pre_stage.main_present);
  wyl_fact_graph_provisioned_pair_free (pair);
  wyl_fact_root_writer_lease_release (lease);
  witness_fixture_clear (&f);

  /* Control: anchored on its own live device the lens stays inactive, and
   * live identities are the recorded ones. */
  WitnessFixture same;
  witness_fixture_init (&same, "graph-remount-live-space-same",
      operation_uuid);
  lease = NULL;
  g_assert_cmpint (wyl_fact_root_writer_lease_acquire (same.root, &lease),
      ==, WYRELOG_E_OK);
  const WylFactArtifactInventoryIdentity same_stage =
      live_space_stage (&same);
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&same.graph,
      operation_uuid, &same.evidence, same.graph.graph_device), ==,
      WYRELOG_E_OK);
  assert_lens_inactive (&same.graph);
  pair = NULL;
  g_assert_cmpint
    (wyl_fact_graph_directory_open_darwin_provisioned_pair_exact_with_evidence
        (&same.graph, operation_uuid, &same.evidence, &pair), ==,
      WYRELOG_E_OK);
  assert_restore_inventory_ok (&same, lease, pair, &same_stage,
      &same.old_main);
  wyl_fact_graph_provisioned_pair_free (pair);
  wyl_fact_root_writer_lease_release (lease);
  witness_fixture_clear (&same);
}

/* After the anchor every locator entry that takes a journal identity
 * refuses one already on the live device: the stage reader, the restore
 * witness, the replacement main proof and the post-publish shape. */
static void
test_remount_consumers_live_space (void)
{
  WitnessFixture w;
  witness_fixture_init (&w, "graph-remount-consumers-live", operation_uuid);
  const WylFactArtifactInventoryIdentity live_stage = live_space_stage (&w);
  const guint64 device = remount_recorded_device (&w.graph);
  WylFactArtifactInventoryIdentity stage = remount_recorded (&live_stage,
          device);
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&w.graph,
      operation_uuid, &w.evidence, device), ==, WYRELOG_E_OK);
  g_assert_cmpint (remount_reader_open (&w.graph, &stage), ==, WYRELOG_E_OK);
  g_test_message ("the stage reader refuses a live stage");
  g_assert_cmpint (remount_reader_open (&w.graph, &live_stage), ==,
      WYRELOG_E_POLICY);
  g_test_message ("the restore witness refuses a live old main");
  assert_witness_open_refused (&w, &w.evidence, &w.old_main,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN, WYRELOG_E_POLICY);
  witness_fixture_clear (&w);

  ShapeFixture s;
  shape_fixture_init (&s);
  ReplacementFixture *f = &s.fixture;
  const guint64 recorded = remount_recorded_device (&f->graph);
  WylFactArtifactInventoryIdentity old_main = remount_recorded (&f->old_main,
          recorded);
  WylFactArtifactInventoryIdentity staged = remount_recorded (&f->staged,
          recorded);
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&f->graph,
      operation_uuid, &f->old_evidence, recorded), ==, WYRELOG_E_OK);
  WylFactGraphDarwinOperationEvidence captured = { 0 };
  g_test_message ("the replacement main proof refuses a live stage");
  g_assert_cmpint (wyl_fact_graph_directory_capture_darwin_replacement_evidence
        (&f->graph, replacement_uuid, &f->staged, f->logical_bytes,
      f->checksum, &captured), ==, WYRELOG_E_POLICY);
  g_assert_cmpint (wyl_fact_graph_directory_capture_darwin_replacement_evidence
        (&f->graph, replacement_uuid, &staged, f->logical_bytes, f->checksum,
      &captured), ==, WYRELOG_E_OK);
  g_assert_cmpint (shape_open_with (&s, s.lease, &f->old_evidence,
      replacement_uuid, &old_main, &staged, f->logical_bytes), ==,
      WYRELOG_E_OK);
  g_test_message ("the post-publish shape refuses a live old main");
  g_assert_cmpint (shape_open_with (&s, s.lease, &f->old_evidence,
      replacement_uuid, &f->old_main, &staged, f->logical_bytes), ==,
      WYRELOG_E_POLICY);
  g_test_message ("the post-publish shape refuses a live new main");
  g_assert_cmpint (shape_open_with (&s, s.lease, &f->old_evidence,
      replacement_uuid, &old_main, &f->staged, f->logical_bytes), ==,
      WYRELOG_E_POLICY);
  shape_fixture_clear (&s);
}

/* ------------------------------------------------------------------ */
/* foreign owner (#1303)                                              */
/* ------------------------------------------------------------------ */

/* Included here, after the _exit site tests/test-exit-status-sites.json
 * pins by line, so that site does not move. */
#include "darwin-foreign-owner.h"
#include "fact/graph-artifact-transition-names-private.h"

/* An unprivileged test cannot chown a file away.  darwin-foreign-owner
 * interposes the stat calls instead, so these entry points refuse a foreign
 * owner reported by stat, both before and after open; the owner is
 * simulated at the syscall boundary, not on disk. */
static void
foreign_owner_arm_at (gint directory_fd, const gchar *name)
{
  struct stat status;
  g_assert_cmpint (fstatat (directory_fd, name, &status,
      AT_SYMLINK_NOFOLLOW), ==, 0);
  wyl_test_foreign_owner_arm ((guint64) status.st_dev,
      (guint64) status.st_ino);
}

/* Fails, never skips: without the interposer every case below would pass
 * for the wrong reason. */
static void
test_foreign_owner_interposer_active (void)
{
  g_autofree gchar *root = make_resolver_root ("wyl-macos-foreign-XXXXXX");
  g_autofree gchar *path = g_build_filename (root, "owned", NULL);
  g_autofree gchar *other = g_build_filename (root, "other", NULL);
  g_assert_true (g_file_set_contents (path, "x", 1, NULL));
  g_assert_true (g_file_set_contents (other, "y", 1, NULL));
  gint root_fd = open (root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  g_assert_cmpint (root_fd, >=, 0);
  gint fd = open (path, O_RDONLY | O_CLOEXEC);
  g_assert_cmpint (fd, >=, 0);
  const uid_t self = geteuid ();
  struct stat status;
  g_assert_cmpint (fstatat (root_fd, "owned", &status, AT_SYMLINK_NOFOLLOW),
      ==, 0);
  g_assert_cmpuint (status.st_uid, ==, self);

  foreign_owner_arm_at (root_fd, "owned");
  g_assert_cmpint (fstatat (root_fd, "owned", &status, AT_SYMLINK_NOFOLLOW),
      ==, 0);
  if (status.st_uid == self)
    g_error ("darwin-foreign-owner is not interposing fstatat");
  g_assert_cmpuint (status.st_uid, ==, self + 1);
  g_assert_cmpint (fstat (fd, &status), ==, 0);
  g_assert_cmpuint (status.st_uid, ==, self + 1);
  g_assert_cmpint (stat (path, &status), ==, 0);
  g_assert_cmpuint (status.st_uid, ==, self + 1);
  g_assert_cmpint (lstat (path, &status), ==, 0);
  g_assert_cmpuint (status.st_uid, ==, self + 1);
  /* Another inode is untouched. */
  g_assert_cmpint (stat (other, &status), ==, 0);
  g_assert_cmpuint (status.st_uid, ==, self);

  wyl_test_foreign_owner_disarm ();
  g_assert_cmpint (fstat (fd, &status), ==, 0);
  g_assert_cmpuint (status.st_uid, ==, self);
  g_assert_cmpint (close (fd), ==, 0);
  g_assert_cmpint (close (root_fd), ==, 0);
  remove_tree (root);
}

/* The evidence pair: refused at open against geteuid (), and after open
 * against the owner it pinned. */
static void
test_foreign_owner_evidence_pair (void)
{
  WitnessFixture f;
  witness_fixture_init (&f, "graph-foreign-pair", operation_uuid);
  WylFactGraphProvisionedPair *pair = NULL;

  g_test_message ("before open");
  foreign_owner_arm_at (f.graph.graph_fd, "facts.duckdb");
  g_assert_cmpint
    (wyl_fact_graph_directory_open_darwin_provisioned_pair_exact_with_evidence
        (&f.graph, operation_uuid, &f.evidence, &pair), ==, WYRELOG_E_POLICY);
  g_assert_null (pair);
  wyl_test_foreign_owner_disarm ();
  g_assert_cmpint
    (wyl_fact_graph_directory_open_darwin_provisioned_pair_exact_with_evidence
        (&f.graph, operation_uuid, &f.evidence, &pair), ==, WYRELOG_E_OK);

  /* After open both the pair's own check against its pinned owner and the
   * named main's stat_matches (owner against geteuid ()) refuse; this case
   * pins neither alone. */
  g_test_message ("after open");
  foreign_owner_arm_at (f.graph.graph_fd, "facts.duckdb");
  g_assert_cmpint (wyl_fact_graph_provisioned_pair_revalidate (pair), ==,
      WYRELOG_E_POLICY);
  wyl_test_foreign_owner_disarm ();
  g_assert_cmpint (wyl_fact_graph_provisioned_pair_revalidate (pair), ==,
      WYRELOG_E_OK);
  wyl_fact_graph_provisioned_pair_free (pair);
  witness_fixture_clear (&f);
}

/* The provisioned restore witness in SLOT, over the old main at NAME. */
static void
foreign_owner_witness (WitnessFixture *f, const gchar *name,
    WylFactGraphProvisionedRestoreSlot slot)
{
  g_test_message ("before open");
  foreign_owner_arm_at (f->graph.graph_fd, name);
  assert_witness_open_refused (f, &f->evidence, &f->old_main, slot,
      WYRELOG_E_POLICY);
  wyl_test_foreign_owner_disarm ();
  WylFactGraphProvisionedRestoreWitness *witness = NULL;
  g_assert_cmpint (witness_open (f, &f->evidence, &f->old_main, slot,
      &witness), ==, WYRELOG_E_OK);

  g_test_message ("after open");
  foreign_owner_arm_at (f->graph.graph_fd, name);
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &f->graph), ==, WYRELOG_E_POLICY);
  wyl_test_foreign_owner_disarm ();
  g_assert_cmpint (wyl_fact_graph_provisioned_restore_witness_revalidate
        (witness, &f->graph), ==, WYRELOG_E_OK);
  wyl_fact_graph_provisioned_restore_witness_free (witness);
}

static void
test_foreign_owner_ready_main_witness (void)
{
  WitnessFixture f;
  witness_fixture_init (&f, "graph-foreign-ready", operation_uuid);
  foreign_owner_witness (&f, "facts.duckdb",
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN);
  witness_fixture_clear (&f);
}

static void
test_foreign_owner_rollback_witness (void)
{
  WitnessFixture f;
  witness_fixture_init (&f, "graph-foreign-rollback", operation_uuid);
  g_autofree gchar *rollback = g_strdup_printf ("restore-%s.duckdb.superseded",
          witness_restore_uuid);
  witness_rename (&f, "facts.duckdb", rollback);
  foreign_owner_witness (&f, rollback,
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK);
  witness_fixture_clear (&f);
}

/* The restore inventory over an open evidence pair: a foreign main falls to
 * the pair's revalidation against its pinned owner, a foreign stage or
 * lock to the capture's own check against geteuid (). */
static void
test_foreign_owner_restore_inventory (void)
{
  WitnessFixture f;
  witness_fixture_init (&f, "graph-foreign-inventory", operation_uuid);
  WylFactRootWriterLease *lease = NULL;
  g_assert_cmpint (wyl_fact_root_writer_lease_acquire (f.root, &lease), ==,
      WYRELOG_E_OK);
  const WylFactArtifactInventoryIdentity stage = live_space_stage (&f);
  witness_create_extra_file (&f, "facts.duckdb.lock", 0600);
  WylFactArtifactTransitionNames names = { 0 };
  g_assert_cmpint (wyl_fact_artifact_transition_names_derive
        (witness_restore_uuid, &names), ==, WYRELOG_E_OK);
  WylFactGraphProvisionedPair *pair = NULL;
  g_assert_cmpint
    (wyl_fact_graph_directory_open_darwin_provisioned_pair_exact_with_evidence
        (&f.graph, operation_uuid, &f.evidence, &pair), ==, WYRELOG_E_OK);
  assert_restore_inventory_ok (&f, lease, pair, &stage, &f.old_main);
  const gchar *const entries[] = {
    "facts.duckdb", names.stage, "facts.duckdb.lock",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (entries); i++) {
    foreign_owner_arm_at (f.graph.graph_fd, entries[i]);
    assert_restore_inventory_refused (&f, lease, pair, &stage, &f.old_main,
        entries[i]);
    wyl_test_foreign_owner_disarm ();
    assert_restore_inventory_ok (&f, lease, pair, &stage, &f.old_main);
  }
  wyl_fact_artifact_transition_names_clear (&names);
  wyl_fact_graph_provisioned_pair_free (pair);
  wyl_fact_root_writer_lease_release (lease);
  witness_fixture_clear (&f);
}

/* The graph directory: refused at open, and after open by the revalidation
 * every directory operation starts with (here the anchor's). */
static void
test_foreign_owner_graph_directory (void)
{
  WitnessFixture f;
  witness_fixture_init (&f, "graph-foreign-directory", operation_uuid);
  struct stat status;
  g_assert_cmpint (fstat (f.graph.graph_fd, &status), ==, 0);
  const guint64 device = (guint64) status.st_dev;
  const guint64 inode = (guint64) status.st_ino;
  WylFactGraphDirectory again = WYL_FACT_GRAPH_DIRECTORY_INIT;

  g_test_message ("before open");
  wyl_test_foreign_owner_arm (device, inode);
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&f.resolver,
      &f.locator, FALSE, &again), ==, WYRELOG_E_POLICY);
  wyl_test_foreign_owner_disarm ();
  g_assert_cmpint (wyl_fact_graph_resolver_open_directory (&f.resolver,
      &f.locator, FALSE, &again), ==, WYRELOG_E_OK);
  wyl_fact_graph_directory_clear (&again);

  g_test_message ("after open");
  wyl_test_foreign_owner_arm (device, inode);
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&f.graph,
      operation_uuid, &f.evidence, device), ==, WYRELOG_E_POLICY);
  wyl_test_foreign_owner_disarm ();
  g_assert_cmpint (wyl_fact_graph_directory_darwin_anchor (&f.graph,
      operation_uuid, &f.evidence, device), ==, WYRELOG_E_OK);
  witness_fixture_clear (&f);
}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/fact/macos-object-identity/hosted-volume-contract",
      test_hosted_volume_contract);
  g_test_add_func ("/fact/macos-object-identity/anchor-observation",
      test_anchor_observation);
  g_test_add_func ("/fact/macos-object-identity/native-snapshot-mount",
      test_native_snapshot_mount);
  g_test_add_func ("/fact/macos-object-identity/remount/anchor",
      test_remount_anchor);
  g_test_add_func ("/fact/macos-object-identity/remount/witness",
      test_remount_witness);
  g_test_add_func ("/fact/macos-object-identity/remount/inventory-and-reader",
      test_remount_inventory_and_reader);
  g_test_add_func ("/fact/macos-object-identity/remount/absent-main",
      test_remount_absent_main);
  g_test_add_func (
    "/fact/macos-object-identity/remount/replacement-and-shape",
    test_remount_replacement_and_shape);
  g_test_add_func ("/fact/macos-object-identity/remount/stale-pair",
      test_remount_stale_pair);
  g_test_add_func (
    "/fact/macos-object-identity/remount/inventory-live-space",
    test_remount_inventory_live_space);
  g_test_add_func (
    "/fact/macos-object-identity/remount/consumers-live-space",
    test_remount_consumers_live_space);
  g_test_add_func ("/fact/macos-object-identity/foreign-owner/"
      "interposer-active", test_foreign_owner_interposer_active);
  g_test_add_func ("/fact/macos-object-identity/foreign-owner/evidence-pair",
      test_foreign_owner_evidence_pair);
  g_test_add_func ("/fact/macos-object-identity/foreign-owner/"
      "ready-main-witness", test_foreign_owner_ready_main_witness);
  g_test_add_func ("/fact/macos-object-identity/foreign-owner/"
      "rollback-witness", test_foreign_owner_rollback_witness);
  g_test_add_func ("/fact/macos-object-identity/foreign-owner/"
      "restore-inventory", test_foreign_owner_restore_inventory);
  g_test_add_func ("/fact/macos-object-identity/foreign-owner/"
      "graph-directory", test_foreign_owner_graph_directory);
  g_test_add_func ("/fact/macos-object-identity/restore-inventory-refusals",
      test_restore_inventory_refusals);
  g_test_add_func ("/fact/macos-object-identity/stability-and-replacement",
      test_descriptor_stability_and_replacement);
  g_test_add_func ("/fact/macos-object-identity/direct-final-contract",
      test_direct_final_contract);
  g_test_add_func ("/fact/macos-object-identity/direct-final-substitution",
      test_direct_final_substitution);
  g_test_add_func (
    "/fact/macos-object-identity/direct-final-preexisting-entries",
    test_direct_final_preexisting_entries);
  g_test_add_func (
    "/fact/macos-object-identity/provisioned-restore-witness",
    test_provisioned_restore_witness_evidence);
  g_test_add_func (
    "/fact/macos-object-identity/provisioned-restore-witness-rollback",
    test_provisioned_restore_witness_rollback);
  g_test_add_func (
    "/fact/macos-object-identity/provisioned-restore-witness-rollback-race",
    test_provisioned_restore_witness_rollback_race);
  g_test_add_func (
    "/fact/macos-object-identity/restore-replacement-evidence-capture",
    test_restore_replacement_evidence_capture);
  g_test_add_func (
    "/fact/macos-object-identity/restore-replacement-evidence-invalid",
    test_restore_replacement_evidence_invalid);
  g_test_add_func (
    "/fact/macos-object-identity/restore-replacement-evidence-pins",
    test_restore_replacement_evidence_pins);
  g_test_add_func (
    "/fact/macos-object-identity/restore-replacement-evidence-race",
    test_restore_replacement_evidence_race);
  g_test_add_func (
    "/fact/macos-object-identity/restore-replacement-evidence-compare",
    test_restore_replacement_evidence_compare);
  g_test_add_func (
    "/fact/macos-object-identity/restore-replacement-evidence-compare-race",
    test_restore_replacement_evidence_compare_race);
  g_test_add_func (
    "/fact/macos-object-identity/restore-darwin-post-publish-shape",
    test_restore_darwin_post_publish_shape);
  g_test_add_func (
    "/fact/macos-object-identity/restore-darwin-unreserved-post-publish-shape",
    test_restore_darwin_unreserved_post_publish_shape);
  g_test_add_func (
    "/fact/macos-object-identity/restore-darwin-selected-cleanup-shape",
    test_restore_darwin_selected_cleanup_shape);
  g_test_add_func (
    "/fact/macos-object-identity/restore-darwin-selected-cleanup-execute",
    test_restore_darwin_selected_cleanup_execute);
  g_test_add_func (
    "/fact/macos-object-identity/restore-darwin-published-terminal/ok",
    test_published_terminal_ok);
  g_test_add_func (
    "/fact/macos-object-identity/restore-darwin-published-terminal/grown",
    test_published_terminal_grown);
  g_test_add_func (
    "/fact/macos-object-identity/restore-darwin-published-terminal/device",
    test_published_terminal_device);
  g_test_add_func (
    "/fact/macos-object-identity/restore-darwin-published-terminal/rollback",
    test_published_terminal_rollback);
  g_test_add_func (
    "/fact/macos-object-identity/restore-darwin-published-terminal/stray",
    test_published_terminal_stray);
  g_test_add_func (
    "/fact/macos-object-identity/restore-darwin-published-terminal/extra",
    test_published_terminal_extra);
  g_test_add_func (
    "/fact/macos-object-identity/restore-darwin-published-terminal/old-lock",
    test_published_terminal_old_lock);
  g_test_add_func (
    "/fact/macos-object-identity/restore-darwin-published-terminal/links",
    test_published_terminal_links);
  g_test_add_func (
    "/fact/macos-object-identity/restore-darwin-published-terminal/substituted",
    test_published_terminal_substituted);
  g_test_add_func (
    "/fact/macos-object-identity/restore-darwin-published-terminal/evidence",
    test_published_terminal_evidence);
  g_test_add_func (
    "/fact/macos-object-identity/restore-darwin-published-terminal/invalid",
    test_published_terminal_invalid);
  g_test_add_func (
    "/fact/macos-object-identity/restore-darwin-published-terminal/authority",
    test_published_terminal_authority);
  g_test_add_func (
    "/fact/macos-object-identity/restore-darwin-published-terminal/lock-type",
    test_published_terminal_lock_type);
  return wyl_test_normalize_exit_status (g_test_run ());
}
