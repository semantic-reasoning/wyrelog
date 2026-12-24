/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#endif
#endif
#include "fact/graph-locator-private.h"
#include "fact/artifact-durability-posix-private.h"
#include "fact/artifact-stat-change-test-private.h"
#include "fact/graph-locator-darwin-private.h"
#include "fact/graph-artifact-transition-names-private.h"
#ifndef G_OS_WIN32
#include "fact/graph-provisioned-pair-internal.h"
#include "fact/root-writer-lease-private.h"
#endif
#include "wyl-id-private.h"

#include <string.h>

#ifdef G_OS_WIN32
#include <windows.h>
#endif

#ifndef G_OS_WIN32
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

static const gchar base32hex_digits[] = "0123456789abcdefghijklmnopqrstuv";

static gchar *
try_strdup (const gchar *value)
{
  gsize len = strlen (value);
  gchar *copy = g_try_malloc (len + 1);
  if (copy != NULL)
    memcpy (copy, value, len + 1);
  return copy;
}

gboolean
wyl_fact_graph_owner_mode_is_secure_for_test (guint32 mode, guint64 owner,
    guint64 expected_owner, guint32 expected_mode)
{
  return owner == expected_owner && (mode & 07777u) == expected_mode;
}

wyrelog_error_t
wyl_fact_graph_component_encode (const gchar *value, gchar **out_component)
{
  if (out_component != NULL)
    *out_component = NULL;
  if (value == NULL || out_component == NULL || !g_utf8_validate (value, -1,
      NULL))
    return WYRELOG_E_INVALID;

  gsize len = strlen (value);
  if (len > (G_MAXSIZE - 4) / 8)
    return WYRELOG_E_NOMEM;
  gsize encoded_len = 3 + (len * 8 + 4) / 5;
  gchar *component = g_try_malloc (encoded_len + 1);
  if (component == NULL)
    return WYRELOG_E_NOMEM;

  memcpy (component, "v1-", 3);
  gsize output = 3;
  guint32 buffer = 0;
  guint bits = 0;
  for (gsize i = 0; i < len; i++) {
    buffer = (buffer << 8) | (guchar) value[i];
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      component[output++] = base32hex_digits[(buffer >> bits) & 0x1f];
    }
    buffer &= bits == 0 ? 0 : (1u << bits) - 1;
  }
  if (bits != 0)
    component[output++] = base32hex_digits[(buffer << (5 - bits)) & 0x1f];
  g_assert (output == encoded_len);
  component[output] = '\0';
  *out_component = component;
  return WYRELOG_E_OK;
}

static gint
base32hex_value (gchar c)
{
  if (c >= '0' && c <= '9')
    return c - '0';
  if (c >= 'a' && c <= 'v')
    return 10 + c - 'a';
  return -1;
}

wyrelog_error_t
wyl_fact_graph_component_decode (const gchar *component, gchar **out_value)
{
  if (out_value != NULL)
    *out_value = NULL;
  if (component == NULL || out_value == NULL
      || !g_str_has_prefix (component, "v1-"))
    return WYRELOG_E_INVALID;

  gsize encoded_len = strlen (component + 3);
  gsize remainder = encoded_len % 8;
  if (remainder != 0 && remainder != 2 && remainder != 4
      && remainder != 5 && remainder != 7)
    return WYRELOG_E_INVALID;
  gsize value_len = (encoded_len / 8) * 5 + (remainder * 5) / 8;
  gchar *value = g_try_malloc (value_len + 1);
  if (value == NULL)
    return WYRELOG_E_NOMEM;

  gsize output = 0;
  guint32 buffer = 0;
  guint bits = 0;
  for (gsize i = 0; i < encoded_len; i++) {
    gint digit = base32hex_value (component[3 + i]);
    if (digit < 0) {
      g_free (value);
      return WYRELOG_E_INVALID;
    }
    buffer = (buffer << 5) | (guint32) digit;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      guchar byte = (guchar) ((buffer >> bits) & 0xff);
      if (byte == '\0') {
        g_free (value);
        return WYRELOG_E_INVALID;
      }
      value[output++] = (gchar) byte;
    }
    buffer &= bits == 0 ? 0 : (1u << bits) - 1;
  }
  if (buffer != 0 || output != value_len) {
    g_free (value);
    return WYRELOG_E_INVALID;
  }
  value[value_len] = '\0';
  if (!g_utf8_validate (value, value_len, NULL)) {
    g_free (value);
    return WYRELOG_E_INVALID;
  }
  *out_value = value;
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_fact_graph_locator_init (WylFactGraphLocator *locator,
    const gchar *tenant_id, const gchar *graph_id)
{
  if (locator == NULL)
    return WYRELOG_E_INVALID;
  *locator = (WylFactGraphLocator) {
    0
  };

  wyrelog_error_t rc = wyl_fact_graph_component_encode (tenant_id,
          &locator->tenant_component);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_component_encode (graph_id, &locator->graph_component);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_graph_locator_clear (locator);
    return rc;
  }
  locator->version = WYL_FACT_GRAPH_PATH_VERSION;
  return WYRELOG_E_OK;
}

void
wyl_fact_graph_locator_clear (WylFactGraphLocator *locator)
{
  if (locator == NULL)
    return;
  g_clear_pointer (&locator->tenant_component, g_free);
  g_clear_pointer (&locator->graph_component, g_free);
  locator->version = 0;
}

static gboolean
component_is_canonical (const gchar *component)
{
  g_autofree gchar *decoded = NULL;
  g_autofree gchar *encoded = NULL;
  return wyl_fact_graph_component_decode (component, &decoded) == WYRELOG_E_OK
         && wyl_fact_graph_component_encode (decoded, &encoded) == WYRELOG_E_OK
         && g_strcmp0 (component, encoded) == 0;
}

static gboolean
locator_is_valid (const WylFactGraphLocator *locator)
{
  return locator != NULL && locator->version == WYL_FACT_GRAPH_PATH_VERSION
         && component_is_canonical (locator->tenant_component)
         && component_is_canonical (locator->graph_component);
}

gchar *
wyl_fact_graph_locator_relative_dir (const WylFactGraphLocator *locator)
{
  if (!locator_is_valid (locator))
    return NULL;
  return g_build_path ("/", locator->tenant_component,
             locator->graph_component, NULL);
}

gchar *
wyl_fact_graph_locator_descriptive_path (const gchar *fact_root,
    const WylFactGraphLocator *locator)
{
  if (fact_root == NULL || fact_root[0] == '\0' || !locator_is_valid (locator))
    return NULL;
  return g_build_filename (fact_root, locator->tenant_component,
             locator->graph_component, NULL);
}

gboolean
wyl_fact_graph_relative_path_is_valid (const gchar *value)
{
  if (value == NULL || value[0] == '\0' || strchr (value, '/') == NULL
      || g_path_is_absolute (value)
      || strchr (value, '\\') != NULL || strchr (value, ':') != NULL)
    return FALSE;
  g_auto (GStrv) components = g_strsplit (value, "/", -1);
  if (components == NULL)
    return FALSE;
  for (gsize i = 0; components[i] != NULL; i++) {
    if (components[i][0] == '\0' || g_strcmp0 (components[i], ".") == 0
        || g_strcmp0 (components[i], "..") == 0)
      return FALSE;
  }
  return TRUE;
}

#ifndef G_OS_WIN32
static wyrelog_error_t
errno_to_resolver_error (gint error_number)
{
  if (error_number == ENOENT)
    return WYRELOG_E_NOT_FOUND;
  if (error_number == EBUSY || error_number == ETXTBSY)
    return WYRELOG_E_BUSY;
  if (error_number == ELOOP || error_number == ENOTDIR
      || error_number == EACCES || error_number == EPERM)
    return WYRELOG_E_POLICY;
  return WYRELOG_E_IO;
}

static gboolean
name_is_safe (const gchar *name)
{
  return name != NULL && name[0] != '\0' && strcmp (name, ".") != 0
         && strcmp (name, "..") != 0 && strchr (name, '/') == NULL
         && strchr (name, '\\') == NULL;
}

static gboolean
provisioning_stage_name_is_canonical (const gchar *name)
{
  static const gchar prefix[] = "provision-";
  static const gchar suffix[] = ".sqlite";
  if (!name_is_safe (name) || !g_str_has_prefix (name, prefix)
      || !g_str_has_suffix (name, suffix))
    return FALSE;
  gsize name_len = strlen (name);
  gsize prefix_len = sizeof prefix - 1;
  gsize suffix_len = sizeof suffix - 1;
  if (name_len != prefix_len + WYL_ID_STRING_LEN + suffix_len)
    return FALSE;
  gchar uuid[WYL_ID_STRING_BUF];
  memcpy (uuid, name + prefix_len, WYL_ID_STRING_LEN);
  uuid[WYL_ID_STRING_LEN] = '\0';
  wyl_id_t id;
  if (wyl_id_parse (uuid, &id) != WYRELOG_E_OK)
    return FALSE;
  gchar canonical[WYL_ID_STRING_BUF];
  return wyl_id_format (&id, canonical, sizeof canonical) == WYRELOG_E_OK
         && memcmp (canonical, uuid, WYL_ID_STRING_LEN) == 0;
}

static wyrelog_error_t
provisioning_stage_name_from_operation (const gchar *operation_uuid,
    gchar **out_stage_basename)
{
  if (out_stage_basename != NULL)
    *out_stage_basename = NULL;
  if (operation_uuid == NULL || out_stage_basename == NULL)
    return WYRELOG_E_INVALID;
  wyl_id_t id;
  gchar canonical[WYL_ID_STRING_BUF];
  if (wyl_id_parse (operation_uuid, &id) != WYRELOG_E_OK
      || wyl_id_format (&id, canonical, sizeof canonical) != WYRELOG_E_OK
      || g_strcmp0 (operation_uuid, canonical) != 0)
    return WYRELOG_E_INVALID;
  gchar *name = g_strdup_printf ("provision-%s.sqlite", canonical);
  if (name == NULL)
    return WYRELOG_E_NOMEM;
  if (!provisioning_stage_name_is_canonical (name)) {
    g_free (name);
    return WYRELOG_E_INTERNAL;
  }
  *out_stage_basename = name;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
validate_fd (gint fd, gboolean directory, mode_t expected_mode,
    guint64 *out_device, guint64 *out_inode)
{
  struct stat st;
  if (fstat (fd, &st) != 0)
    return WYRELOG_E_IO;
  if ((directory && !S_ISDIR (st.st_mode))
      || (!directory && !S_ISREG (st.st_mode))
      || !wyl_fact_graph_owner_mode_is_secure_for_test ((guint32) st.st_mode,
      (guint64) st.st_uid, (guint64) geteuid (), expected_mode))
    return WYRELOG_E_POLICY;
  if (out_device != NULL)
    *out_device = (guint64) st.st_dev;
  if (out_inode != NULL)
    *out_inode = (guint64) st.st_ino;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
validate_regular_fd (gint fd, mode_t expected_mode, guint64 *out_device,
    guint64 *out_inode, guint64 *out_size)
{
  struct stat st;
  if (fstat (fd, &st) != 0)
    return WYRELOG_E_IO;
  if (!S_ISREG (st.st_mode) || st.st_nlink != 1
      || !wyl_fact_graph_owner_mode_is_secure_for_test ((guint32) st.st_mode,
      (guint64) st.st_uid, (guint64) geteuid (), expected_mode))
    return WYRELOG_E_POLICY;
  if (out_device != NULL)
    *out_device = (guint64) st.st_dev;
  if (out_inode != NULL)
    *out_inode = (guint64) st.st_ino;
  if (out_size != NULL)
    *out_size = (guint64) st.st_size;
  return WYRELOG_E_OK;
}

static gboolean
stat_matches (const struct stat *st, guint64 device, guint64 inode,
    gboolean directory, mode_t expected_mode)
{
  return ((directory && S_ISDIR (st->st_mode))
         || (!directory && S_ISREG (st->st_mode)))
         && wyl_fact_graph_owner_mode_is_secure_for_test ((guint32) st->st_mode,
             (guint64) st->st_uid, (guint64) geteuid (), expected_mode)
         && (guint64) st->st_dev == device && (guint64) st->st_ino == inode;
}

static wyrelog_error_t
validate_fd_exact (gint fd, gboolean directory, mode_t expected_mode,
    guint64 device, guint64 inode)
{
  guint64 current_device = 0;
  guint64 current_inode = 0;
  wyrelog_error_t rc = validate_fd (fd, directory, expected_mode,
          &current_device, &current_inode);
  if (rc != WYRELOG_E_OK)
    return rc;
  return current_device == device && current_inode == inode ?
         WYRELOG_E_OK : WYRELOG_E_POLICY;
}

static wyrelog_error_t validate_name_length (gint parent_fd,
    const gchar * name);

static wyrelog_error_t
open_relative_regular_at (gint root_fd, const gchar *relative_path,
    WylFactGraphRegularFile *out_file)
{
  if (out_file != NULL)
    *out_file = (WylFactGraphRegularFile) WYL_FACT_GRAPH_REGULAR_FILE_INIT;
  if (root_fd < 0 || out_file == NULL
      || !wyl_fact_graph_relative_path_is_valid (relative_path))
    return WYRELOG_E_INVALID;
  gint current = dup (root_fd);
  if (current < 0)
    return WYRELOG_E_IO;
  g_auto (GStrv) components = g_strsplit (relative_path, "/", -1);
  if (components == NULL) {
    close (current);
    return WYRELOG_E_NOMEM;
  }
  if (fcntl (current, F_SETFD, FD_CLOEXEC) != 0) {
    close (current);
    return WYRELOG_E_IO;
  }
  wyrelog_error_t rc = WYRELOG_E_OK;
  for (gsize i = 0; rc == WYRELOG_E_OK && components[i + 1] != NULL; i++) {
    rc = validate_name_length (current, components[i]);
    if (rc != WYRELOG_E_OK)
      break;
    gint next = openat (current, components[i],
            O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (next < 0) {
      rc = errno_to_resolver_error (errno);
      break;
    }
    close (current);
    current = next;
  }
  if (rc == WYRELOG_E_OK) {
    const gchar *basename = components[0];
    for (gsize i = 1; components[i] != NULL; i++)
      basename = components[i];
    rc = validate_name_length (current, basename);
    if (rc == WYRELOG_E_OK) {
      struct stat before;
      if (fstatat (current, basename, &before, AT_SYMLINK_NOFOLLOW) != 0)
        rc = errno_to_resolver_error (errno);
      else if (!S_ISREG (before.st_mode) || before.st_nlink != 1
          || !wyl_fact_graph_owner_mode_is_secure_for_test (
            (guint32) before.st_mode, (guint64) before.st_uid,
            (guint64) geteuid (), 0600))
        rc = WYRELOG_E_POLICY;
      else {
        gint fd = openat (current, basename,
                O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0)
          rc = errno_to_resolver_error (errno);
        else {
          guint64 device = 0;
          guint64 inode = 0;
          guint64 size_bytes = 0;
          rc = validate_regular_fd (fd, 0600, &device, &inode, &size_bytes);
          struct stat after;
          if (rc == WYRELOG_E_OK
              && (fstatat (current, basename, &after, AT_SYMLINK_NOFOLLOW) != 0
              || !stat_matches (&before, device, inode, FALSE, 0600)
              || !stat_matches (&after, device, inode, FALSE, 0600)
              || (guint64) before.st_size != size_bytes))
            rc = WYRELOG_E_POLICY;
          if (rc == WYRELOG_E_OK) {
            out_file->fd = fd;
            out_file->device = device;
            out_file->inode = inode;
            out_file->size_bytes = size_bytes;
          } else
            close (fd);
        }
      }
    }
  }
  close (current);
  if (rc != WYRELOG_E_OK)
    wyl_fact_graph_regular_file_clear (out_file);
  return rc;
}

static wyrelog_error_t
open_absolute_directory (const gchar *path, gint *out_fd)
{
  *out_fd = -1;
  if (!g_path_is_absolute (path))
    return WYRELOG_E_INVALID;

  gint current = open (G_DIR_SEPARATOR_S,
          O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (current < 0)
    return WYRELOG_E_IO;
  g_auto (GStrv) components = g_strsplit (path, G_DIR_SEPARATOR_S, -1);
  for (gsize i = 0; components[i] != NULL; i++) {
    if (components[i][0] == '\0')
      continue;
    if (strcmp (components[i], ".") == 0 || strcmp (components[i], "..") == 0) {
      close (current);
      return WYRELOG_E_INVALID;
    }
    gint next = openat (current, components[i],
            O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (next < 0) {
      wyrelog_error_t rc = errno_to_resolver_error (errno);
      close (current);
      return rc;
    }
    close (current);
    current = next;
  }
  *out_fd = current;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
resolver_revalidate (const gchar *path, guint64 device, guint64 inode,
    gint *out_current_fd)
{
  gint fd = -1;
  wyrelog_error_t rc = open_absolute_directory (path, &fd);
  if (rc != WYRELOG_E_OK)
    return rc == WYRELOG_E_NOT_FOUND ? WYRELOG_E_POLICY : rc;
  guint64 current_device = 0;
  guint64 current_inode = 0;
  rc = validate_fd (fd, TRUE, 0700, &current_device, &current_inode);
  if (rc == WYRELOG_E_OK
      && (current_device != device || current_inode != inode))
    rc = WYRELOG_E_POLICY;
  if (rc != WYRELOG_E_OK || out_current_fd == NULL)
    close (fd);
  else
    *out_current_fd = fd;
  return rc;
}

wyrelog_error_t
wyl_fact_graph_resolver_open (const gchar *fact_root,
    WylFactGraphResolver *out_resolver)
{
  if (out_resolver == NULL)
    return WYRELOG_E_INVALID;
  *out_resolver = (WylFactGraphResolver) WYL_FACT_GRAPH_RESOLVER_INIT;
  if (fact_root == NULL || fact_root[0] == '\0')
    return WYRELOG_E_INVALID;

  gint fd = -1;
  wyrelog_error_t rc = open_absolute_directory (fact_root, &fd);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = validate_fd (fd, TRUE, 0700, &out_resolver->device,
          &out_resolver->inode);
  if (rc != WYRELOG_E_OK) {
    close (fd);
    return rc;
  }
  out_resolver->path = try_strdup (fact_root);
  if (out_resolver->path == NULL) {
    close (fd);
    return WYRELOG_E_NOMEM;
  }
  out_resolver->fd = fd;
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_fact_graph_resolver_revalidate (WylFactGraphResolver *resolver)
{
  if (resolver == NULL || resolver->fd < 0 || resolver->path == NULL)
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = validate_fd_exact (resolver->fd, TRUE, 0700,
          resolver->device, resolver->inode);
  if (rc == WYRELOG_E_OK)
    rc = resolver_revalidate (resolver->path, resolver->device,
            resolver->inode, NULL);
  return rc;
}

void
wyl_fact_graph_resolver_clear (WylFactGraphResolver *resolver)
{
  if (resolver == NULL)
    return;
  if (resolver->fd >= 0)
    close (resolver->fd);
  g_free (resolver->path);
  *resolver = (WylFactGraphResolver) WYL_FACT_GRAPH_RESOLVER_INIT;
}

void
wyl_fact_graph_regular_file_clear (WylFactGraphRegularFile *file)
{
  if (file == NULL)
    return;
#ifdef G_OS_WIN32
  if (handle_is_valid (file->handle))
    CloseHandle (file->handle);
  file->handle = NULL;
  memset (&file->identity, 0, sizeof file->identity);
#else
  if (file->fd >= 0)
    close (file->fd);
  file->fd = -1;
  file->device = 0;
  file->inode = 0;
#endif
  file->size_bytes = 0;
}

void wyl_fact_graph_resolver_set_checkpoint_for_test
  (WylFactGraphResolver * resolver,
    wyrelog_error_t (*checkpoint) (const gchar * point, gpointer user_data),
    gpointer user_data)
{
  if (resolver == NULL)
    return;
  resolver->checkpoint = checkpoint;
  resolver->checkpoint_data = user_data;
}

static wyrelog_error_t
validate_name_length (gint parent_fd, const gchar *name)
{
  errno = 0;
  long name_max = fpathconf (parent_fd, _PC_NAME_MAX);
  if (name_max < 0)
    return WYRELOG_E_IO;
  return strlen (name) <= (gsize) name_max ? WYRELOG_E_OK : WYRELOG_E_POLICY;
}

static wyrelog_error_t
open_or_create_dir (gint parent_fd, const gchar *name, gboolean create,
    gint *out_fd, guint64 *out_device, guint64 *out_inode,
    wyrelog_error_t (*checkpoint) (const gchar *point, gpointer user_data),
    gpointer checkpoint_data, const gchar *checkpoint_name)
{
  *out_fd = -1;
  wyrelog_error_t rc = validate_name_length (parent_fd, name);
  if (rc != WYRELOG_E_OK)
    return rc;
  gint fd = openat (parent_fd, name,
          O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0 && errno == ENOENT && create) {
    if (mkdirat (parent_fd, name, 0700) != 0 && errno != EEXIST)
      return errno_to_resolver_error (errno);
    if (!wyl_fact_artifact_durability_sync_fd_proven (parent_fd))
      return WYRELOG_E_IO;
    fd = openat (parent_fd, name,
            O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  }
  if (fd < 0)
    return errno_to_resolver_error (errno);
  rc = validate_fd (fd, TRUE, 0700, out_device, out_inode);
  if (rc != WYRELOG_E_OK) {
    close (fd);
    return rc;
  }
  if (checkpoint != NULL) {
    rc = checkpoint (checkpoint_name, checkpoint_data);
    if (rc != WYRELOG_E_OK) {
      close (fd);
      return rc;
    }
  }
  struct stat named;
  if (fstatat (parent_fd, name, &named, AT_SYMLINK_NOFOLLOW) != 0
      || !stat_matches (&named, *out_device, *out_inode, TRUE, 0700)) {
    close (fd);
    return WYRELOG_E_POLICY;
  }
  *out_fd = fd;
  return WYRELOG_E_OK;
}

static wyrelog_error_t directory_revalidate (WylFactGraphDirectory * directory);

wyrelog_error_t
wyl_fact_graph_resolver_open_directory (WylFactGraphResolver *resolver,
    const WylFactGraphLocator *locator, gboolean create,
    WylFactGraphDirectory *out_directory)
{
  if (out_directory == NULL)
    return WYRELOG_E_INVALID;
  *out_directory = (WylFactGraphDirectory) WYL_FACT_GRAPH_DIRECTORY_INIT;
  if (resolver == NULL || resolver->fd < 0 || resolver->path == NULL
      || !locator_is_valid (locator))
    return WYRELOG_E_INVALID;

  gint current_root = -1;
  wyrelog_error_t rc = resolver_revalidate (resolver->path, resolver->device,
          resolver->inode, &current_root);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (resolver->checkpoint != NULL) {
    rc = resolver->checkpoint ("root-opened", resolver->checkpoint_data);
    if (rc != WYRELOG_E_OK) {
      close (current_root);
      return rc;
    }
  }
  rc = resolver_revalidate (resolver->path, resolver->device,
          resolver->inode, NULL);
  if (rc != WYRELOG_E_OK) {
    close (current_root);
    return rc;
  }
  gint tenant_fd = -1;
  guint64 tenant_device = 0;
  guint64 tenant_inode = 0;
  rc = open_or_create_dir (current_root, locator->tenant_component, create,
          &tenant_fd, &tenant_device, &tenant_inode, resolver->checkpoint,
          resolver->checkpoint_data, "tenant-opened");
  if (rc != WYRELOG_E_OK) {
    close (current_root);
    return rc;
  }
  gint graph_fd = -1;
  guint64 graph_device = 0;
  guint64 graph_inode = 0;
  rc = open_or_create_dir (tenant_fd, locator->graph_component, create,
          &graph_fd, &graph_device, &graph_inode, resolver->checkpoint,
          resolver->checkpoint_data, "graph-opened");
  if (rc != WYRELOG_E_OK) {
    close (tenant_fd);
    close (current_root);
    return rc;
  }

  out_directory->root_path = try_strdup (resolver->path);
  out_directory->tenant_component = try_strdup (locator->tenant_component);
  out_directory->graph_component = try_strdup (locator->graph_component);
  if (out_directory->root_path == NULL
      || out_directory->tenant_component == NULL
      || out_directory->graph_component == NULL) {
    close (graph_fd);
    close (tenant_fd);
    close (current_root);
    wyl_fact_graph_directory_clear (out_directory);
    return WYRELOG_E_NOMEM;
  }
  out_directory->root_fd = current_root;
  out_directory->tenant_fd = tenant_fd;
  out_directory->graph_fd = graph_fd;
  out_directory->root_device = resolver->device;
  out_directory->root_inode = resolver->inode;
  out_directory->tenant_device = tenant_device;
  out_directory->tenant_inode = tenant_inode;
  out_directory->graph_device = graph_device;
  out_directory->graph_inode = graph_inode;
  out_directory->checkpoint = resolver->checkpoint;
  out_directory->checkpoint_data = resolver->checkpoint_data;
  rc = directory_revalidate (out_directory);
  if (rc != WYRELOG_E_OK)
    wyl_fact_graph_directory_clear (out_directory);
  return rc;
}

wyrelog_error_t
wyl_fact_graph_resolver_open_relative_regular (WylFactGraphResolver *resolver,
    const gchar *relative_path, WylFactGraphRegularFile *out_file)
{
  if (out_file != NULL)
    *out_file = (WylFactGraphRegularFile) WYL_FACT_GRAPH_REGULAR_FILE_INIT;
  if (resolver == NULL || resolver->fd < 0 || resolver->path == NULL
      || out_file == NULL)
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = wyl_fact_graph_resolver_revalidate (resolver);
  if (rc == WYRELOG_E_OK)
    rc = open_relative_regular_at (resolver->fd, relative_path, out_file);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_resolver_revalidate (resolver);
  if (rc != WYRELOG_E_OK)
    wyl_fact_graph_regular_file_clear (out_file);
  return rc;
}

void
wyl_fact_graph_directory_clear (WylFactGraphDirectory *directory)
{
  if (directory == NULL)
    return;
  if (directory->graph_fd >= 0)
    close (directory->graph_fd);
  if (directory->tenant_fd >= 0)
    close (directory->tenant_fd);
  if (directory->root_fd >= 0)
    close (directory->root_fd);
  g_free (directory->root_path);
  g_free (directory->tenant_component);
  g_free (directory->graph_component);
  *directory = (WylFactGraphDirectory) WYL_FACT_GRAPH_DIRECTORY_INIT;
}

static wyrelog_error_t
directory_revalidate (WylFactGraphDirectory *directory)
{
  if (directory == NULL || directory->root_fd < 0 || directory->tenant_fd < 0
      || directory->graph_fd < 0)
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = resolver_revalidate (directory->root_path,
          directory->root_device, directory->root_inode, NULL);
  if (rc != WYRELOG_E_OK)
    return rc;
  rc = validate_fd_exact (directory->root_fd, TRUE, 0700,
          directory->root_device, directory->root_inode);
  if (rc == WYRELOG_E_OK)
    rc = validate_fd_exact (directory->tenant_fd, TRUE, 0700,
            directory->tenant_device, directory->tenant_inode);
  if (rc == WYRELOG_E_OK)
    rc = validate_fd_exact (directory->graph_fd, TRUE, 0700,
            directory->graph_device, directory->graph_inode);
  if (rc != WYRELOG_E_OK)
    return rc;
  struct stat named;
  if (fstatat (directory->root_fd, directory->tenant_component, &named,
      AT_SYMLINK_NOFOLLOW) != 0
      || !stat_matches (&named, directory->tenant_device,
      directory->tenant_inode, TRUE, 0700))
    return WYRELOG_E_POLICY;
  if (fstatat (directory->tenant_fd, directory->graph_component, &named,
      AT_SYMLINK_NOFOLLOW) != 0
      || !stat_matches (&named, directory->graph_device,
      directory->graph_inode, TRUE, 0700))
    return WYRELOG_E_POLICY;
  return WYRELOG_E_OK;
}

gchar *
wyl_fact_graph_directory_descriptive_path (const WylFactGraphDirectory
    *directory)
{
  if (directory == NULL || directory->root_path == NULL)
    return NULL;
  return g_build_filename (directory->root_path, directory->tenant_component,
             directory->graph_component, NULL);
}

gchar *
wyl_fact_graph_directory_descriptive_file (const WylFactGraphDirectory
    *directory, const gchar *basename)
{
  if (!name_is_safe (basename))
    return NULL;
  g_autofree gchar *path =
      wyl_fact_graph_directory_descriptive_path (directory);
  return path == NULL ? NULL : g_build_filename (path, basename, NULL);
}

wyrelog_error_t
wyl_fact_graph_directory_open_file (WylFactGraphDirectory *directory,
    const gchar *basename, gboolean writable, gint *out_fd)
{
  if (out_fd != NULL)
    *out_fd = -1;
  if (out_fd == NULL || !name_is_safe (basename))
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = directory_revalidate (directory);
  if (rc == WYRELOG_E_OK)
    rc = validate_name_length (directory->graph_fd, basename);
  if (rc != WYRELOG_E_OK)
    return rc;

  struct stat before;
  if (fstatat (directory->graph_fd, basename, &before,
      AT_SYMLINK_NOFOLLOW) != 0)
    return errno_to_resolver_error (errno);
  if (!S_ISREG (before.st_mode) || before.st_nlink != 1)
    return WYRELOG_E_POLICY;
  gint fd = openat (directory->graph_fd, basename,
          (writable ? O_RDWR : O_RDONLY) | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
    return errno_to_resolver_error (errno);
  if (directory->checkpoint != NULL) {
    rc = directory->checkpoint ("file-opened", directory->checkpoint_data);
    if (rc != WYRELOG_E_OK) {
      close (fd);
      return rc;
    }
  }
  guint64 device = 0;
  guint64 inode = 0;
  rc = validate_regular_fd (fd, 0600, &device, &inode, NULL);
  struct stat after;
  if (rc == WYRELOG_E_OK
      && (fstatat (directory->graph_fd, basename, &after,
      AT_SYMLINK_NOFOLLOW) != 0
      || !stat_matches (&before, device, inode, FALSE, 0600)
      || !stat_matches (&after, device, inode, FALSE, 0600)))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = directory_revalidate (directory);
  if (rc != WYRELOG_E_OK) {
    close (fd);
    return rc;
  }
  *out_fd = fd;
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_fact_graph_directory_secure_file_mode (WylFactGraphDirectory *directory,
    const gchar *basename)
{
  if (!name_is_safe (basename))
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = directory_revalidate (directory);
  if (rc == WYRELOG_E_OK)
    rc = validate_name_length (directory->graph_fd, basename);
  if (rc != WYRELOG_E_OK)
    return rc;
  struct stat before;
  if (fstatat (directory->graph_fd, basename, &before,
      AT_SYMLINK_NOFOLLOW) != 0)
    return errno_to_resolver_error (errno);
  if (!S_ISREG (before.st_mode) || before.st_uid != geteuid ()
      || before.st_nlink != 1)
    return WYRELOG_E_POLICY;
  gint fd = openat (directory->graph_fd, basename,
          O_RDWR | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
    return errno_to_resolver_error (errno);
  struct stat opened;
  struct stat after;
  if (fstat (fd, &opened) != 0)
    rc = WYRELOG_E_IO;
  else if (!S_ISREG (opened.st_mode) || opened.st_uid != geteuid ()
      || opened.st_dev != before.st_dev || opened.st_ino != before.st_ino)
    rc = WYRELOG_E_POLICY;
  else if (fchmod (fd, 0600) != 0 || !wyl_fact_artifact_durability_sync_fd_proven (fd))
    rc = WYRELOG_E_IO;
  else if (fstatat (directory->graph_fd, basename, &after,
      AT_SYMLINK_NOFOLLOW) != 0)
    rc = errno == ENOENT ? WYRELOG_E_POLICY : errno_to_resolver_error (errno);
  else if (after.st_dev != opened.st_dev || after.st_ino != opened.st_ino)
    rc = WYRELOG_E_POLICY;
  else
    rc = validate_regular_fd (fd, 0600, NULL, NULL, NULL);
  close (fd);
  if (rc == WYRELOG_E_OK && !wyl_fact_artifact_durability_sync_fd_proven (directory->graph_fd))
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK)
    rc = directory_revalidate (directory);
  return rc;
}

#ifdef __APPLE__
static wyrelog_error_t
darwin_final_name_revalidate (WylFactGraphDirectory *directory, gint fd,
    guint64 device, guint64 inode)
{
  struct stat named;
  struct stat held;
  if (fstatat (directory->graph_fd, "facts.duckdb", &named,
      AT_SYMLINK_NOFOLLOW) != 0)
    return errno_to_resolver_error (errno);
  if (fstat (fd, &held) != 0)
    return WYRELOG_E_IO;
  if (!stat_matches (&named, device, inode, FALSE, 0600)
      || !stat_matches (&held, device, inode, FALSE, 0600)
      || named.st_nlink != 1 || held.st_nlink != 1)
    return WYRELOG_E_POLICY;
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_fact_graph_directory_create_darwin_provisioned_final (
  WylFactGraphDirectory *directory, const gchar *operation_uuid,
  WylFactGraphDarwinOperationEvidence *out_evidence,
  WylFactGraphRegularFile *out_final)
{
  if (out_evidence != NULL)
    memset (out_evidence, 0, sizeof *out_evidence);
  if (out_final != NULL)
    *out_final = (WylFactGraphRegularFile) WYL_FACT_GRAPH_REGULAR_FILE_INIT;
  if (directory == NULL || out_evidence == NULL || out_final == NULL
      || !wyl_fact_graph_darwin_operation_uuid_is_valid (operation_uuid))
    return WYRELOG_E_INVALID;

  g_autofree gchar *stage_basename = NULL;
  wyrelog_error_t rc = provisioning_stage_name_from_operation (operation_uuid,
          &stage_basename);
  if (rc == WYRELOG_E_OK)
    rc = directory_revalidate (directory);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_darwin_volume_preflight (directory->graph_fd);
  if (rc == WYRELOG_E_OK)
    rc = validate_name_length (directory->graph_fd, stage_basename);
  if (rc == WYRELOG_E_OK)
    rc = validate_name_length (directory->graph_fd, "facts.duckdb");
  if (rc != WYRELOG_E_OK)
    return rc;

  struct stat legacy_stage;
  if (fstatat (directory->graph_fd, stage_basename, &legacy_stage,
      AT_SYMLINK_NOFOLLOW) == 0)
    return WYRELOG_E_POLICY;
  if (errno != ENOENT)
    return errno_to_resolver_error (errno);

  gint fd = openat (directory->graph_fd, "facts.duckdb",
          O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (fd < 0)
    return errno == EEXIST ? WYRELOG_E_BUSY : errno_to_resolver_error (errno);

  guint64 device = 0;
  guint64 inode = 0;
  guint64 size = 0;
  rc = validate_regular_fd (fd, 0600, &device, &inode, &size);
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("darwin-final-created",
            directory->checkpoint_data);
  if (rc == WYRELOG_E_OK && !wyl_fact_artifact_durability_sync_fd_proven (fd))
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("darwin-final-synced",
            directory->checkpoint_data);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_darwin_evidence_capture (directory->graph_fd, fd,
            operation_uuid, out_evidence);
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("darwin-evidence-captured",
            directory->checkpoint_data);
  if (rc == WYRELOG_E_OK)
    rc = directory_revalidate (directory);
  if (rc == WYRELOG_E_OK)
    rc = darwin_final_name_revalidate (directory, fd, device, inode);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_darwin_evidence_compare (directory->graph_fd, fd,
            operation_uuid, out_evidence);
  if (rc == WYRELOG_E_OK && !wyl_fact_artifact_durability_sync_fd_proven (directory->graph_fd))
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("darwin-directory-synced",
            directory->checkpoint_data);
  if (rc == WYRELOG_E_OK)
    rc = directory_revalidate (directory);
  if (rc == WYRELOG_E_OK)
    rc = darwin_final_name_revalidate (directory, fd, device, inode);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_darwin_evidence_compare (directory->graph_fd, fd,
            operation_uuid, out_evidence);
  if (rc != WYRELOG_E_OK) {
    close (fd);
    memset (out_evidence, 0, sizeof *out_evidence);
    return rc;
  }

  out_final->fd = fd;
  out_final->device = device;
  out_final->inode = inode;
  out_final->size_bytes = size;
  return WYRELOG_E_OK;
}
#endif

wyrelog_error_t
wyl_fact_graph_directory_stage_create (WylFactGraphDirectory *directory,
    const gchar *final_basename, WylFactGraphStage *out_stage)
{
  if (out_stage == NULL)
    return WYRELOG_E_INVALID;
  *out_stage = (WylFactGraphStage) WYL_FACT_GRAPH_STAGE_INIT;
  if (!name_is_safe (final_basename))
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = directory_revalidate (directory);
  if (rc != WYRELOG_E_OK)
    return rc;

  g_autofree gchar *uuid = g_uuid_string_random ();
  g_autofree gchar *stage = g_strdup_printf (".%s.stage-%s",
          final_basename, uuid);
  if (rc == WYRELOG_E_OK)
    rc = validate_name_length (directory->graph_fd, final_basename);
  if (rc == WYRELOG_E_OK)
    rc = validate_name_length (directory->graph_fd, stage);
  if (rc != WYRELOG_E_OK)
    return rc;
  gint fd = openat (directory->graph_fd, stage,
          O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (fd < 0)
    return errno_to_resolver_error (errno);
  rc = validate_fd (fd, FALSE, 0600, &out_stage->device, &out_stage->inode);
  if (rc != WYRELOG_E_OK) {
    close (fd);
    (void) unlinkat (directory->graph_fd, stage, 0);
    return rc;
  }
  out_stage->stage_basename = g_steal_pointer (&stage);
  out_stage->final_basename = try_strdup (final_basename);
  if (out_stage->final_basename == NULL) {
    close (fd);
    (void) unlinkat (directory->graph_fd, out_stage->stage_basename, 0);
    wyl_fact_graph_stage_clear (out_stage);
    return WYRELOG_E_NOMEM;
  }
  out_stage->fd = fd;
  out_stage->graph_device = directory->graph_device;
  out_stage->graph_inode = directory->graph_inode;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
stage_names_validate (WylFactGraphDirectory *directory,
    const gchar *stage_basename, const gchar *final_basename)
{
  if (directory == NULL || !provisioning_stage_name_is_canonical
        (stage_basename) || !name_is_safe (final_basename)
      || g_strcmp0 (stage_basename, final_basename) == 0)
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = directory_revalidate (directory);
  if (rc == WYRELOG_E_OK)
    rc = validate_name_length (directory->graph_fd, stage_basename);
  if (rc == WYRELOG_E_OK)
    rc = validate_name_length (directory->graph_fd, final_basename);
  return rc;
}

static wyrelog_error_t
stage_populate_exact (WylFactGraphDirectory *directory, gint fd,
    const gchar *stage_basename, const gchar *final_basename,
    gboolean allow_published_link, WylFactGraphStage *out_stage)
{
  guint64 device = 0;
  guint64 inode = 0;
  wyrelog_error_t rc = validate_fd (fd, FALSE, 0600, &device, &inode);
  struct stat named;
  if (rc == WYRELOG_E_OK && (fstat (fd, &named) != 0
      || (named.st_nlink != 1 && (!allow_published_link
      || named.st_nlink != 2))))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK
      && (fstatat (directory->graph_fd, stage_basename, &named,
      AT_SYMLINK_NOFOLLOW) != 0
      || !stat_matches (&named, device, inode, FALSE, 0600)))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK && named.st_nlink == 2
      && (fstatat (directory->graph_fd, final_basename, &named,
      AT_SYMLINK_NOFOLLOW) != 0
      || !stat_matches (&named, device, inode, FALSE, 0600)))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = directory_revalidate (directory);
  if (rc != WYRELOG_E_OK)
    return rc;
  out_stage->stage_basename = try_strdup (stage_basename);
  out_stage->final_basename = try_strdup (final_basename);
  if (out_stage->stage_basename == NULL || out_stage->final_basename == NULL) {
    g_clear_pointer (&out_stage->stage_basename, g_free);
    g_clear_pointer (&out_stage->final_basename, g_free);
    return WYRELOG_E_NOMEM;
  }
  out_stage->fd = fd;
  out_stage->device = device;
  out_stage->inode = inode;
  out_stage->graph_device = directory->graph_device;
  out_stage->graph_inode = directory->graph_inode;
  out_stage->exact_provisioning_stage = TRUE;
  return WYRELOG_E_OK;
}

struct WylFactGraphRestoreStageReader
{
  WylFactGraphDirectory *directory;
  gint fd;
  gchar *stage_basename;
  guint64 device;
  guint64 inode;
  guint64 graph_device;
  guint64 graph_inode;
  guint64 size;
  WylFactArtifactInventoryIdentity expected_identity;
};

/* Restore stages are a single-file snapshot copied from a source whose
 * artifact inventory is main-only. The reader filesystem deliberately does
 * not expose WAL/recovery files, so any operation-owned sidecar must make the
 * stage unusable rather than silently omit durable data. This is an
 * observation at each boundary, not an atomic lock against external writers. */
static wyrelog_error_t
restore_stage_sidecars_absent (WylFactGraphDirectory *directory,
    const gchar *stage_basename)
{
  static const gchar *const suffixes[] = {
    ".wal", ".wal.checkpoint", ".wal.recovery",
  };

  if (directory == NULL || stage_basename == NULL)
    return WYRELOG_E_INVALID;
  for (gsize i = 0; i < G_N_ELEMENTS (suffixes); i++) {
    g_autofree gchar *name = g_strconcat (stage_basename, suffixes[i], NULL);
    struct stat sidecar;
    if (fstatat (directory->graph_fd, name, &sidecar, AT_SYMLINK_NOFOLLOW) == 0)
      return WYRELOG_E_POLICY;
    if (errno != ENOENT)
      return errno_to_resolver_error (errno);
  }
  return WYRELOG_E_OK;
}

static gboolean
restore_reader_stat_matches (const struct stat *st,
    const WylFactArtifactInventoryIdentity *identity)
{
  return S_ISREG (st->st_mode) && st->st_nlink == 1
         && wyl_fact_graph_owner_mode_is_secure_for_test ((guint32) st->st_mode,
             (guint64) st->st_uid, (guint64) geteuid (), 0600)
         && identity->object_width == 0
         && identity->domain == (guint64) st->st_dev
         && identity->object == (guint64) st->st_ino
         && memcmp (identity->object_bytes, (guint8[16]) { 0 }, 16) == 0;
}

/* Explicit serialization avoids struct padding and ignores access times:
 * observing a directory may itself update atime. Keep nanosecond mutation
 * timestamps, ownership, mode, links and size in the comparison.
 *
 * Allocation (st_blocks) is deliberately left out (#1348).  A filesystem may
 * change it with no write at all: XFS trims speculative preallocation past
 * EOF in the background after a reopened, appended file is closed, so
 * st_blocks drops some time later while size, mtime and ctime stay put.
 * Every real change to an artifact moves mtime or ctime, which stay here. */
static void
restore_inventory_stat_digest (const struct stat *st, guint8 digest[32])
{
#ifdef __APPLE__
  const struct timespec mt = st->st_mtimespec, ct = st->st_ctimespec;
#else
  const struct timespec mt = st->st_mtim, ct = st->st_ctim;
#endif
  guint64 fields[] = {
    st->st_dev, st->st_ino, st->st_mode, st->st_uid, st->st_gid,
    st->st_nlink, st->st_size, st->st_blksize,
    mt.tv_sec, mt.tv_nsec, ct.tv_sec, ct.tv_nsec,
  };
  for (guint i = 0; i < G_N_ELEMENTS (fields); i++)
    fields[i] = GUINT64_TO_BE (fields[i]);
  GChecksum *sum = g_checksum_new (G_CHECKSUM_SHA256);
  g_checksum_update (sum, (const guint8 *) fields, sizeof fields);
  gsize length = 32;
  g_checksum_get_digest (sum, digest, &length);
  g_checksum_free (sum);
}

static gboolean
restore_inventory_same_stat (const struct stat *a, const struct stat *b)
{
  guint8 first[32], second[32];
  restore_inventory_stat_digest (a, first);
  restore_inventory_stat_digest (b, second);
  return memcmp (first, second, sizeof first) == 0;
}

gboolean
wyl_fact_graph_restore_inventory_same_stat_for_test (const struct stat *a,
    const struct stat *b)
{
  return a != NULL && b != NULL && restore_inventory_same_stat (a, b);
}

static gboolean
restore_inventory_identity_valid
  (const WylFactArtifactInventoryIdentity *identity)
{
  return identity->object_width == 0
         && memcmp (identity->object_bytes, (guint8[16]) { 0 }, 16) == 0;
}

static wyrelog_error_t
restore_inventory_authority (WylFactGraphResolver *resolver,
    WylFactGraphDirectory *directory, WylFactRootWriterLease *lease,
    WylFactGraphProvisionedPair *pair,
    const WylFactArtifactInventoryIdentity *main)
{
  wyrelog_error_t rc = wyl_fact_root_writer_lease_authorizes_resolver
        (lease, resolver);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (directory->root_device != resolver->device
      || directory->root_inode != resolver->inode)
    return WYRELOG_E_POLICY;
  rc = directory_revalidate (directory);
  if (rc != WYRELOG_E_OK || pair == NULL)
    return rc;
  if (pair->directory.root_device != directory->root_device
      || pair->directory.root_inode != directory->root_inode
      || pair->directory.tenant_device != directory->tenant_device
      || pair->directory.tenant_inode != directory->tenant_inode
      || pair->directory.graph_device != directory->graph_device
      || pair->directory.graph_inode != directory->graph_inode
      || pair->expected_device != main->domain
      || pair->expected_inode != main->object)
    return WYRELOG_E_POLICY;
#ifdef __APPLE__
  /* #1303: a pair opened before the anchor keeps an inactive lens, so its
   * main identity would be minted live rather than recorded. */
  if (pair->directory.darwin_anchored_device
      != directory->darwin_anchored_device
      || pair->directory.darwin_lens.active != directory->darwin_lens.active
      || pair->directory.darwin_lens.recorded
      != directory->darwin_lens.recorded
      || pair->directory.darwin_lens.live != directory->darwin_lens.live)
    return WYRELOG_E_POLICY;
#endif
  return wyl_fact_graph_provisioned_pair_revalidate (pair);
}

static wyrelog_error_t
restore_inventory_capture
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, WylFactGraphProvisionedPair *pair,
    const gchar *operation_uuid,
    const WylFactArtifactInventoryIdentity *expected_stage,
    const WylFactArtifactInventoryIdentity *expected_main,
    gboolean pre_stage, WylFactGraphRestoreInventory *out_inventory)
{
  if (out_inventory != NULL)
    memset (out_inventory, 0, sizeof *out_inventory);
  if (resolver == NULL || directory == NULL || lease == NULL
      || expected_main == NULL || out_inventory == NULL
      || (pre_stage ? operation_uuid != NULL || expected_stage != NULL
                    : operation_uuid == NULL || expected_stage == NULL))
    return WYRELOG_E_INVALID;
  if ((!pre_stage && (!restore_inventory_identity_valid (expected_stage)
      || expected_stage->object == 0))
      || !restore_inventory_identity_valid (expected_main))
    return WYRELOG_E_INVALID;
  gboolean present = expected_main->domain != 0 || expected_main->object != 0;
  if (present != (pair != NULL))
    return WYRELOG_E_INVALID;
#ifdef __APPLE__
  /* #1303: every compare below reads live copies; the result reports the
   * recorded inputs.  Under an active lens a caller domain other than the
   * recorded device, the live one included, is refused here: it would pass
   * a loose translation unchanged and compare equal.  An absent main stays
   * all-zero. */
  const WylFactArtifactInventoryIdentity *darwin_recorded_stage =
      expected_stage;
  const WylFactArtifactInventoryIdentity *darwin_recorded_main =
      expected_main;
  WylFactArtifactInventoryIdentity darwin_live_stage = { 0 };
  WylFactArtifactInventoryIdentity darwin_live_main = *expected_main;
  if (present
      && wyl_fact_graph_darwin_lens_to_live_exact (&directory->darwin_lens,
      expected_main->domain, &darwin_live_main.domain) != WYRELOG_E_OK)
    return WYRELOG_E_POLICY;
  expected_main = &darwin_live_main;
  if (!pre_stage) {
    darwin_live_stage = *expected_stage;
    if (wyl_fact_graph_darwin_lens_to_live_exact (&directory->darwin_lens,
        expected_stage->domain, &darwin_live_stage.domain) != WYRELOG_E_OK)
      return WYRELOG_E_POLICY;
    expected_stage = &darwin_live_stage;
  }
#endif
  WylFactArtifactTransitionNames names = { 0 };
  wyrelog_error_t rc = pre_stage ? WYRELOG_E_OK
      : wyl_fact_artifact_transition_names_derive (operation_uuid, &names);
  if (rc == WYRELOG_E_OK)
    rc = restore_inventory_authority (resolver, directory, lease, pair,
            expected_main);

  /* Fixed slots bound memory, descriptors and enumeration to four accepted
   * entries plus dot entries. Never derive or adopt a foreign companion. */
  const gchar *allowed[4] = { pre_stage ? NULL : names.stage,
                              present ? "facts.duckdb" : NULL,
                              NULL, "facts.duckdb.lock" };
#ifndef __APPLE__
  if (pair != NULL)
    allowed[2] = pair->stage_basename;
#endif
  gint pins[4] = { -1, -1, -1, -1 };
  struct stat stats[4] = { 0 }, before = { 0 }, after;
  gint scan_fd = -1;
  DIR *scan = NULL;
  if (rc == WYRELOG_E_OK) {
    scan_fd = openat (directory->graph_fd, ".",
            O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (scan_fd < 0)
      rc = errno_to_resolver_error (errno);
  }
  if (rc == WYRELOG_E_OK && fstat (scan_fd, &before) != 0)
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK
      && !stat_matches (&before, directory->graph_device,
      directory->graph_inode, TRUE, 0700))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK) {
    scan = fdopendir (scan_fd);
    if (scan == NULL)
      rc = errno_to_resolver_error (errno);
    else
      scan_fd = -1;
  }
  guint count = 0;
  while (rc == WYRELOG_E_OK) {
    errno = 0;
    struct dirent *entry = readdir (scan);
    if (entry == NULL) {
      if (errno != 0)
        rc = errno_to_resolver_error (errno);
      break;
    }
    if (++count > 6) {
      rc = WYRELOG_E_POLICY;
      break;
    }
    if (strcmp (entry->d_name, ".") == 0
        || strcmp (entry->d_name, "..") == 0)
      continue;
    guint slot = 0;
    while (slot < 4 && (allowed[slot] == NULL
        || strcmp (entry->d_name, allowed[slot]) != 0))
      slot++;
    if (slot == 4 || pins[slot] >= 0) {
      rc = WYRELOG_E_POLICY;
      break;
    }
    struct stat named;
    if (fstatat (directory->graph_fd, allowed[slot], &named,
        AT_SYMLINK_NOFOLLOW) != 0) {
      rc = errno == ENOENT ? WYRELOG_E_POLICY : errno_to_resolver_error (errno);
      break;
    }
    guint links = 1;
#ifndef __APPLE__
    if (slot == 1 || slot == 2)
      links = 2;
#endif
    const WylFactArtifactInventoryIdentity *expected = slot == 0
        ? expected_stage : (slot == 1 || slot == 2) ? expected_main : NULL;
    if (!S_ISREG (named.st_mode) || named.st_nlink != links
        || named.st_size < 0
        || !wyl_fact_graph_owner_mode_is_secure_for_test (named.st_mode,
        named.st_uid, geteuid (), 0600)
        || (expected != NULL && (expected->domain != (guint64) named.st_dev
        || expected->object != (guint64) named.st_ino))) {
      rc = WYRELOG_E_POLICY;
      break;
    }
    pins[slot] = openat (directory->graph_fd, allowed[slot],
            O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (pins[slot] < 0)
      rc = errno == ENOENT ? WYRELOG_E_POLICY : errno_to_resolver_error (errno);
    else if (fstat (pins[slot], &stats[slot]) != 0)
      rc = WYRELOG_E_IO;
    else if (!restore_inventory_same_stat (&named, &stats[slot]))
      rc = WYRELOG_E_POLICY;
  }
  if (rc == WYRELOG_E_OK
      && ((!pre_stage && pins[0] < 0) || (present && pins[1] < 0)
      || (allowed[2] != NULL && pins[2] < 0)))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("restore-inventory-enumerated",
            directory->checkpoint_data);
  if (rc == WYRELOG_E_OK)
    rc = restore_inventory_authority (resolver, directory, lease, pair,
            expected_main);
  for (guint i = 0; i < 4 && rc == WYRELOG_E_OK; i++) {
    if (pins[i] < 0)
      continue;
    if (fstat (pins[i], &after) != 0)
      rc = WYRELOG_E_IO;
    else if (!restore_inventory_same_stat (&stats[i], &after))
      rc = WYRELOG_E_POLICY;
    if (rc == WYRELOG_E_OK
        && fstatat (directory->graph_fd, allowed[i], &after,
        AT_SYMLINK_NOFOLLOW) != 0)
      rc = errno == ENOENT ? WYRELOG_E_POLICY : errno_to_resolver_error (errno);
    if (rc == WYRELOG_E_OK
        && !restore_inventory_same_stat (&stats[i], &after))
      rc = WYRELOG_E_POLICY;
  }
  if (rc == WYRELOG_E_OK && fstat (directory->graph_fd, &after) != 0)
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK && !restore_inventory_same_stat (&before, &after))
    rc = WYRELOG_E_POLICY;

  WylFactGraphRestoreInventory result = { 0 };
  if (rc == WYRELOG_E_OK) {
    GChecksum *sum = g_checksum_new (G_CHECKSUM_SHA256);
    guint8 digest[32];
    restore_inventory_stat_digest (&before, digest);
    g_checksum_update (sum, digest, sizeof digest);
    for (guint i = 0; i < 4; i++) {
      guint8 marker[2] = { i, pins[i] >= 0 };
      g_checksum_update (sum, marker, sizeof marker);
      if (pins[i] >= 0) {
        g_checksum_update (sum, (const guint8 *) allowed[i],
            strlen (allowed[i]) + 1);
        restore_inventory_stat_digest (&stats[i], digest);
        g_checksum_update (sum, digest, sizeof digest);
      }
    }
    gsize length = sizeof digest;
    g_checksum_get_digest (sum, digest, &length);
    g_checksum_free (sum);
    for (guint i = 0; i < 8; i++)
      result.observation.entry_fingerprint =
          (result.observation.entry_fingerprint << 8) | digest[i];
    result.observation.directory_identity = (WylFactArtifactInventoryIdentity)
    { .domain = directory->graph_device, .object = directory->graph_inode };
    result.observation.guard_identity = (WylFactArtifactInventoryIdentity)
    { .domain = resolver->device, .object = resolver->inode };
    if (!pre_stage) {
      result.stage_identity = *expected_stage;
      result.stage_bytes = stats[0].st_size;
    }
    result.main_identity = *expected_main;
    result.main_present = present;
#ifdef __APPLE__
    if (!pre_stage)
      result.stage_identity = *darwin_recorded_stage;
    result.main_identity = *darwin_recorded_main;
#endif
  }
  for (guint i = 0; i < 4; i++)
    if (pins[i] >= 0 && close (pins[i]) != 0 && rc == WYRELOG_E_OK)
      rc = WYRELOG_E_IO;
  if (scan != NULL && closedir (scan) != 0 && rc == WYRELOG_E_OK)
    rc = WYRELOG_E_IO;
  if (scan_fd >= 0 && close (scan_fd) != 0 && rc == WYRELOG_E_OK)
    rc = WYRELOG_E_IO;
  wyl_fact_artifact_transition_names_clear (&names);
  if (rc == WYRELOG_E_OK)
    *out_inventory = result;
  return rc;
}

wyrelog_error_t
wyl_fact_graph_directory_restore_inventory
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, WylFactGraphProvisionedPair *pair,
    const gchar *operation_uuid,
    const WylFactArtifactInventoryIdentity *expected_stage,
    const WylFactArtifactInventoryIdentity *expected_main,
    WylFactGraphRestoreInventory *out_inventory)
{
  return restore_inventory_capture (resolver, directory, lease, pair,
             operation_uuid, expected_stage, expected_main, FALSE, out_inventory);
}

wyrelog_error_t
wyl_fact_graph_directory_pre_stage_inventory
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, WylFactGraphProvisionedPair *pair,
    const WylFactArtifactInventoryIdentity *expected_main,
    WylFactGraphPreStageInventory *out_inventory)
{
  if (out_inventory != NULL)
    memset (out_inventory, 0, sizeof *out_inventory);
  if (out_inventory == NULL)
    return WYRELOG_E_INVALID;
  WylFactGraphRestoreInventory captured = { 0 };
  wyrelog_error_t rc = restore_inventory_capture (resolver, directory, lease,
          pair, NULL, NULL, expected_main, TRUE, &captured);
  if (rc == WYRELOG_E_OK) {
    out_inventory->observation = captured.observation;
    out_inventory->main_identity = captured.main_identity;
    out_inventory->main_present = captured.main_present;
  }
  return rc;
}

static wyrelog_error_t
restore_reader_check_name (WylFactGraphDirectory *directory,
    const gchar *stage_basename,
    const WylFactArtifactInventoryIdentity *expected_identity)
{
  struct stat named;
  if (fstatat (directory->graph_fd, stage_basename, &named,
      AT_SYMLINK_NOFOLLOW) != 0)
    return errno_to_resolver_error (errno);
  return restore_reader_stat_matches (&named, expected_identity)
      ? WYRELOG_E_OK : WYRELOG_E_POLICY;
}

wyrelog_error_t
wyl_fact_graph_directory_restore_stage_reader_open_exact
  (WylFactGraphDirectory *directory, const gchar *operation_uuid,
    const WylFactArtifactInventoryIdentity *expected_identity,
    WylFactGraphRestoreStageReader **out_reader)
{
  if (out_reader != NULL)
    *out_reader = NULL;
  if (directory == NULL || operation_uuid == NULL || expected_identity == NULL
      || out_reader == NULL)
    return WYRELOG_E_INVALID;
#ifdef __APPLE__
  /* #1303: the journal's identity is read once, in live space; under an
   * active lens one off the recorded device is refused. */
  WylFactArtifactInventoryIdentity darwin_live = *expected_identity;
  if (wyl_fact_graph_darwin_lens_to_live_exact (&directory->darwin_lens,
      expected_identity->domain, &darwin_live.domain) != WYRELOG_E_OK)
    return WYRELOG_E_POLICY;
  expected_identity = &darwin_live;
#endif

  WylFactArtifactTransitionNames names = { 0 };
  wyrelog_error_t rc = wyl_fact_artifact_transition_names_derive
        (operation_uuid, &names);
  if (rc == WYRELOG_E_OK)
    rc = directory_revalidate (directory);
  if (rc == WYRELOG_E_OK)
    rc = restore_stage_sidecars_absent (directory, names.stage);
  if (rc == WYRELOG_E_OK)
    rc = validate_name_length (directory->graph_fd, names.stage);
  if (rc == WYRELOG_E_OK)
    rc = restore_reader_check_name (directory, names.stage, expected_identity);
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("restore-stage-reader-before-open",
            directory->checkpoint_data);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_artifact_transition_names_clear (&names);
    return rc;
  }

  struct stat before = { 0 };
  if (fstatat (directory->graph_fd, names.stage, &before,
      AT_SYMLINK_NOFOLLOW) != 0)
    rc = errno_to_resolver_error (errno);
  if (rc == WYRELOG_E_OK
      && !restore_reader_stat_matches (&before, expected_identity))
    rc = WYRELOG_E_POLICY;

  gint fd = -1;
  if (rc == WYRELOG_E_OK) {
    fd = openat (directory->graph_fd, names.stage,
            O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
      rc = errno_to_resolver_error (errno);
  }

  struct stat held = { 0 };
  if (rc == WYRELOG_E_OK && fstat (fd, &held) != 0)
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK
      && (!restore_reader_stat_matches (&held, expected_identity)
      || held.st_dev != before.st_dev || held.st_ino != before.st_ino
      || held.st_size < 0))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("restore-stage-reader-opened",
            directory->checkpoint_data);
  if (rc == WYRELOG_E_OK)
    rc = directory_revalidate (directory);
  if (rc == WYRELOG_E_OK)
    rc = restore_stage_sidecars_absent (directory, names.stage);
  if (rc == WYRELOG_E_OK)
    rc = restore_reader_check_name (directory, names.stage, expected_identity);

  WylFactGraphRestoreStageReader *reader = NULL;
  if (rc == WYRELOG_E_OK) {
    reader = g_try_new0 (WylFactGraphRestoreStageReader, 1);
    if (reader == NULL)
      rc = WYRELOG_E_NOMEM;
    else
      reader->fd = -1;
  }
  if (rc == WYRELOG_E_OK) {
    reader->stage_basename = try_strdup (names.stage);
    if (reader->stage_basename == NULL)
      rc = WYRELOG_E_NOMEM;
  }
  if (rc == WYRELOG_E_OK) {
    reader->directory = directory;
    reader->fd = fd;
    reader->device = (guint64) held.st_dev;
    reader->inode = (guint64) held.st_ino;
    reader->graph_device = directory->graph_device;
    reader->graph_inode = directory->graph_inode;
    reader->size = (guint64) held.st_size;
    reader->expected_identity = *expected_identity;
    fd = -1;
    *out_reader = reader;
    reader = NULL;
  }
  if (reader != NULL)
    wyl_fact_graph_restore_stage_reader_free (reader);
  if (fd >= 0)
    close (fd);
  wyl_fact_artifact_transition_names_clear (&names);
  return rc;
}

wyrelog_error_t
wyl_fact_graph_restore_stage_reader_revalidate
  (WylFactGraphRestoreStageReader *reader)
{
  if (reader == NULL || reader->directory == NULL || reader->fd < 0
      || reader->stage_basename == NULL)
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = directory_revalidate (reader->directory);
  if (rc == WYRELOG_E_OK)
    rc = restore_stage_sidecars_absent (reader->directory,
            reader->stage_basename);
  struct stat held;
  if (rc == WYRELOG_E_OK && fstat (reader->fd, &held) != 0)
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK
      && (!restore_reader_stat_matches (&held, &reader->expected_identity)
      || (guint64) held.st_dev != reader->device
      || (guint64) held.st_ino != reader->inode || held.st_size < 0
      || (guint64) held.st_size != reader->size
      || reader->directory->graph_device != reader->graph_device
      || reader->directory->graph_inode != reader->graph_inode))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = restore_reader_check_name (reader->directory,
            reader->stage_basename, &reader->expected_identity);
  if (rc == WYRELOG_E_OK)
    rc = directory_revalidate (reader->directory);
  return rc;
}

wyrelog_error_t
wyl_fact_graph_restore_stage_reader_get_size
  (WylFactGraphRestoreStageReader *reader, guint64 *out_size)
{
  if (out_size != NULL)
    *out_size = 0;
  if (reader == NULL || out_size == NULL || reader->fd < 0)
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = wyl_fact_graph_restore_stage_reader_revalidate
        (reader);
  if (rc != WYRELOG_E_OK)
    return rc;
  struct stat held;
  if (fstat (reader->fd, &held) != 0)
    return WYRELOG_E_IO;
  if (!restore_reader_stat_matches (&held, &reader->expected_identity)
      || (guint64) held.st_dev != reader->device
      || (guint64) held.st_ino != reader->inode || held.st_size < 0
      || (guint64) held.st_size != reader->size)
    return WYRELOG_E_POLICY;
  rc = wyl_fact_graph_restore_stage_reader_revalidate (reader);
  if (rc == WYRELOG_E_OK)
    *out_size = (guint64) held.st_size;
  return rc;
}

wyrelog_error_t
wyl_fact_graph_restore_stage_reader_read_at
  (WylFactGraphRestoreStageReader *reader, guint64 offset, guint8 *buffer,
    gsize length, gsize *out_bytes_read)
{
  if (out_bytes_read != NULL)
    *out_bytes_read = 0;
  if (reader == NULL || reader->fd < 0 || buffer == NULL
      || out_bytes_read == NULL || length == 0 || length > 64u * 1024u
      || offset > G_MAXINT64)
    return WYRELOG_E_INVALID;
  guint64 size = 0;
  wyrelog_error_t rc = wyl_fact_graph_restore_stage_reader_get_size
        (reader, &size);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (offset > size || (guint64) length > size - offset)
    return WYRELOG_E_INVALID;
  gsize total = 0;
  while (total < length) {
    ssize_t count = pread (reader->fd, buffer + total, length - total,
            (off_t) (offset + total));
    if (count < 0 && errno == EINTR)
      continue;
    if (count <= 0)
      return count == 0 ? WYRELOG_E_POLICY : WYRELOG_E_IO;
    total += (gsize) count;
  }
  rc = wyl_fact_graph_restore_stage_reader_get_size (reader, &size);
  if (rc == WYRELOG_E_OK)
    *out_bytes_read = total;
  return rc;
}

void
wyl_fact_graph_restore_stage_reader_free
  (WylFactGraphRestoreStageReader *reader)
{
  if (reader == NULL)
    return;
  if (reader->fd >= 0)
    close (reader->fd);
  g_free (reader->stage_basename);
  g_free (reader);
}

wyrelog_error_t
wyl_fact_graph_directory_stage_create_exact (WylFactGraphDirectory *directory,
    const gchar *operation_uuid, WylFactGraphStage *out_stage)
{
  if (out_stage == NULL)
    return WYRELOG_E_INVALID;
  *out_stage = (WylFactGraphStage) WYL_FACT_GRAPH_STAGE_INIT;
  g_autofree gchar *stage_basename = NULL;
  const gchar *final_basename = "facts.duckdb";
  wyrelog_error_t rc = provisioning_stage_name_from_operation (operation_uuid,
          &stage_basename);
  if (rc == WYRELOG_E_OK)
    rc = stage_names_validate (directory, stage_basename, final_basename);
  if (rc != WYRELOG_E_OK)
    return rc;
  gint fd = openat (directory->graph_fd, stage_basename,
          O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (fd < 0)
    return errno == EEXIST ? WYRELOG_E_BUSY : errno_to_resolver_error (errno);
  rc = stage_populate_exact (directory, fd, stage_basename, final_basename,
          FALSE, out_stage);
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("stage-created", directory->checkpoint_data);
  if (rc == WYRELOG_E_OK && !wyl_fact_artifact_durability_sync_fd_proven (directory->graph_fd))
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("stage-create-parent-synced",
            directory->checkpoint_data);
  if (rc == WYRELOG_E_OK)
    rc = directory_revalidate (directory);
  if (rc == WYRELOG_E_OK)
    return WYRELOG_E_OK;
  /* Do not unlink on a failed post-create check.  A pathname can be swapped
   * between validation and unlink; retaining a known name is fail-closed. */
  if (out_stage->fd >= 0)
    wyl_fact_graph_stage_clear (out_stage);
  else
    close (fd);
  return rc;
}

wyrelog_error_t
wyl_fact_graph_directory_restore_stage_create_exact
  (WylFactGraphDirectory *directory, const gchar *operation_uuid,
    WylFactGraphStage *out_stage)
{
  if (out_stage == NULL)
    return WYRELOG_E_INVALID;
  *out_stage = (WylFactGraphStage) WYL_FACT_GRAPH_STAGE_INIT;
  WylFactArtifactTransitionNames names = { 0 };
  wyrelog_error_t rc = wyl_fact_artifact_transition_names_derive
        (operation_uuid, &names);
  if (rc == WYRELOG_E_OK)
    rc = directory_revalidate (directory);
  if (rc == WYRELOG_E_OK)
    rc = restore_stage_sidecars_absent (directory, names.stage);
  if (rc == WYRELOG_E_OK)
    rc = validate_name_length (directory->graph_fd, names.stage);
  if (rc == WYRELOG_E_OK)
    rc = validate_name_length (directory->graph_fd, "facts.duckdb");
  if (rc != WYRELOG_E_OK) {
    wyl_fact_artifact_transition_names_clear (&names);
    return rc;
  }

  gint fd = openat (directory->graph_fd, names.stage,
          O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (fd < 0) {
    rc = errno == EEXIST ? WYRELOG_E_BUSY : errno_to_resolver_error (errno);
    wyl_fact_artifact_transition_names_clear (&names);
    return rc;
  }
  rc = stage_populate_exact (directory, fd, names.stage, "facts.duckdb",
          FALSE, out_stage);
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("restore-stage-created",
            directory->checkpoint_data);
  if (rc == WYRELOG_E_OK && !wyl_fact_artifact_durability_sync_fd_proven (directory->graph_fd))
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("restore-stage-parent-synced",
            directory->checkpoint_data);
  if (rc == WYRELOG_E_OK)
    rc = directory_revalidate (directory);
  if (rc == WYRELOG_E_OK)
    rc = restore_stage_sidecars_absent (directory, names.stage);
  if (rc != WYRELOG_E_OK) {
    /* The exact name may have been substituted after the create; close only. */
    if (out_stage->fd >= 0)
      wyl_fact_graph_stage_clear (out_stage);
    else
      close (fd);
  } else {
    out_stage->exact_provisioning_stage = FALSE;
    out_stage->offline_restore_stage = TRUE;
  }
  wyl_fact_artifact_transition_names_clear (&names);
  return rc;
}

wyrelog_error_t
wyl_fact_graph_directory_stage_open_exact (WylFactGraphDirectory *directory,
    const gchar *operation_uuid, WylFactGraphStage *out_stage)
{
  if (out_stage == NULL)
    return WYRELOG_E_INVALID;
  *out_stage = (WylFactGraphStage) WYL_FACT_GRAPH_STAGE_INIT;
  g_autofree gchar *stage_basename = NULL;
  const gchar *final_basename = "facts.duckdb";
  wyrelog_error_t rc = provisioning_stage_name_from_operation (operation_uuid,
          &stage_basename);
  if (rc == WYRELOG_E_OK)
    rc = stage_names_validate (directory, stage_basename, final_basename);
  if (rc != WYRELOG_E_OK)
    return rc;
  struct stat before;
  if (fstatat (directory->graph_fd, stage_basename, &before,
      AT_SYMLINK_NOFOLLOW) != 0)
    return errno_to_resolver_error (errno);
  if (!S_ISREG (before.st_mode) || (before.st_nlink != 1
      && before.st_nlink != 2))
    return WYRELOG_E_POLICY;
  gint fd = openat (directory->graph_fd, stage_basename,
          O_RDWR | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
    return errno_to_resolver_error (errno);
  if (directory->checkpoint != NULL)
    rc = directory->checkpoint ("stage-opened", directory->checkpoint_data);
  if (rc == WYRELOG_E_OK)
    rc = stage_populate_exact (directory, fd, stage_basename, final_basename,
            TRUE, out_stage);
  if (rc != WYRELOG_E_OK)
    close (fd);
  return rc;
}

static wyrelog_error_t
provisioned_pair_stat (WylFactGraphDirectory *directory,
    const gchar *stage_basename, const gchar *final_basename,
    struct stat *out_final)
{
  struct stat stage;
  struct stat final;
  if (fstatat (directory->graph_fd, stage_basename, &stage,
      AT_SYMLINK_NOFOLLOW) != 0
      || fstatat (directory->graph_fd, final_basename, &final,
      AT_SYMLINK_NOFOLLOW) != 0)
    return errno ==
           ENOENT ? WYRELOG_E_NOT_FOUND : errno_to_resolver_error (errno);
  if (!S_ISREG (stage.st_mode) || !S_ISREG (final.st_mode)
      || stage.st_nlink != 2 || final.st_nlink != 2
      || !wyl_fact_graph_owner_mode_is_secure_for_test ((guint32) stage.st_mode,
      (guint64) stage.st_uid, (guint64) geteuid (), 0600)
      || !wyl_fact_graph_owner_mode_is_secure_for_test ((guint32) final.st_mode,
      (guint64) final.st_uid, (guint64) geteuid (), 0600)
      || stage.st_dev != final.st_dev || stage.st_ino != final.st_ino)
    return WYRELOG_E_POLICY;
  if (out_final != NULL)
    *out_final = final;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
provisioned_final_revalidate (WylFactGraphDirectory *directory,
    const gchar *final_basename, guint64 device, guint64 inode)
{
  struct stat final;
  if (fstatat (directory->graph_fd, final_basename, &final,
      AT_SYMLINK_NOFOLLOW) != 0)
    return errno_to_resolver_error (errno);
  if (!S_ISREG (final.st_mode) || final.st_nlink != 2
      || !wyl_fact_graph_owner_mode_is_secure_for_test ((guint32) final.st_mode,
      (guint64) final.st_uid, (guint64) geteuid (), 0600)
      || final.st_dev != (dev_t) device || final.st_ino != (ino_t) inode)
    return WYRELOG_E_POLICY;
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_fact_graph_directory_open_provisioned_final_exact
  (WylFactGraphDirectory * directory, const gchar * operation_uuid,
    WylFactGraphRegularFile * out_final)
{
  if (out_final != NULL)
    *out_final = (WylFactGraphRegularFile) WYL_FACT_GRAPH_REGULAR_FILE_INIT;
  if (out_final == NULL)
    return WYRELOG_E_INVALID;
  g_autofree gchar *stage_basename = NULL;
  const gchar *final_basename = "facts.duckdb";
  wyrelog_error_t rc = provisioning_stage_name_from_operation (operation_uuid,
          &stage_basename);
  if (rc == WYRELOG_E_OK)
    rc = stage_names_validate (directory, stage_basename, final_basename);
  struct stat expected;
  if (rc == WYRELOG_E_OK)
    rc = provisioned_pair_stat (directory, stage_basename, final_basename,
            &expected);
  gint fd = -1;
  if (rc == WYRELOG_E_OK) {
    fd = openat (directory->graph_fd, final_basename,
            O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
      rc = errno_to_resolver_error (errno);
  }
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("provisioned-final-opened",
            directory->checkpoint_data);
  guint64 device = 0;
  guint64 inode = 0;
  guint64 size = 0;
  if (rc == WYRELOG_E_OK)
    rc = validate_fd (fd, FALSE, 0600, &device, &inode);
  if (rc == WYRELOG_E_OK && (device != (guint64) expected.st_dev
      || inode != (guint64) expected.st_ino))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = provisioned_pair_stat (directory, stage_basename, final_basename,
            &expected);
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("provisioned-final-validated",
            directory->checkpoint_data);
  if (rc == WYRELOG_E_OK)
    rc = directory_revalidate (directory);
  /* Do not re-stat the stage here: a retained-stage handoff may replace its
   * name after pair validation.  The canonical final name must still bind to
   * the held descriptor before it is returned. */
  if (rc == WYRELOG_E_OK)
    rc = provisioned_final_revalidate (directory, final_basename, device,
            inode);
  if (rc == WYRELOG_E_OK) {
    struct stat held;
    if (fstat (fd, &held) != 0)
      rc = errno_to_resolver_error (errno);
    else if (!S_ISREG (held.st_mode) || held.st_nlink != 2
        || !wyl_fact_graph_owner_mode_is_secure_for_test ((guint32)
        held.st_mode, (guint64) held.st_uid, (guint64) geteuid (), 0600)
        || held.st_dev != (dev_t) device || held.st_ino != (ino_t) inode)
      rc = WYRELOG_E_POLICY;
    else
      size = (guint64) held.st_size;
  }
  if (rc != WYRELOG_E_OK) {
    if (fd >= 0)
      close (fd);
    return rc;
  }
  out_final->fd = fd;
  out_final->device = device;
  out_final->inode = inode;
  out_final->size_bytes = size;
  return WYRELOG_E_OK;
}

static gint
duplicate_cloexec (gint fd)
{
#ifdef F_DUPFD_CLOEXEC
  return fcntl (fd, F_DUPFD_CLOEXEC, 3);
#else
  gint duplicate = dup (fd);
  if (duplicate >= 0 && fcntl (duplicate, F_SETFD, FD_CLOEXEC) != 0) {
    close (duplicate);
    duplicate = -1;
  }
  return duplicate;
#endif
}

static wyrelog_error_t
directory_clone (WylFactGraphDirectory *source,
    WylFactGraphDirectory *destination)
{
  *destination = (WylFactGraphDirectory) WYL_FACT_GRAPH_DIRECTORY_INIT;
  if (source == NULL || source->root_path == NULL
      || source->tenant_component == NULL || source->graph_component == NULL)
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = directory_revalidate (source);
  if (rc != WYRELOG_E_OK)
    return rc;
  destination->root_fd = duplicate_cloexec (source->root_fd);
  destination->tenant_fd = duplicate_cloexec (source->tenant_fd);
  destination->graph_fd = duplicate_cloexec (source->graph_fd);
  destination->root_path = try_strdup (source->root_path);
  destination->tenant_component = try_strdup (source->tenant_component);
  destination->graph_component = try_strdup (source->graph_component);
  if (destination->root_fd < 0 || destination->tenant_fd < 0
      || destination->graph_fd < 0 || destination->root_path == NULL
      || destination->tenant_component == NULL
      || destination->graph_component == NULL) {
    wyl_fact_graph_directory_clear (destination);
    return WYRELOG_E_NOMEM;
  }
  destination->root_device = source->root_device;
  destination->root_inode = source->root_inode;
  destination->tenant_device = source->tenant_device;
  destination->tenant_inode = source->tenant_inode;
  destination->graph_device = source->graph_device;
  destination->graph_inode = source->graph_inode;
#ifdef __APPLE__
  destination->darwin_lens = source->darwin_lens;
  destination->darwin_anchored_device = source->darwin_anchored_device;
#endif
  /* Test callbacks belong to the mint operation, not to the independently
   * owned authority. */
  destination->checkpoint = NULL;
  destination->checkpoint_data = NULL;
  rc = directory_revalidate (destination);
  if (rc != WYRELOG_E_OK)
    wyl_fact_graph_directory_clear (destination);
  return rc;
}
#ifdef __APPLE__

/* #1303 anchor: the evidence is decoded before anything is observed, and
 * the lens is only ever the classifier's output (plan §2.1). */
wyrelog_error_t
wyl_fact_graph_directory_darwin_anchor (WylFactGraphDirectory *directory,
    const gchar *operation_uuid,
    const WylFactGraphDarwinOperationEvidence *evidence,
    guint64 recorded_device)
{
  if (directory == NULL)
    return WYRELOG_E_INVALID;
  if (recorded_device == 0)
    return WYRELOG_E_OK;
  if (operation_uuid == NULL || evidence == NULL)
    return WYRELOG_E_INVALID;
  WylFactGraphDarwinOperationEvidence decoded = { 0 };
  wyrelog_error_t rc = wyl_fact_graph_darwin_evidence_decode (evidence->bytes,
          sizeof evidence->bytes, operation_uuid, &decoded);
  if (rc == WYRELOG_E_OK)
    rc = directory_revalidate (directory);
  WylFactGraphDarwinAnchorObservation observation = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_darwin_anchor_observe (directory->graph_fd,
            &observation);
  if (rc == WYRELOG_E_OK
      && (observation.graph_device != directory->graph_device
      || observation.graph_inode != directory->graph_inode))
    rc = WYRELOG_E_POLICY;
  WylFactGraphDarwinDeviceLens lens = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_darwin_lens_classify (&observation, &decoded,
            recorded_device, &lens);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (directory->darwin_anchored_device != 0)
    return directory->darwin_anchored_device == recorded_device
           && directory->darwin_lens.active == lens.active
           && directory->darwin_lens.recorded == lens.recorded
           && directory->darwin_lens.live == lens.live
           ? WYRELOG_E_OK : WYRELOG_E_POLICY;
  directory->darwin_lens = lens;
  directory->darwin_anchored_device = recorded_device;
  return WYRELOG_E_OK;
}
#endif

static wyrelog_error_t
provisioned_pair_fd_revalidate (WylFactGraphProvisionedPair *pair, gint fd,
    gboolean require_writable)
{
  struct stat held;
#ifdef __APPLE__
  const guint64 required_links = 1;
#else
  const guint64 required_links = 2;
#endif
  if (fd < 0 || fstat (fd, &held) != 0 || !S_ISREG (held.st_mode)
      || (guint64) held.st_nlink != required_links
      || (held.st_mode & 07777) != 0600
      || (guint64) held.st_uid != pair->expected_owner
      || held.st_uid != geteuid ()
      || (guint64) held.st_dev != pair->expected_device
      || (guint64) held.st_ino != pair->expected_inode)
    return WYRELOG_E_POLICY;
  if (require_writable) {
    gint flags = fcntl (fd, F_GETFL);
    if (flags < 0 || (flags & O_ACCMODE) != O_RDWR)
      return WYRELOG_E_POLICY;
  }
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_fact_graph_provisioned_pair_revalidate
  (WylFactGraphProvisionedPair * pair) {
  if (pair == NULL || pair->references <= 0 || pair->operation_uuid == NULL
      || pair->stage_basename == NULL || pair->held_final_fd < 0)
    return WYRELOG_E_INVALID;
  g_autofree gchar *derived_stage = NULL;
  wyrelog_error_t rc = provisioning_stage_name_from_operation
        (pair->operation_uuid, &derived_stage);
  if (rc != WYRELOG_E_OK
      || g_strcmp0 (derived_stage, pair->stage_basename) != 0)
    return WYRELOG_E_POLICY;
#ifdef __APPLE__
  WylFactGraphDarwinOperationEvidence decoded = { 0 };
  rc = wyl_fact_graph_darwin_evidence_decode (pair->evidence.bytes,
          sizeof pair->evidence.bytes, pair->operation_uuid, &decoded);
  if (rc != WYRELOG_E_OK)
    return rc;
#endif
  rc = directory_revalidate (&pair->directory);
  if (rc == WYRELOG_E_OK)
    rc = provisioned_pair_fd_revalidate (pair, pair->held_final_fd, FALSE);
  if (rc == WYRELOG_E_OK && pair->writable_final_fd >= 0)
    rc = provisioned_pair_fd_revalidate (pair, pair->writable_final_fd, TRUE);
  struct stat named;
#ifdef __APPLE__
  if (rc == WYRELOG_E_OK
      && fstatat (pair->directory.graph_fd, pair->stage_basename, &named,
      AT_SYMLINK_NOFOLLOW) == 0)
    rc = WYRELOG_E_POLICY;
  else if (rc == WYRELOG_E_OK && errno != ENOENT)
    rc = errno_to_resolver_error (errno);
  if (rc == WYRELOG_E_OK
      && (fstatat (pair->directory.graph_fd, "facts.duckdb", &named,
      AT_SYMLINK_NOFOLLOW) != 0
      || !stat_matches (&named, pair->expected_device,
      pair->expected_inode, FALSE, 0600)
      || named.st_nlink != 1))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_darwin_evidence_compare (pair->directory.graph_fd,
            pair->held_final_fd, pair->operation_uuid, &decoded);
#else
  if (rc == WYRELOG_E_OK)
    rc = provisioned_pair_stat (&pair->directory, pair->stage_basename,
            "facts.duckdb", &named);
  if (rc == WYRELOG_E_OK
      && ((guint64) named.st_dev != pair->expected_device
      || (guint64) named.st_ino != pair->expected_inode))
    rc = WYRELOG_E_POLICY;
#endif
  if (rc == WYRELOG_E_OK)
    rc = directory_revalidate (&pair->directory);
#ifdef __APPLE__
  if (rc == WYRELOG_E_OK
      && fstatat (pair->directory.graph_fd, pair->stage_basename, &named,
      AT_SYMLINK_NOFOLLOW) == 0)
    rc = WYRELOG_E_POLICY;
  else if (rc == WYRELOG_E_OK && errno != ENOENT)
    rc = errno_to_resolver_error (errno);
  if (rc == WYRELOG_E_OK
      && (fstatat (pair->directory.graph_fd, "facts.duckdb", &named,
      AT_SYMLINK_NOFOLLOW) != 0
      || !stat_matches (&named, pair->expected_device,
      pair->expected_inode, FALSE, 0600)
      || named.st_nlink != 1))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_darwin_evidence_compare (pair->directory.graph_fd,
            pair->held_final_fd, pair->operation_uuid, &decoded);
#else
  if (rc == WYRELOG_E_OK)
    rc = provisioned_pair_stat (&pair->directory, pair->stage_basename,
            "facts.duckdb", &named);
  if (rc == WYRELOG_E_OK
      && ((guint64) named.st_dev != pair->expected_device
      || (guint64) named.st_ino != pair->expected_inode))
    rc = WYRELOG_E_POLICY;
#endif
  return rc;
}

wyrelog_error_t
wyl_fact_graph_provisioned_pair_revalidate_in_directory
  (WylFactGraphProvisionedPair *pair,
    const WylFactGraphDirectory *directory)
{
  if (pair == NULL || directory == NULL)
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = wyl_fact_graph_provisioned_pair_revalidate (pair);
  struct stat held = { 0 }, supplied = { 0 };
  if (rc == WYRELOG_E_OK
      && (pair->directory.graph_fd < 0 || directory->graph_fd < 0
      || fstat (pair->directory.graph_fd, &held) != 0
      || fstat (directory->graph_fd, &supplied) != 0))
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK
      && (held.st_dev != supplied.st_dev || held.st_ino != supplied.st_ino))
    rc = WYRELOG_E_POLICY;
  return rc;
}

wyrelog_error_t
wyl_fact_graph_provisioned_pair_main_identity
  (WylFactGraphProvisionedPair *pair,
    WylFactArtifactInventoryIdentity *out_identity)
{
  if (out_identity != NULL)
    memset (out_identity, 0, sizeof *out_identity);
  if (pair == NULL || out_identity == NULL)
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = wyl_fact_graph_provisioned_pair_revalidate (pair);
  if (rc == WYRELOG_E_OK) {
    out_identity->domain = pair->expected_device;
    out_identity->object = pair->expected_inode;
  }
#ifdef __APPLE__
  /* #1303: the journal stores the recorded device; the pair keeps live. */
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_darwin_lens_to_recorded (&pair->directory.darwin_lens,
            pair->expected_device, &out_identity->domain);
  if (rc != WYRELOG_E_OK)
    memset (out_identity, 0, sizeof *out_identity);
#endif
  return rc;
}

WylFactGraphProvisionedPair *
wyl_fact_graph_provisioned_pair_ref (WylFactGraphProvisionedPair *pair)
{
  if (pair != NULL)
    g_atomic_int_inc (&pair->references);
  return pair;
}

void
wyl_fact_graph_provisioned_pair_free (WylFactGraphProvisionedPair *pair)
{
  if (pair == NULL || !g_atomic_int_dec_and_test (&pair->references))
    return;
  if (pair->writable_final_fd >= 0)
    close (pair->writable_final_fd);
  if (pair->held_final_fd >= 0)
    close (pair->held_final_fd);
  wyl_fact_graph_directory_clear (&pair->directory);
  g_free (pair->operation_uuid);
  g_free (pair->stage_basename);
  g_free (pair);
}

#ifdef __APPLE__
wyrelog_error_t
wyl_fact_graph_directory_open_darwin_provisioned_pair_exact_with_evidence
  (WylFactGraphDirectory * directory, const gchar * operation_uuid,
    const WylFactGraphDarwinOperationEvidence * expected_evidence,
    WylFactGraphProvisionedPair ** out_pair)
{
  if (out_pair != NULL)
    *out_pair = NULL;
  if (directory == NULL || expected_evidence == NULL || out_pair == NULL)
    return WYRELOG_E_INVALID;

  WylFactGraphDarwinOperationEvidence decoded = { 0 };
  wyrelog_error_t rc = wyl_fact_graph_darwin_evidence_decode (
    expected_evidence->bytes, sizeof expected_evidence->bytes,
    operation_uuid, &decoded);
  g_autofree gchar *stage_basename = NULL;
  if (rc == WYRELOG_E_OK)
    rc = provisioning_stage_name_from_operation (operation_uuid,
            &stage_basename);
  struct stat stage;
  if (rc == WYRELOG_E_OK
      && fstatat (directory->graph_fd, stage_basename, &stage,
      AT_SYMLINK_NOFOLLOW) == 0)
    rc = WYRELOG_E_POLICY;
  else if (rc == WYRELOG_E_OK && errno != ENOENT)
    rc = errno_to_resolver_error (errno);

  gint held_fd = -1;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_directory_open_file (directory, "facts.duckdb", FALSE,
            &held_fd);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_darwin_evidence_compare (directory->graph_fd, held_fd,
            operation_uuid, &decoded);
  struct stat held = { 0 };
  if (rc == WYRELOG_E_OK
      && (fstat (held_fd, &held) != 0 || !S_ISREG (held.st_mode)
      || held.st_nlink != 1 || (held.st_mode & 07777) != 0600
      || held.st_uid != geteuid ()))
    rc = WYRELOG_E_POLICY;
  if (rc != WYRELOG_E_OK) {
    if (held_fd >= 0)
      close (held_fd);
    return rc;
  }

  WylFactGraphProvisionedPair *pair =
      g_try_new0 (WylFactGraphProvisionedPair, 1);
  if (pair == NULL) {
    close (held_fd);
    return WYRELOG_E_NOMEM;
  }
  pair->references = 1;
  pair->directory = (WylFactGraphDirectory) WYL_FACT_GRAPH_DIRECTORY_INIT;
  pair->held_final_fd = held_fd;
  pair->writable_final_fd = -1;
  pair->expected_device = held.st_dev;
  pair->expected_inode = held.st_ino;
  pair->expected_owner = held.st_uid;
  pair->evidence = decoded;
  pair->operation_uuid = try_strdup (operation_uuid);
  pair->stage_basename = g_steal_pointer (&stage_basename);
  if (pair->operation_uuid == NULL || pair->stage_basename == NULL)
    rc = WYRELOG_E_NOMEM;
  if (rc == WYRELOG_E_OK)
    rc = directory_clone (directory, &pair->directory);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_provisioned_pair_revalidate (pair);
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("provisioned-pair-pre-writable-open",
            directory->checkpoint_data);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_provisioned_pair_revalidate (pair);
  if (rc == WYRELOG_E_OK) {
    pair->writable_final_fd = openat (pair->directory.graph_fd,
            "facts.duckdb", O_RDWR | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (pair->writable_final_fd < 0)
      rc = errno_to_resolver_error (errno);
  }
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("provisioned-pair-post-writable-open",
            directory->checkpoint_data);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_provisioned_pair_revalidate (pair);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_graph_provisioned_pair_free (pair);
    return rc;
  }
  *out_pair = pair;
  return WYRELOG_E_OK;
}
#endif

wyrelog_error_t
wyl_fact_graph_directory_open_provisioned_pair_exact
  (WylFactGraphDirectory * directory, const gchar * operation_uuid,
    WylFactGraphProvisionedPair ** out_pair)
{
  if (out_pair != NULL)
    *out_pair = NULL;
  if (directory == NULL || out_pair == NULL)
    return WYRELOG_E_INVALID;
  g_autofree gchar *stage_basename = NULL;
  wyrelog_error_t rc = provisioning_stage_name_from_operation (operation_uuid,
          &stage_basename);
  if (rc != WYRELOG_E_OK)
    return rc;
#ifdef __APPLE__
  return WYRELOG_E_POLICY;
#else

  WylFactGraphRegularFile held =
      (WylFactGraphRegularFile) WYL_FACT_GRAPH_REGULAR_FILE_INIT;
  rc = wyl_fact_graph_directory_open_provisioned_final_exact (directory,
          operation_uuid, &held);
  if (rc != WYRELOG_E_OK)
    return rc;

  WylFactGraphProvisionedPair *pair =
      g_try_new0 (WylFactGraphProvisionedPair, 1);
  if (pair == NULL) {
    wyl_fact_graph_regular_file_clear (&held);
    return WYRELOG_E_NOMEM;
  }
  pair->references = 1;
  pair->directory = (WylFactGraphDirectory) WYL_FACT_GRAPH_DIRECTORY_INIT;
  pair->held_final_fd = held.fd;
  held.fd = -1;
  pair->writable_final_fd = -1;
  pair->expected_device = held.device;
  pair->expected_inode = held.inode;
  pair->expected_owner = (guint64) geteuid ();
  pair->operation_uuid = try_strdup (operation_uuid);
  pair->stage_basename = g_steal_pointer (&stage_basename);
  if (pair->operation_uuid == NULL || pair->stage_basename == NULL)
    rc = WYRELOG_E_NOMEM;
  if (rc == WYRELOG_E_OK)
    rc = directory_clone (directory, &pair->directory);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_provisioned_pair_revalidate (pair);
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("provisioned-pair-pre-writable-open",
            directory->checkpoint_data);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_provisioned_pair_revalidate (pair);
  if (rc == WYRELOG_E_OK) {
    pair->writable_final_fd = openat (pair->directory.graph_fd,
            "facts.duckdb", O_RDWR | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (pair->writable_final_fd < 0)
      rc = errno_to_resolver_error (errno);
  }
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("provisioned-pair-post-writable-open",
            directory->checkpoint_data);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_provisioned_pair_revalidate (pair);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_graph_provisioned_pair_free (pair);
    return rc;
  }
  *out_pair = pair;
  return WYRELOG_E_OK;
#endif
}

struct WylFactGraphProvisionedRestoreWitness
{
  WylFactGraphDirectory directory;
  gchar *companion_name;
  gchar *old_name;
  gchar *new_companion_name;
  gint companion_fd;
  gint new_companion_fd;
  guint64 expected_device;
  guint64 expected_inode;
  guint64 expected_new_device;
  guint64 expected_new_inode;
  WylFactGraphProvisionedRestoreSlot slot;
#ifdef __APPLE__
  /* Linux proves the old provisioned object through its second name, the
   * companion `provision-<uuid>.sqlite` at nlink 2.  A Darwin witness reuses
   * the fields above with these meanings: companion_name is the legacy stage
   * name, which must stay absent; old_name is `facts.duckdb` for READY_MAIN
   * or this restore's rollback name for RETAINED_ROLLBACK; companion_fd holds
   * the read-only descriptor on the old object at that name, at nlink 1,
   * through which this evidence is compared on every revalidation. */
  gchar *operation_uuid;
  WylFactGraphDarwinOperationEvidence evidence;
#endif
};
#ifdef __APPLE__

/* Look only at names. Darwin restore never uses a provisioning companion,
 * and even a foreign or nonregular entry with that name must be refused. */
static wyrelog_error_t
darwin_restore_provisioning_names_absent (const WylFactGraphDirectory *directory)
{
  /* Open a fresh stream for each pass without sharing the graph fd's cursor. */
  gint fd = openat (directory->graph_fd, ".",
          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0)
    return errno_to_resolver_error (errno);
  DIR *scan = fdopendir (fd);
  if (scan == NULL) {
    wyrelog_error_t rc = errno_to_resolver_error (errno);
    close (fd);
    return rc;
  }
  struct stat before = { 0 }, after = { 0 };
  wyrelog_error_t rc = WYRELOG_E_OK;
  if (fstat (fd, &before) != 0)
    rc = WYRELOG_E_IO;
  else if (!stat_matches (&before, directory->graph_device,
      directory->graph_inode, TRUE, 0700))
    rc = WYRELOG_E_POLICY;
  while (rc == WYRELOG_E_OK) {
    errno = 0;
    struct dirent *entry = readdir (scan);
    if (entry == NULL) {
      if (errno != 0)
        rc = errno_to_resolver_error (errno);
      break;
    }
    if (g_str_has_prefix (entry->d_name, "provision-")
        && g_str_has_suffix (entry->d_name, ".sqlite")) {
      rc = WYRELOG_E_POLICY;
      break;
    }
  }
  if (rc == WYRELOG_E_OK && fstat (fd, &after) != 0)
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK && !restore_inventory_same_stat (&before, &after))
    rc = WYRELOG_E_POLICY;
  if (closedir (scan) != 0 && rc == WYRELOG_E_OK)
    rc = WYRELOG_E_IO;
  return rc;
}

/* One pass of the Darwin proof: the held descriptor is still the
 * journal-pinned regular one-link 0600 object owned by this user, the
 * provisioning names are absent, old_name binds that same object, and the
 * descriptor-derived evidence equals the provisioning evidence.  For
 * RETAINED_ROLLBACK, `facts.duckdb` is absent or a different one-link 0600
 * file this user owns.  The dev/ino inequality there is load-bearing, not a
 * belt: a rename of the rollback name onto `facts.duckdb` between the two
 * name lookups keeps one link, and within a pass only that comparison
 * refuses it.  It compares live-space values: the witness took
 * expected_device from the directory's lens at construction (#1303).  The
 * caller-supplied directory's checkpoint, NULL outside tests, sits between
 * those lookups so a test can drive that rename. */
static wyrelog_error_t
darwin_restore_witness_pass (WylFactGraphProvisionedRestoreWitness *witness,
    const WylFactGraphDirectory *directory)
{
  struct stat held = { 0 }, named = { 0 };
  if (fstat (witness->companion_fd, &held) != 0)
    return WYRELOG_E_IO;
  if (!S_ISREG (held.st_mode) || held.st_nlink != 1
      || (held.st_mode & 07777) != 0600 || held.st_uid != geteuid ()
      || (guint64) held.st_dev != witness->expected_device
      || (guint64) held.st_ino != witness->expected_inode)
    return WYRELOG_E_POLICY;
  if (fstatat (witness->directory.graph_fd, witness->companion_name, &named,
      AT_SYMLINK_NOFOLLOW) == 0)
    return WYRELOG_E_POLICY;
  if (errno != ENOENT)
    return errno_to_resolver_error (errno);
  wyrelog_error_t rc = darwin_restore_provisioning_names_absent
        (&witness->directory);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (fstatat (witness->directory.graph_fd, witness->old_name, &named,
      AT_SYMLINK_NOFOLLOW) != 0)
    return errno_to_resolver_error (errno);
  if (!stat_matches (&named, witness->expected_device,
      witness->expected_inode, FALSE, 0600) || named.st_nlink != 1)
    return WYRELOG_E_POLICY;
  if (witness->slot == WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK) {
    if (directory->checkpoint != NULL) {
      rc = directory->checkpoint ("darwin-restore-witness-rollback-bound",
              directory->checkpoint_data);
      if (rc != WYRELOG_E_OK)
        return rc;
    }
    struct stat main = { 0 };
    if (fstatat (witness->directory.graph_fd,
        WYL_FACT_ARTIFACT_TRANSITION_FINAL_NAME, &main,
        AT_SYMLINK_NOFOLLOW) == 0) {
      if (!S_ISREG (main.st_mode) || main.st_nlink != 1
          || (main.st_mode & 07777) != 0600 || main.st_uid != geteuid ()
          || ((guint64) main.st_dev == witness->expected_device
          && (guint64) main.st_ino == witness->expected_inode))
        return WYRELOG_E_POLICY;
    } else if (errno != ENOENT)
      return errno_to_resolver_error (errno);
  }
  return wyl_fact_graph_darwin_evidence_compare (witness->directory.graph_fd,
             witness->companion_fd, witness->operation_uuid,
             &witness->evidence);
}
#endif

static gboolean
restore_witness_old_stat (const struct stat *st,
    const WylFactGraphProvisionedRestoreWitness *witness)
{
  return S_ISREG (st->st_mode) && st->st_nlink == 2
         && (st->st_mode & 07777) == 0600 && st->st_uid == geteuid ()
         && (guint64) st->st_dev == witness->expected_device
         && (guint64) st->st_ino == witness->expected_inode;
}

static wyrelog_error_t
restore_witness_name_exact (WylFactGraphProvisionedRestoreWitness *witness,
    const gchar *name, guint64 device, guint64 inode)
{
  struct stat before = { 0 }, held = { 0 }, after = { 0 };
  if (fstatat (witness->directory.graph_fd, name, &before,
      AT_SYMLINK_NOFOLLOW) != 0)
    return errno_to_resolver_error (errno);
  if (!S_ISREG (before.st_mode) || before.st_nlink != 2
      || (before.st_mode & 07777) != 0600 || before.st_uid != geteuid ()
      || (guint64) before.st_dev != device
      || (guint64) before.st_ino != inode)
    return WYRELOG_E_POLICY;
  gint fd = openat (witness->directory.graph_fd, name,
          O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
    return errno_to_resolver_error (errno);
  wyrelog_error_t rc = WYRELOG_E_OK;
  if (fstat (fd, &held) != 0
      || fstatat (witness->directory.graph_fd, name, &after,
      AT_SYMLINK_NOFOLLOW) != 0)
    rc = WYRELOG_E_IO;
  else if (!S_ISREG (held.st_mode) || held.st_nlink != 2
      || (held.st_mode & 07777) != 0600 || held.st_uid != geteuid ()
      || (guint64) held.st_dev != device || (guint64) held.st_ino != inode
      || !S_ISREG (after.st_mode) || after.st_nlink != 2
      || (after.st_mode & 07777) != 0600 || after.st_uid != geteuid ()
      || (guint64) after.st_dev != device || (guint64) after.st_ino != inode
      || held.st_dev != before.st_dev || held.st_ino != before.st_ino
      || after.st_dev != before.st_dev || after.st_ino != before.st_ino)
    rc = WYRELOG_E_POLICY;
  close (fd);
  return rc;
}

static wyrelog_error_t
restore_witness_name (WylFactGraphProvisionedRestoreWitness *witness,
    const gchar *name)
{
  return restore_witness_name_exact (witness, name,
             witness->expected_device, witness->expected_inode);
}

wyrelog_error_t
wyl_fact_graph_provisioned_restore_witness_revalidate
  (WylFactGraphProvisionedRestoreWitness *witness,
    const WylFactGraphDirectory *directory)
{
  if (witness == NULL || directory == NULL)
    return WYRELOG_E_INVALID;
#ifdef __APPLE__
  if ((witness->slot != WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN
      && witness->slot != WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK)
      || witness->operation_uuid == NULL || witness->companion_fd < 0)
    return WYRELOG_E_POLICY;
  wyrelog_error_t rc = directory_revalidate (&witness->directory);
  if (rc == WYRELOG_E_OK)
    rc = directory_revalidate ((WylFactGraphDirectory *) directory);
  struct stat held_graph = { 0 }, supplied_graph = { 0 };
  if (rc == WYRELOG_E_OK
      && (fstat (witness->directory.graph_fd, &held_graph) != 0
      || fstat (directory->graph_fd, &supplied_graph) != 0))
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK
      && (held_graph.st_dev != supplied_graph.st_dev
      || held_graph.st_ino != supplied_graph.st_ino))
    rc = WYRELOG_E_POLICY;
  for (guint pass = 0; rc == WYRELOG_E_OK && pass < 2; pass++) {
    rc = darwin_restore_witness_pass (witness, directory);
    if (rc == WYRELOG_E_OK)
      rc = directory_revalidate (&witness->directory);
  }
  return rc;
#else
  wyrelog_error_t rc = directory_revalidate (&witness->directory);
  if (rc == WYRELOG_E_OK)
    rc = directory_revalidate ((WylFactGraphDirectory *) directory);
  struct stat held_graph = { 0 }, supplied_graph = { 0 }, companion = { 0 };
  if (rc == WYRELOG_E_OK
      && (fstat (witness->directory.graph_fd, &held_graph) != 0
      || fstat (directory->graph_fd, &supplied_graph) != 0))
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK
      && (held_graph.st_dev != supplied_graph.st_dev
      || held_graph.st_ino != supplied_graph.st_ino))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK
      && (fstat (witness->companion_fd, &companion) != 0
      || !restore_witness_old_stat (&companion, witness)))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = restore_witness_name (witness, witness->companion_name);
  if (rc == WYRELOG_E_OK)
    rc = restore_witness_name (witness, witness->old_name);
  if (rc == WYRELOG_E_OK
      && witness->slot != WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN) {
    struct stat main = { 0 };
    if (fstatat (witness->directory.graph_fd,
        WYL_FACT_ARTIFACT_TRANSITION_FINAL_NAME, &main,
        AT_SYMLINK_NOFOLLOW) == 0) {
      guint links = witness->slot ==
          WYL_FACT_GRAPH_PROVISIONED_RESTORE_DUAL_COMPANION ? 2 : 1;
      if (!S_ISREG (main.st_mode) || main.st_nlink != links
          || (main.st_mode & 07777) != 0600 || main.st_uid != geteuid ()
          || ((guint64) main.st_dev == witness->expected_device
          && (guint64) main.st_ino == witness->expected_inode)
          || (witness->slot ==
          WYL_FACT_GRAPH_PROVISIONED_RESTORE_DUAL_COMPANION
          && ((guint64) main.st_dev != witness->expected_new_device
          || (guint64) main.st_ino != witness->expected_new_inode)))
        rc = WYRELOG_E_POLICY;
    } else if (errno != ENOENT || witness->slot ==
        WYL_FACT_GRAPH_PROVISIONED_RESTORE_DUAL_COMPANION)
      rc = errno == ENOENT ? WYRELOG_E_POLICY :
          errno_to_resolver_error (errno);
  }
  if (rc == WYRELOG_E_OK && witness->slot ==
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_DUAL_COMPANION) {
    struct stat new_companion = { 0 };
    if (witness->new_companion_fd < 0
        || fstat (witness->new_companion_fd, &new_companion) != 0
        || !S_ISREG (new_companion.st_mode)
        || new_companion.st_nlink != 2
        || (new_companion.st_mode & 07777) != 0600
        || new_companion.st_uid != geteuid ()
        || (guint64) new_companion.st_dev != witness->expected_new_device
        || (guint64) new_companion.st_ino != witness->expected_new_inode)
      rc = WYRELOG_E_POLICY;
    if (rc == WYRELOG_E_OK)
      rc = restore_witness_name_exact (witness,
              witness->new_companion_name, witness->expected_new_device,
              witness->expected_new_inode);
    if (rc == WYRELOG_E_OK)
      rc = restore_witness_name_exact (witness,
              WYL_FACT_ARTIFACT_TRANSITION_FINAL_NAME,
              witness->expected_new_device, witness->expected_new_inode);
  }
  if (rc == WYRELOG_E_OK)
    rc = restore_witness_name (witness, witness->companion_name);
  if (rc == WYRELOG_E_OK && witness->slot ==
      WYL_FACT_GRAPH_PROVISIONED_RESTORE_DUAL_COMPANION)
    rc = restore_witness_name_exact (witness, witness->new_companion_name,
            witness->expected_new_device, witness->expected_new_inode);
  if (rc == WYRELOG_E_OK)
    rc = restore_witness_name (witness, witness->old_name);
  if (rc == WYRELOG_E_OK)
    rc = directory_revalidate (&witness->directory);
  return rc;
#endif
}

void
wyl_fact_graph_provisioned_restore_witness_free
  (WylFactGraphProvisionedRestoreWitness *witness)
{
  if (witness == NULL)
    return;
  if (witness->companion_fd >= 0)
    close (witness->companion_fd);
  if (witness->new_companion_fd >= 0)
    close (witness->new_companion_fd);
  wyl_fact_graph_directory_clear (&witness->directory);
  g_free (witness->companion_name);
  g_free (witness->new_companion_name);
  g_free (witness->old_name);
#ifdef __APPLE__
  g_free (witness->operation_uuid);
#endif
  g_free (witness);
}

wyrelog_error_t
wyl_fact_graph_provisioned_restore_witness_open
  (WylFactGraphDirectory *directory, const gchar *provisioning_uuid,
    const gchar *restore_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    WylFactGraphProvisionedRestoreSlot slot,
    WylFactGraphProvisionedRestoreWitness **out_witness)
{
  if (out_witness != NULL)
    *out_witness = NULL;
  if (directory == NULL || expected_old_main == NULL || out_witness == NULL
      || (slot != WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN
      && slot != WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK)
      || expected_old_main->domain == 0 || expected_old_main->object == 0
      || expected_old_main->object_width != 0
      || !wyl_fact_artifact_inventory_identity_equal (expected_old_main,
      expected_old_main))
    return WYRELOG_E_INVALID;
#ifdef __APPLE__
  (void) provisioning_uuid;
  (void) restore_uuid;
  return WYRELOG_E_POLICY;
#else
  g_autofree gchar *companion = NULL;
  WylFactArtifactTransitionNames names = { 0 };
  wyrelog_error_t rc = provisioning_stage_name_from_operation
        (provisioning_uuid, &companion);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_names_derive (restore_uuid, &names);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_artifact_transition_names_clear (&names);
    return rc;
  }
  WylFactGraphProvisionedRestoreWitness *witness = g_try_new0
        (WylFactGraphProvisionedRestoreWitness, 1);
  if (witness == NULL) {
    wyl_fact_artifact_transition_names_clear (&names);
    return WYRELOG_E_NOMEM;
  }
  witness->directory = (WylFactGraphDirectory) WYL_FACT_GRAPH_DIRECTORY_INIT;
  witness->companion_fd = -1;
  witness->new_companion_fd = -1;
  witness->companion_name = g_steal_pointer (&companion);
  witness->old_name = slot == WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN
    ? g_strdup (WYL_FACT_ARTIFACT_TRANSITION_FINAL_NAME)
    : g_steal_pointer (&names.rollback);
  witness->expected_device = expected_old_main->domain;
  witness->expected_inode = expected_old_main->object;
  witness->slot = slot;
  wyl_fact_artifact_transition_names_clear (&names);
  if (witness->old_name == NULL)
    rc = WYRELOG_E_NOMEM;
  if (rc == WYRELOG_E_OK)
    rc = directory_clone (directory, &witness->directory);
  if (rc == WYRELOG_E_OK) {
    witness->companion_fd = openat (witness->directory.graph_fd,
            witness->companion_name,
            O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (witness->companion_fd < 0)
      rc = errno_to_resolver_error (errno);
  }
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_provisioned_restore_witness_revalidate (witness,
            directory);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_graph_provisioned_restore_witness_free (witness);
    return rc;
  }
  *out_witness = witness;
  return WYRELOG_E_OK;
#endif
}
#ifdef __APPLE__

wyrelog_error_t
wyl_fact_graph_provisioned_restore_witness_open_with_evidence
  (WylFactGraphDirectory *directory, const gchar *provisioning_uuid,
    const WylFactGraphDarwinOperationEvidence *expected_evidence,
    const gchar *restore_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    WylFactGraphProvisionedRestoreSlot slot,
    WylFactGraphProvisionedRestoreWitness **out_witness)
{
  if (out_witness != NULL)
    *out_witness = NULL;
  if (directory == NULL || expected_evidence == NULL
      || expected_old_main == NULL || out_witness == NULL
      || (slot != WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN
      && slot != WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK)
      || expected_old_main->domain == 0 || expected_old_main->object == 0
      || expected_old_main->object_width != 0
      || !wyl_fact_artifact_inventory_identity_equal (expected_old_main,
      expected_old_main))
    return WYRELOG_E_INVALID;
  /* RETAINED_ROLLBACK proves the old object at this restore's
   * operation-derived rollback name, never at a name found by its ID (ADR
   * 0006, "Restore witness"). */
  WylFactGraphDarwinOperationEvidence decoded = { 0 };
  wyrelog_error_t rc = wyl_fact_graph_darwin_evidence_decode (
    expected_evidence->bytes, sizeof expected_evidence->bytes,
    provisioning_uuid, &decoded);
  /* #1303: under an active lens an old main off the recorded device is
   * refused. */
  guint64 old_live_device = 0;
  if (rc == WYRELOG_E_OK
      && wyl_fact_graph_darwin_lens_to_live_exact (&directory->darwin_lens,
      expected_old_main->domain, &old_live_device) != WYRELOG_E_OK)
    rc = WYRELOG_E_POLICY;
  g_autofree gchar *companion = NULL;
  if (rc == WYRELOG_E_OK)
    rc = provisioning_stage_name_from_operation (provisioning_uuid,
            &companion);
  WylFactArtifactTransitionNames names = { 0 };
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_names_derive (restore_uuid, &names);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_artifact_transition_names_clear (&names);
    return rc;
  }
  WylFactGraphProvisionedRestoreWitness *witness = g_try_new0
        (WylFactGraphProvisionedRestoreWitness, 1);
  if (witness == NULL) {
    wyl_fact_artifact_transition_names_clear (&names);
    return WYRELOG_E_NOMEM;
  }
  witness->directory = (WylFactGraphDirectory) WYL_FACT_GRAPH_DIRECTORY_INIT;
  witness->companion_fd = -1;
  witness->new_companion_fd = -1;
  witness->companion_name = g_steal_pointer (&companion);
  witness->old_name = slot == WYL_FACT_GRAPH_PROVISIONED_RESTORE_READY_MAIN
    ? g_strdup (WYL_FACT_ARTIFACT_TRANSITION_FINAL_NAME)
    : g_steal_pointer (&names.rollback);
  wyl_fact_artifact_transition_names_clear (&names);
  witness->operation_uuid = try_strdup (provisioning_uuid);
  witness->evidence = decoded;
  witness->expected_device = old_live_device;
  witness->expected_inode = expected_old_main->object;
  witness->slot = slot;
  if (witness->old_name == NULL || witness->operation_uuid == NULL)
    rc = WYRELOG_E_NOMEM;
  if (rc == WYRELOG_E_OK)
    rc = directory_clone (directory, &witness->directory);
  struct stat stage;
  if (rc == WYRELOG_E_OK
      && fstatat (witness->directory.graph_fd, witness->companion_name,
      &stage, AT_SYMLINK_NOFOLLOW) == 0)
    rc = WYRELOG_E_POLICY;
  else if (rc == WYRELOG_E_OK && errno != ENOENT)
    rc = errno_to_resolver_error (errno);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_directory_open_file (&witness->directory,
            witness->old_name, FALSE, &witness->companion_fd);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_provisioned_restore_witness_revalidate (witness,
            directory);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_graph_provisioned_restore_witness_free (witness);
    return rc;
  }
  *out_witness = witness;
  return WYRELOG_E_OK;
}

/* The journal's "sha256:" form, lowercase only.  A copy of the restore
 * stage's parser: the locator does not depend on offline restore. */
static gboolean
darwin_replacement_checksum_parse (const gchar *text, guint8 digest[32])
{
  if (text == NULL)
    return FALSE;
  gsize length = 0;
  while (length < 72 && text[length] != '\0')
    length++;
  if (length != 71 || !g_str_has_prefix (text, "sha256:"))
    return FALSE;
  for (guint i = 0; i < 64; i++) {
    gchar c = text[7 + i];
    if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
      return FALSE;
    guint8 nibble = (guint8) g_ascii_xdigit_value (c);
    if (i % 2 == 0)
      digest[i / 2] = (guint8) (nibble << 4);
    else
      digest[i / 2] |= nibble;
  }
  return TRUE;
}

static wyrelog_error_t
darwin_replacement_legacy_absent (WylFactGraphDirectory *directory,
    const gchar *legacy_name)
{
  struct stat legacy;
  if (fstatat (directory->graph_fd, legacy_name, &legacy,
      AT_SYMLINK_NOFOLLOW) == 0)
    return WYRELOG_E_POLICY;
  return errno == ENOENT ? WYRELOG_E_OK : errno_to_resolver_error (errno);
}

/* The cheap pins on the held descriptor and the canonical name.  Once a
 * descriptor is held, a missing name is a substitution, not an absence. */
static wyrelog_error_t
darwin_replacement_main_pass (WylFactGraphDirectory *directory, gint fd,
    const WylFactArtifactInventoryIdentity *staged_main,
    guint64 logical_bytes, const gchar *legacy_name, struct stat *out_held)
{
  wyrelog_error_t rc = directory_revalidate (directory);
  if (rc == WYRELOG_E_OK)
    rc = darwin_final_name_revalidate (directory, fd, staged_main->domain,
            staged_main->object);
  if (rc == WYRELOG_E_NOT_FOUND)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK && fstat (fd, out_held) != 0)
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK && (out_held->st_size < 0
      || (guint64) out_held->st_size != logical_bytes))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = darwin_replacement_legacy_absent (directory, legacy_name);
  return rc;
}

/* Read exactly logical_bytes and never past them; growth is the second
 * pass's size check.  Any short read is a refusal, as in the stage
 * verifier. */
static wyrelog_error_t
darwin_replacement_main_digest (WylFactGraphDirectory *directory, gint fd,
    guint64 logical_bytes, const guint8 expected_digest[32])
{
  const gsize chunk = 64 * 1024;
  g_autoptr (GChecksum) checksum = g_checksum_new (G_CHECKSUM_SHA256);
  g_autofree guint8 *buffer = g_try_malloc (chunk);
  if (checksum == NULL || buffer == NULL)
    return WYRELOG_E_NOMEM;
  guint64 offset = 0;
  while (offset < logical_bytes) {
    gsize request = (gsize) MIN ((guint64) chunk, logical_bytes - offset);
    ssize_t received = pread (fd, buffer, request, (off_t) offset);
    if (received < 0 && errno == EINTR)
      continue;
    if (received < 0)
      return WYRELOG_E_IO;
    if ((gsize) received != request)
      return WYRELOG_E_POLICY;
    g_checksum_update (checksum, buffer, received);
    offset += request;
    if (directory->checkpoint != NULL) {
      wyrelog_error_t rc =
          directory->checkpoint ("darwin-replacement-main-read-chunk",
              directory->checkpoint_data);
      if (rc != WYRELOG_E_OK)
        return rc;
    }
  }
  guint8 digest[32];
  gsize size = sizeof digest;
  g_checksum_get_digest (checksum, digest, &size);
  return size == sizeof digest && memcmp (digest, expected_digest, size) == 0
         ? WYRELOG_E_OK : WYRELOG_E_POLICY;
}

/* Capture when expected_evidence is NULL, compare otherwise.  The capture
 * or comparison runs on the hashed descriptor, between the two passes. */
static wyrelog_error_t
darwin_replacement_main_prove (WylFactGraphDirectory *directory,
    const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *staged_main,
    guint64 logical_bytes, const gchar *checksum,
    const WylFactGraphDarwinOperationEvidence *expected_evidence,
    WylFactGraphDarwinOperationEvidence *out_evidence)
{
  guint8 expected_digest[32];
  if (directory == NULL || staged_main == NULL || staged_main->domain == 0
      || staged_main->object == 0 || staged_main->object_width != 0
      || !wyl_fact_artifact_inventory_identity_equal (staged_main,
      staged_main)
      || logical_bytes == 0 || logical_bytes > G_MAXINT64
      || !darwin_replacement_checksum_parse (checksum, expected_digest)
      || !wyl_fact_graph_darwin_operation_uuid_is_valid (replacement_uuid))
    return WYRELOG_E_INVALID;
  /* #1303: both passes compare the live copy of the journal's stage; under
   * an active lens one off the recorded device is refused. */
  WylFactArtifactInventoryIdentity live_main = *staged_main;
  if (wyl_fact_graph_darwin_lens_to_live_exact (&directory->darwin_lens,
      staged_main->domain, &live_main.domain) != WYRELOG_E_OK)
    return WYRELOG_E_POLICY;
  staged_main = &live_main;

  WylFactGraphDarwinOperationEvidence decoded = { 0 };
  wyrelog_error_t rc = WYRELOG_E_OK;
  if (expected_evidence != NULL)
    rc = wyl_fact_graph_darwin_evidence_decode (expected_evidence->bytes,
            sizeof expected_evidence->bytes, replacement_uuid, &decoded);
  g_autofree gchar *legacy_name = NULL;
  if (rc == WYRELOG_E_OK)
    rc = provisioning_stage_name_from_operation (replacement_uuid,
            &legacy_name);
  if (rc == WYRELOG_E_OK)
    rc = directory_revalidate (directory);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_darwin_volume_preflight (directory->graph_fd);
  if (rc == WYRELOG_E_OK)
    rc = darwin_replacement_legacy_absent (directory, legacy_name);
  gint fd = -1;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_directory_open_file (directory, "facts.duckdb", FALSE,
            &fd);
  struct stat before;
  struct stat after;
  if (rc == WYRELOG_E_OK)
    rc = darwin_replacement_main_pass (directory, fd, staged_main,
            logical_bytes, legacy_name, &before);
  if (rc == WYRELOG_E_OK)
    rc = darwin_replacement_main_digest (directory, fd, logical_bytes,
            expected_digest);
  WylFactGraphDarwinOperationEvidence captured = { 0 };
  if (rc == WYRELOG_E_OK && expected_evidence == NULL)
    rc = wyl_fact_graph_darwin_evidence_capture (directory->graph_fd, fd,
            replacement_uuid, &captured);
  else if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_darwin_evidence_compare (directory->graph_fd, fd,
            replacement_uuid, &decoded);
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("darwin-replacement-main-read",
            directory->checkpoint_data);
  if (rc == WYRELOG_E_OK)
    rc = darwin_replacement_main_pass (directory, fd, staged_main,
            logical_bytes, legacy_name, &after);
  /* Mutation timestamps catch a same-size write into bytes already hashed;
   * the caller's lease and quiescence are what exclude it. */
  if (rc == WYRELOG_E_OK && !restore_inventory_same_stat (&before, &after))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK && expected_evidence == NULL)
    rc = wyl_fact_graph_darwin_evidence_compare (directory->graph_fd, fd,
            replacement_uuid, &captured);
  if (fd >= 0)
    close (fd);
  if (rc == WYRELOG_E_OK && out_evidence != NULL)
    *out_evidence = captured;
  return rc;
}

wyrelog_error_t
wyl_fact_graph_directory_capture_darwin_replacement_evidence (
  WylFactGraphDirectory *directory, const gchar *replacement_uuid,
  const WylFactArtifactInventoryIdentity *staged_main, guint64 logical_bytes,
  const gchar *checksum, WylFactGraphDarwinOperationEvidence *out_evidence)
{
  if (out_evidence == NULL)
    return WYRELOG_E_INVALID;
  memset (out_evidence, 0, sizeof *out_evidence);
  return darwin_replacement_main_prove (directory, replacement_uuid,
             staged_main, logical_bytes, checksum, NULL, out_evidence);
}

wyrelog_error_t
wyl_fact_graph_directory_compare_darwin_replacement_evidence (
  WylFactGraphDirectory *directory, const gchar *replacement_uuid,
  const WylFactArtifactInventoryIdentity *staged_main, guint64 logical_bytes,
  const gchar *checksum,
  const WylFactGraphDarwinOperationEvidence *expected_evidence)
{
  if (expected_evidence == NULL)
    return WYRELOG_E_INVALID;
  return darwin_replacement_main_prove (directory, replacement_uuid,
             staged_main, logical_bytes, checksum, expected_evidence, NULL);
}

/* The Darwin twin of the Linux restore_post_publish_authority, which this
 * build does not compile. */
static wyrelog_error_t
darwin_post_publish_authority (WylFactGraphResolver *resolver,
    WylFactGraphDirectory *directory, WylFactRootWriterLease *lease)
{
  wyrelog_error_t rc = wyl_fact_root_writer_lease_authorizes_resolver
        (lease, resolver);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (directory->root_device != resolver->device
      || directory->root_inode != resolver->inode)
    return WYRELOG_E_POLICY;
  return directory_revalidate (directory);
}

/* Enumerate the complete published namespace: the new main, the rollback
 * name when rollback_present and never otherwise, and at most the lock,
 * each one-link 0600 and owned.  The lock is never the old main: renamed
 * there it would keep one link.  No file is opened; the witness holds the
 * old main and the caller's capture or compare reads the new one.  Names
 * match byte for byte, so a case variant of a listed name is refused as
 * unlisted. */
static wyrelog_error_t
darwin_post_publish_inventory (WylFactGraphDirectory *directory,
    const gchar *rollback,
    const WylFactArtifactInventoryIdentity *old_identity,
    const WylFactArtifactInventoryIdentity *new_identity,
    guint64 logical_bytes, gboolean rollback_present)
{
  /* #1303: the journal's identities are read once, in live space; under an
   * active lens one off the recorded device is refused. */
  WylFactArtifactInventoryIdentity live_old = *old_identity;
  WylFactArtifactInventoryIdentity live_new = *new_identity;
  if (wyl_fact_graph_darwin_lens_to_live_exact (&directory->darwin_lens,
      old_identity->domain, &live_old.domain) != WYRELOG_E_OK
      || wyl_fact_graph_darwin_lens_to_live_exact (&directory->darwin_lens,
      new_identity->domain, &live_new.domain) != WYRELOG_E_OK)
    return WYRELOG_E_POLICY;
  old_identity = &live_old;
  new_identity = &live_new;
  const gchar *allowed[] = { WYL_FACT_ARTIFACT_TRANSITION_FINAL_NAME,
                             rollback,
                             WYL_FACT_ARTIFACT_TRANSITION_LOCK_NAME };
  gboolean seen[G_N_ELEMENTS (allowed)] = { FALSE };
  gint scan_fd = openat (directory->graph_fd, ".",
          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (scan_fd < 0)
    return errno_to_resolver_error (errno);
  struct stat before = { 0 }, after = { 0 };
  wyrelog_error_t rc = fstat (scan_fd, &before) == 0
      ? WYRELOG_E_OK : WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK
      && !stat_matches (&before, directory->graph_device,
      directory->graph_inode, TRUE, 0700))
    rc = WYRELOG_E_POLICY;
  DIR *scan = NULL;
  if (rc == WYRELOG_E_OK) {
    scan = fdopendir (scan_fd);
    if (scan == NULL)
      rc = errno_to_resolver_error (errno);
    else
      scan_fd = -1;
  }
  guint count = 0;
  while (rc == WYRELOG_E_OK) {
    errno = 0;
    struct dirent *entry = readdir (scan);
    if (entry == NULL) {
      if (errno != 0)
        rc = errno_to_resolver_error (errno);
      break;
    }
    if (++count > 5) {
      rc = WYRELOG_E_POLICY;
      break;
    }
    if (strcmp (entry->d_name, ".") == 0
        || strcmp (entry->d_name, "..") == 0)
      continue;
    guint slot = 0;
    while (slot < G_N_ELEMENTS (allowed)
        && strcmp (entry->d_name, allowed[slot]) != 0)
      slot++;
    if (slot == G_N_ELEMENTS (allowed) || seen[slot]) {
      rc = WYRELOG_E_POLICY;
      break;
    }
    seen[slot] = TRUE;
    struct stat named = { 0 };
    if (fstatat (directory->graph_fd, allowed[slot], &named,
        AT_SYMLINK_NOFOLLOW) != 0) {
      rc = errno == ENOENT ? WYRELOG_E_POLICY : errno_to_resolver_error (errno);
      break;
    }
    const WylFactArtifactInventoryIdentity *expected = slot == 0
        ? new_identity : slot == 1 ? old_identity : NULL;
    if (!S_ISREG (named.st_mode) || named.st_nlink != 1
        || named.st_size < 0 || named.st_uid != geteuid ()
        || (named.st_mode & 07777) != 0600
        || (expected != NULL
        && ((guint64) named.st_dev != expected->domain
        || (guint64) named.st_ino != expected->object))
        || (slot == 2 && (guint64) named.st_dev == old_identity->domain
        && (guint64) named.st_ino == old_identity->object)
        || (slot == 0 && (guint64) named.st_size != logical_bytes)) {
      rc = WYRELOG_E_POLICY;
      break;
    }
  }
  if (rc == WYRELOG_E_OK && (!seen[0] || seen[1] != rollback_present))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK && fstat (directory->graph_fd, &after) != 0)
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK
      && !restore_inventory_same_stat (&before, &after))
    rc = WYRELOG_E_POLICY;
  if (scan != NULL)
    closedir (scan);
  if (scan_fd >= 0)
    close (scan_fd);
  return rc;
}

/* The post-publication namespace proof both public shapes share.  A NULL
 * replacement_uuid means none is reserved yet: new_legacy stays NULL, so
 * the legacy-name comparison cannot match, and the closed inventory still
 * refuses every `provision-*.sqlite` name.  Every INVALID check precedes
 * the first filesystem access. */
static wyrelog_error_t
darwin_post_publish_namespace (WylFactGraphResolver *resolver,
    WylFactGraphDirectory *directory, WylFactRootWriterLease *lease,
    const gchar *old_provisioning_uuid,
    const WylFactGraphDarwinOperationEvidence *old_evidence,
    const gchar *restore_uuid, const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    guint64 logical_bytes)
{
  if (resolver == NULL || directory == NULL || lease == NULL
      || old_evidence == NULL || expected_old_main == NULL
      || expected_new_main == NULL)
    return WYRELOG_E_INVALID;
  g_autofree gchar *old_legacy = NULL;
  g_autofree gchar *new_legacy = NULL;
  WylFactArtifactTransitionNames names = { 0 };
  wyrelog_error_t rc = provisioning_stage_name_from_operation
        (old_provisioning_uuid, &old_legacy);
  if (rc == WYRELOG_E_OK && replacement_uuid != NULL)
    rc = provisioning_stage_name_from_operation (replacement_uuid,
            &new_legacy);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_names_derive (restore_uuid, &names);
  if (rc == WYRELOG_E_OK
      && (g_strcmp0 (old_legacy, new_legacy) == 0
      || !restore_inventory_identity_valid (expected_old_main)
      || !restore_inventory_identity_valid (expected_new_main)
      || expected_old_main->domain == 0 || expected_old_main->object == 0
      || expected_new_main->domain == 0 || expected_new_main->object == 0
      || wyl_fact_artifact_inventory_identity_equal (expected_old_main,
      expected_new_main)))
    rc = WYRELOG_E_INVALID;
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_authority (resolver, directory, lease);
  /* The witness refuses provisioning names and checks the rollback
   * object. The closed inventory also requires the new main. */
  g_autoptr (WylFactGraphProvisionedRestoreWitness) witness = NULL;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_provisioned_restore_witness_open_with_evidence
          (directory, old_provisioning_uuid, old_evidence, restore_uuid,
            expected_old_main,
            WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK, &witness);
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_inventory (directory, names.rollback,
            expected_old_main, expected_new_main, logical_bytes, TRUE);
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_authority (resolver, directory, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_provisioned_restore_witness_revalidate (witness,
            directory);
  wyl_fact_artifact_transition_names_clear (&names);
  return rc;
}

wyrelog_error_t
wyl_fact_graph_restore_darwin_post_publish_shape_open
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *old_provisioning_uuid,
    const WylFactGraphDarwinOperationEvidence *old_evidence,
    const gchar *restore_uuid, const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    guint64 logical_bytes)
{
  if (replacement_uuid == NULL)
    return WYRELOG_E_INVALID;
  return darwin_post_publish_namespace (resolver, directory, lease,
             old_provisioning_uuid, old_evidence, restore_uuid,
             replacement_uuid, expected_old_main, expected_new_main,
             logical_bytes);
}

wyrelog_error_t
wyl_fact_graph_restore_darwin_unreserved_post_publish_shape_open
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *old_provisioning_uuid,
    const WylFactGraphDarwinOperationEvidence *old_evidence,
    const gchar *restore_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    guint64 logical_bytes)
{
  return darwin_post_publish_namespace (resolver, directory, lease,
             old_provisioning_uuid, old_evidence, restore_uuid, NULL,
             expected_old_main, expected_new_main, logical_bytes);
}

wyrelog_error_t
wyl_fact_graph_restore_darwin_selected_cleanup_shape_open
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *old_provisioning_uuid,
    const WylFactGraphDarwinOperationEvidence *old_evidence,
    const gchar *restore_uuid, const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    guint64 logical_bytes, WylFactGraphRestoreSelectedCleanupShape *out_shape)
{
  if (out_shape != NULL)
    *out_shape = WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID;
  if (resolver == NULL || directory == NULL || lease == NULL
      || old_evidence == NULL || expected_old_main == NULL
      || expected_new_main == NULL || out_shape == NULL)
    return WYRELOG_E_INVALID;
  WylFactArtifactTransitionNames names = { 0 };
  wyrelog_error_t rc = wyl_fact_artifact_transition_names_derive
        (restore_uuid, &names);
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_authority (resolver, directory, lease);
  /* The rollback name decides the shape; DUAL then proves the old main
   * there by evidence, and TERMINAL refuses the name if it reappears. */
  gboolean dual = FALSE;
  struct stat rollback;
  if (rc == WYRELOG_E_OK
      && fstatat (directory->graph_fd, names.rollback, &rollback,
      AT_SYMLINK_NOFOLLOW) == 0)
    dual = TRUE;
  else if (rc == WYRELOG_E_OK && errno != ENOENT)
    rc = errno_to_resolver_error (errno);
  if (rc == WYRELOG_E_OK && dual)
    rc = wyl_fact_graph_restore_darwin_post_publish_shape_open (resolver,
            directory, lease, old_provisioning_uuid, old_evidence,
            restore_uuid, replacement_uuid, expected_old_main,
            expected_new_main, logical_bytes);
  g_autofree gchar *old_legacy = NULL;
  g_autofree gchar *new_legacy = NULL;
  if (rc == WYRELOG_E_OK && !dual)
    rc = provisioning_stage_name_from_operation (old_provisioning_uuid,
            &old_legacy);
  if (rc == WYRELOG_E_OK && !dual)
    rc = provisioning_stage_name_from_operation (replacement_uuid,
            &new_legacy);
  if (rc == WYRELOG_E_OK && !dual
      && (g_strcmp0 (old_legacy, new_legacy) == 0
      || !restore_inventory_identity_valid (expected_old_main)
      || !restore_inventory_identity_valid (expected_new_main)
      || expected_old_main->domain == 0 || expected_old_main->object == 0
      || expected_new_main->domain == 0 || expected_new_main->object == 0
      || wyl_fact_artifact_inventory_identity_equal (expected_old_main,
      expected_new_main)))
    rc = WYRELOG_E_INVALID;
  if (rc == WYRELOG_E_OK && !dual && directory->checkpoint != NULL)
    rc = directory->checkpoint ("darwin-selected-cleanup-terminal",
            directory->checkpoint_data);
  if (rc == WYRELOG_E_OK && !dual)
    rc = darwin_post_publish_inventory (directory, names.rollback,
            expected_old_main, expected_new_main, logical_bytes, FALSE);
  if (rc == WYRELOG_E_OK && !dual)
    rc = darwin_post_publish_authority (resolver, directory, lease);
  if (rc == WYRELOG_E_OK)
    *out_shape = dual ? WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL
      : WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL;
  wyl_fact_artifact_transition_names_clear (&names);
  return rc;
}

/* The witness descriptor is the evidence-proved old main.  After the final
 * revalidation a same-user actor can still swap, link or remove the
 * rollback name, so unlinkat may remove another object, find no name, or
 * leave this one a link elsewhere.  A link count above zero on the held
 * descriptor refuses this call as interfered with; it is not the acceptance
 * criterion.  That is the final TERMINAL proof of the graph directory, on
 * this call and on the retry from the TERMINAL any refusal after the unlink
 * leaves, which may succeed with the old main alive outside the directory. */
wyrelog_error_t
wyl_fact_graph_restore_darwin_selected_cleanup_execute
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *old_provisioning_uuid,
    const WylFactGraphDarwinOperationEvidence *old_evidence,
    const gchar *restore_uuid, const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    guint64 logical_bytes)
{
  WylFactGraphRestoreSelectedCleanupShape shape =
      WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID;
  wyrelog_error_t rc =
      wyl_fact_graph_restore_darwin_selected_cleanup_shape_open (resolver,
          directory, lease, old_provisioning_uuid, old_evidence,
          restore_uuid, replacement_uuid, expected_old_main,
          expected_new_main, logical_bytes, &shape);
  if (rc != WYRELOG_E_OK)
    return rc;
  WylFactArtifactTransitionNames names = { 0 };
  rc = wyl_fact_artifact_transition_names_derive (restore_uuid, &names);
  if (rc == WYRELOG_E_OK
      && shape == WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL) {
    g_autoptr (WylFactGraphProvisionedRestoreWitness) witness = NULL;
    rc = wyl_fact_graph_provisioned_restore_witness_open_with_evidence
          (directory, old_provisioning_uuid, old_evidence, restore_uuid,
            expected_old_main,
            WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK, &witness);
    if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
      rc = directory->checkpoint
            ("restore-selected-darwin-before-rollback-unlink",
              directory->checkpoint_data);
    if (rc == WYRELOG_E_OK)
      rc = darwin_post_publish_authority (resolver, directory, lease);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_graph_provisioned_restore_witness_revalidate (witness,
              directory);
    if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
      rc = directory->checkpoint ("restore-selected-darwin-rollback-proved",
              directory->checkpoint_data);
    if (rc == WYRELOG_E_OK
        && unlinkat (directory->graph_fd, names.rollback, 0) != 0)
      rc = errno_to_resolver_error (errno);
    struct stat held = { 0 };
    if (rc == WYRELOG_E_OK && fstat (witness->companion_fd, &held) != 0)
      rc = WYRELOG_E_IO;
    if (rc == WYRELOG_E_OK && held.st_nlink != 0)
      rc = WYRELOG_E_POLICY;
    if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
      rc = directory->checkpoint
            ("restore-selected-darwin-after-rollback-unlink",
              directory->checkpoint_data);
  }
  if (rc == WYRELOG_E_OK
      && !wyl_fact_artifact_durability_sync_fd_proven (directory->graph_fd))
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("restore-selected-darwin-after-final-dir-sync",
            directory->checkpoint_data);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_restore_darwin_selected_cleanup_shape_open (resolver,
            directory, lease, old_provisioning_uuid, old_evidence,
            restore_uuid, replacement_uuid, expected_old_main,
            expected_new_main, logical_bytes, &shape);
  if (rc == WYRELOG_E_OK
      && shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL)
    rc = WYRELOG_E_POLICY;
  wyl_fact_artifact_transition_names_clear (&names);
  return rc;
}

/* The live namespace after promotion: `facts.duckdb`, which must still
 * name the evidence-proved descriptor held_main, and at most the lock, each
 * one-link 0600 and owned; every other name is refused.  Unlike
 * darwin_post_publish_inventory it pins no size, as a live main grows, and
 * no journal device, which a remount may change.  The lock is refused as
 * the old main by file ID alone: on a volume that passed the capability
 * gate in the caller's evidence compare, file IDs are not recycled. */
static wyrelog_error_t
darwin_published_inventory (WylFactGraphDirectory *directory,
    const struct stat *held_main,
    const WylFactArtifactInventoryIdentity *old_identity)
{
  const gchar *allowed[] = { WYL_FACT_ARTIFACT_TRANSITION_FINAL_NAME,
                             WYL_FACT_ARTIFACT_TRANSITION_LOCK_NAME };
  gboolean seen[G_N_ELEMENTS (allowed)] = { FALSE };
  gint scan_fd = openat (directory->graph_fd, ".",
          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (scan_fd < 0)
    return errno_to_resolver_error (errno);
  struct stat before = { 0 }, after = { 0 };
  wyrelog_error_t rc = fstat (scan_fd, &before) == 0
      ? WYRELOG_E_OK : WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK
      && !stat_matches (&before, directory->graph_device,
      directory->graph_inode, TRUE, 0700))
    rc = WYRELOG_E_POLICY;
  DIR *scan = NULL;
  if (rc == WYRELOG_E_OK) {
    scan = fdopendir (scan_fd);
    if (scan == NULL)
      rc = errno_to_resolver_error (errno);
    else
      scan_fd = -1;
  }
  guint count = 0;
  while (rc == WYRELOG_E_OK) {
    errno = 0;
    struct dirent *entry = readdir (scan);
    if (entry == NULL) {
      if (errno != 0)
        rc = errno_to_resolver_error (errno);
      break;
    }
    if (++count > 4) {
      rc = WYRELOG_E_POLICY;
      break;
    }
    if (strcmp (entry->d_name, ".") == 0
        || strcmp (entry->d_name, "..") == 0)
      continue;
    guint slot = 0;
    while (slot < G_N_ELEMENTS (allowed)
        && strcmp (entry->d_name, allowed[slot]) != 0)
      slot++;
    if (slot == G_N_ELEMENTS (allowed) || seen[slot]) {
      rc = WYRELOG_E_POLICY;
      break;
    }
    seen[slot] = TRUE;
    struct stat named = { 0 };
    if (fstatat (directory->graph_fd, allowed[slot], &named,
        AT_SYMLINK_NOFOLLOW) != 0) {
      rc = errno == ENOENT ? WYRELOG_E_POLICY : errno_to_resolver_error (errno);
      break;
    }
    if (!S_ISREG (named.st_mode) || named.st_nlink != 1
        || named.st_uid != geteuid ()
        || (named.st_mode & 07777) != 0600
        || (slot == 0 && (named.st_dev != held_main->st_dev
        || named.st_ino != held_main->st_ino))
        || (slot == 1 && (guint64) named.st_ino == old_identity->object)) {
      rc = WYRELOG_E_POLICY;
      break;
    }
  }
  if (rc == WYRELOG_E_OK && !seen[0])
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK && fstat (directory->graph_fd, &after) != 0)
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK
      && !restore_inventory_same_stat (&before, &after))
    rc = WYRELOG_E_POLICY;
  if (scan != NULL)
    closedir (scan);
  if (scan_fd >= 0)
    close (scan_fd);
  return rc;
}

wyrelog_error_t
wyl_fact_graph_restore_darwin_published_terminal_prove
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *replacement_uuid,
    const WylFactGraphDarwinOperationEvidence *replacement_evidence,
    const WylFactArtifactInventoryIdentity *expected_old_main)
{
  if (resolver == NULL || directory == NULL || lease == NULL
      || replacement_evidence == NULL || expected_old_main == NULL
      || !wyl_fact_graph_darwin_operation_uuid_is_valid (replacement_uuid)
      || !restore_inventory_identity_valid (expected_old_main)
      || expected_old_main->object == 0)
    return WYRELOG_E_INVALID;
  /* The decode is pure, so evidence for another operation, or malformed, is
   * refused before any filesystem access; the compare decodes it again. */
  WylFactGraphDarwinOperationEvidence decoded = { 0 };
  wyrelog_error_t rc = wyl_fact_graph_darwin_evidence_decode
        (replacement_evidence->bytes, sizeof replacement_evidence->bytes,
          replacement_uuid, &decoded);
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_authority (resolver, directory, lease);
  /* Once the namespace is TERMINAL a missing main is a substitution, not an
   * absence. */
  gint fd = -1;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_directory_open_file (directory,
            WYL_FACT_ARTIFACT_TRANSITION_FINAL_NAME, FALSE, &fd);
  if (rc == WYRELOG_E_NOT_FOUND)
    rc = WYRELOG_E_POLICY;
  struct stat held = { 0 };
  if (rc == WYRELOG_E_OK && fstat (fd, &held) != 0)
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_darwin_evidence_compare (directory->graph_fd, fd,
            replacement_uuid, &decoded);
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("darwin-published-terminal",
            directory->checkpoint_data);
  if (rc == WYRELOG_E_OK)
    rc = darwin_published_inventory (directory, &held, expected_old_main);
  if (rc == WYRELOG_E_OK)
    rc = darwin_post_publish_authority (resolver, directory, lease);
  if (fd >= 0)
    close (fd);
  return rc;
}
#endif

wyrelog_error_t
wyl_fact_graph_provisioned_restore_dual_witness_open
  (WylFactGraphDirectory *directory, const gchar *old_provisioning_uuid,
    const gchar *restore_uuid, const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    WylFactGraphProvisionedRestoreWitness **out_witness)
{
  if (out_witness != NULL)
    *out_witness = NULL;
  if (directory == NULL || out_witness == NULL || expected_old_main == NULL
      || expected_new_main == NULL || expected_old_main->domain == 0
      || expected_old_main->object == 0 || expected_old_main->object_width != 0
      || expected_new_main->domain == 0 || expected_new_main->object == 0
      || expected_new_main->object_width != 0
      || !wyl_fact_artifact_inventory_identity_equal (expected_old_main,
      expected_old_main)
      || !wyl_fact_artifact_inventory_identity_equal (expected_new_main,
      expected_new_main)
      || wyl_fact_artifact_inventory_identity_equal (expected_old_main,
      expected_new_main))
    return WYRELOG_E_INVALID;
#ifdef __APPLE__
  (void) old_provisioning_uuid;
  (void) restore_uuid;
  (void) replacement_uuid;
  return WYRELOG_E_POLICY;
#else
  g_autofree gchar *old_companion = NULL;
  g_autofree gchar *new_companion = NULL;
  WylFactArtifactTransitionNames names = { 0 };
  wyrelog_error_t rc = provisioning_stage_name_from_operation
        (old_provisioning_uuid, &old_companion);
  if (rc == WYRELOG_E_OK)
    rc = provisioning_stage_name_from_operation (replacement_uuid,
            &new_companion);
  if (rc == WYRELOG_E_OK && g_strcmp0 (old_companion, new_companion) == 0)
    rc = WYRELOG_E_INVALID;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_names_derive (restore_uuid, &names);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_artifact_transition_names_clear (&names);
    return rc;
  }
  WylFactGraphProvisionedRestoreWitness *witness = g_try_new0
        (WylFactGraphProvisionedRestoreWitness, 1);
  if (witness == NULL) {
    wyl_fact_artifact_transition_names_clear (&names);
    return WYRELOG_E_NOMEM;
  }
  witness->directory = (WylFactGraphDirectory) WYL_FACT_GRAPH_DIRECTORY_INIT;
  witness->companion_fd = -1;
  witness->new_companion_fd = -1;
  witness->companion_name = g_steal_pointer (&old_companion);
  witness->new_companion_name = g_steal_pointer (&new_companion);
  witness->old_name = g_steal_pointer (&names.rollback);
  witness->expected_device = expected_old_main->domain;
  witness->expected_inode = expected_old_main->object;
  witness->expected_new_device = expected_new_main->domain;
  witness->expected_new_inode = expected_new_main->object;
  witness->slot = WYL_FACT_GRAPH_PROVISIONED_RESTORE_DUAL_COMPANION;
  wyl_fact_artifact_transition_names_clear (&names);
  if (witness->old_name == NULL)
    rc = WYRELOG_E_NOMEM;
  if (rc == WYRELOG_E_OK)
    rc = directory_clone (directory, &witness->directory);
  if (rc == WYRELOG_E_OK) {
    witness->companion_fd = openat (witness->directory.graph_fd,
            witness->companion_name,
            O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (witness->companion_fd < 0)
      rc = errno_to_resolver_error (errno);
  }
  if (rc == WYRELOG_E_OK) {
    witness->new_companion_fd = openat (witness->directory.graph_fd,
            witness->new_companion_name,
            O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    if (witness->new_companion_fd < 0)
      rc = errno_to_resolver_error (errno);
  }
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_provisioned_restore_witness_revalidate (witness,
            directory);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_graph_provisioned_restore_witness_free (witness);
    return rc;
  }
  *out_witness = witness;
  return WYRELOG_E_OK;
#endif
}

#if defined(__linux__) && !defined(G_OS_WIN32)
static wyrelog_error_t
restore_post_publish_authority (WylFactGraphResolver *resolver,
    WylFactGraphDirectory *directory, WylFactRootWriterLease *lease)
{
  wyrelog_error_t rc = wyl_fact_root_writer_lease_authorizes_resolver
        (lease, resolver);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (directory->root_device != resolver->device
      || directory->root_inode != resolver->inode)
    return WYRELOG_E_POLICY;
  return directory_revalidate (directory);
}

/* Enumerate the complete published namespace before and after the effect.
 * The held main descriptor is the only source ever passed to linkat. */
static wyrelog_error_t
restore_post_publish_inventory (WylFactGraphDirectory *directory,
    const gchar *rollback, const gchar *old_companion,
    const gchar *new_companion,
    const WylFactArtifactInventoryIdentity *old_identity,
    const WylFactArtifactInventoryIdentity *new_identity,
    gboolean linked, gint *out_main_fd)
{
  *out_main_fd = -1;
  const gchar *allowed[] = { WYL_FACT_ARTIFACT_TRANSITION_FINAL_NAME,
                             rollback, old_companion, new_companion,
                             "facts.duckdb.lock" };
  gboolean seen[G_N_ELEMENTS (allowed)] = { FALSE };
  gint scan_fd = openat (directory->graph_fd, ".",
          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (scan_fd < 0)
    return errno_to_resolver_error (errno);
  struct stat before = { 0 }, after = { 0 };
  wyrelog_error_t rc = fstat (scan_fd, &before) == 0
      ? WYRELOG_E_OK : WYRELOG_E_IO;
  DIR *scan = NULL;
  if (rc == WYRELOG_E_OK) {
    scan = fdopendir (scan_fd);
    if (scan == NULL)
      rc = errno_to_resolver_error (errno);
    else
      scan_fd = -1;
  }
  guint count = 0;
  while (rc == WYRELOG_E_OK) {
    errno = 0;
    struct dirent *entry = readdir (scan);
    if (entry == NULL) {
      if (errno != 0)
        rc = errno_to_resolver_error (errno);
      break;
    }
    if (++count > 7) {
      rc = WYRELOG_E_POLICY;
      break;
    }
    if (strcmp (entry->d_name, ".") == 0
        || strcmp (entry->d_name, "..") == 0)
      continue;
    guint slot = 0;
    while (slot < G_N_ELEMENTS (allowed)
        && (allowed[slot] == NULL
        || strcmp (entry->d_name, allowed[slot]) != 0))
      slot++;
    if (slot == G_N_ELEMENTS (allowed) || seen[slot]
        || (slot == 3 && !linked)) {
      rc = WYRELOG_E_POLICY;
      break;
    }
    seen[slot] = TRUE;
    struct stat named = { 0 };
    if (fstatat (directory->graph_fd, allowed[slot], &named,
        AT_SYMLINK_NOFOLLOW) != 0) {
      rc = errno_to_resolver_error (errno);
      break;
    }
    const WylFactArtifactInventoryIdentity *expected = slot == 0 || slot == 3
        ? new_identity : slot == 1 || slot == 2 ? old_identity : NULL;
    guint links = slot == 0 ? (linked ? 2u : 1u)
        : slot == 4 ? 1u : 2u;
    if (!S_ISREG (named.st_mode) || named.st_nlink != links
        || named.st_size < 0 || named.st_uid != geteuid ()
        || (named.st_mode & 07777) != 0600
        || (expected != NULL
        && ((guint64) named.st_dev != expected->domain
        || (guint64) named.st_ino != expected->object))) {
      rc = WYRELOG_E_POLICY;
      break;
    }
    if (slot == 0) {
      *out_main_fd = openat (directory->graph_fd, allowed[slot],
              O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
      struct stat held = { 0 }, now = { 0 };
      if (*out_main_fd < 0 || fstat (*out_main_fd, &held) != 0
          || fstatat (directory->graph_fd, allowed[slot], &now,
          AT_SYMLINK_NOFOLLOW) != 0)
        rc = WYRELOG_E_IO;
      else if (!restore_inventory_same_stat (&named, &held)
          || !restore_inventory_same_stat (&named, &now))
        rc = WYRELOG_E_POLICY;
    }
  }
  if (rc == WYRELOG_E_OK
      && (!seen[0] || !seen[1] || !seen[2] || seen[3] != linked))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK && fstat (directory->graph_fd, &after) != 0)
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK
      && !restore_inventory_same_stat (&before, &after))
    rc = WYRELOG_E_POLICY;
  if (scan != NULL)
    closedir (scan);
  if (scan_fd >= 0)
    close (scan_fd);
  if (rc != WYRELOG_E_OK && *out_main_fd >= 0) {
    close (*out_main_fd);
    *out_main_fd = -1;
  }
  return rc;
}

static wyrelog_error_t
restore_selected_cleanup_inventory (WylFactGraphDirectory *directory,
    const gchar *rollback, const gchar *old_companion,
    const gchar *new_companion,
    const WylFactArtifactInventoryIdentity *old_identity,
    const WylFactArtifactInventoryIdentity *new_identity,
    WylFactGraphRestoreSelectedCleanupShape *out_shape)
{
  const gchar *allowed[] = { WYL_FACT_ARTIFACT_TRANSITION_FINAL_NAME,
                             new_companion, rollback, old_companion,
                             "facts.duckdb.lock" };
  gboolean seen[G_N_ELEMENTS (allowed)] = { FALSE };
  gint scan_fd = openat (directory->graph_fd, ".",
          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (scan_fd < 0)
    return errno_to_resolver_error (errno);
  struct stat before = { 0 }, after = { 0 };
  wyrelog_error_t rc = fstat (scan_fd, &before) == 0
    ? WYRELOG_E_OK : WYRELOG_E_IO;
  DIR *scan = NULL;
  if (rc == WYRELOG_E_OK) {
    scan = fdopendir (scan_fd);
    if (scan == NULL)
      rc = errno_to_resolver_error (errno);
    else
      scan_fd = -1;
  }
  guint count = 0;
  while (rc == WYRELOG_E_OK) {
    errno = 0;
    struct dirent *entry = readdir (scan);
    if (entry == NULL) {
      if (errno != 0)
        rc = errno_to_resolver_error (errno);
      break;
    }
    if (++count > 7) {
      rc = WYRELOG_E_POLICY;
      break;
    }
    if (strcmp (entry->d_name, ".") == 0
        || strcmp (entry->d_name, "..") == 0)
      continue;
    guint slot = 0;
    while (slot < G_N_ELEMENTS (allowed)
        && strcmp (entry->d_name, allowed[slot]) != 0)
      slot++;
    if (slot == G_N_ELEMENTS (allowed) || seen[slot]) {
      rc = WYRELOG_E_POLICY;
      break;
    }
    seen[slot] = TRUE;
    struct stat named = { 0 }, held = { 0 }, now = { 0 };
    if (fstatat (directory->graph_fd, allowed[slot], &named,
        AT_SYMLINK_NOFOLLOW) != 0) {
      rc = errno_to_resolver_error (errno);
      break;
    }
    const WylFactArtifactInventoryIdentity *expected = slot <= 1
        ? new_identity : slot <= 3 ? old_identity : NULL;
    guint links = slot <= 1 ? 2u : slot == 4 ? 1u
        : seen[2] && seen[3] ? 2u : 1u;
    if (!S_ISREG (named.st_mode) || named.st_uid != geteuid ()
        || (named.st_mode & 07777) != 0600 || named.st_size < 0
        || (expected != NULL
        && ((guint64) named.st_dev != expected->domain
        || (guint64) named.st_ino != expected->object))) {
      rc = WYRELOG_E_POLICY;
      break;
    }
    /* Old link counts are checked after enumeration, when both names are
     * known. Every encountered name is opened to pin its exact identity. */
    gint fd = openat (directory->graph_fd, allowed[slot],
            O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0 || fstat (fd, &held) != 0
        || fstatat (directory->graph_fd, allowed[slot], &now,
        AT_SYMLINK_NOFOLLOW) != 0)
      rc = WYRELOG_E_IO;
    else if (!restore_inventory_same_stat (&named, &held)
        || !restore_inventory_same_stat (&named, &now)
        || ((slot <= 1 || slot == 4) && named.st_nlink != links))
      rc = WYRELOG_E_POLICY;
    if (fd >= 0)
      close (fd);
  }
  if (rc == WYRELOG_E_OK && (!seen[0] || !seen[1]
      || (seen[3] && !seen[2])))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK && seen[2]) {
    struct stat old = { 0 };
    if (fstatat (directory->graph_fd, rollback, &old,
        AT_SYMLINK_NOFOLLOW) != 0)
      rc = WYRELOG_E_IO;
    else if ((guint64) old.st_dev != old_identity->domain
        || (guint64) old.st_ino != old_identity->object
        || old.st_nlink != (seen[3] ? 2 : 1))
      rc = WYRELOG_E_POLICY;
    if (rc == WYRELOG_E_OK && seen[3]) {
      struct stat companion = { 0 };
      if (fstatat (directory->graph_fd, old_companion, &companion,
          AT_SYMLINK_NOFOLLOW) != 0)
        rc = WYRELOG_E_IO;
      else if (!restore_inventory_same_stat (&old, &companion))
        rc = WYRELOG_E_POLICY;
    }
  }
  if (rc == WYRELOG_E_OK && fstat (directory->graph_fd, &after) != 0)
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK
      && !restore_inventory_same_stat (&before, &after))
    rc = WYRELOG_E_POLICY;
  if (scan != NULL)
    closedir (scan);
  if (scan_fd >= 0)
    close (scan_fd);
  if (rc == WYRELOG_E_OK)
    *out_shape = seen[3] ? WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL
      : seen[2] ? WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_PARTIAL
      : WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL;
  return rc;
}

static wyrelog_error_t
restore_selected_unlink_bound (WylFactGraphResolver *resolver,
    WylFactGraphDirectory *directory, WylFactRootWriterLease *lease,
    const gchar *name,
    const WylFactArtifactInventoryIdentity *expected_identity,
    guint expected_links)
{
  gint fd = openat (directory->graph_fd, name,
          O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0)
    return errno_to_resolver_error (errno);
  wyrelog_error_t rc = WYRELOG_E_OK;
  if (directory->checkpoint != NULL)
    rc = directory->checkpoint ("restore-selected-before-old-unlink",
            directory->checkpoint_data);
  if (rc == WYRELOG_E_OK)
    rc = restore_post_publish_authority (resolver, directory, lease);
  struct stat held = { 0 }, named = { 0 };
  if (rc == WYRELOG_E_OK
      && (fstat (fd, &held) != 0
      || fstatat (directory->graph_fd, name, &named,
      AT_SYMLINK_NOFOLLOW) != 0))
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK
      && (!restore_inventory_same_stat (&held, &named)
      || !S_ISREG (named.st_mode) || named.st_nlink != expected_links
      || named.st_uid != geteuid () || (named.st_mode & 07777) != 0600
      || (guint64) named.st_dev != expected_identity->domain
      || (guint64) named.st_ino != expected_identity->object))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK && unlinkat (directory->graph_fd, name, 0) != 0)
    rc = errno_to_resolver_error (errno);
  close (fd);
  return rc;
}
#endif

wyrelog_error_t
wyl_fact_graph_restore_selected_cleanup_shape_open
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *old_provisioning_uuid,
    const gchar *restore_uuid, const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    WylFactGraphRestoreSelectedCleanupShape *out_shape)
{
  if (out_shape != NULL)
    *out_shape = WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID;
  if (resolver == NULL || directory == NULL || lease == NULL
      || expected_old_main == NULL || expected_new_main == NULL
      || out_shape == NULL)
    return WYRELOG_E_INVALID;
#ifndef __linux__
  (void) old_provisioning_uuid;
  (void) restore_uuid;
  (void) replacement_uuid;
  return WYRELOG_E_POLICY;
#else
  g_autofree gchar *old_companion = NULL;
  g_autofree gchar *new_companion = NULL;
  WylFactArtifactTransitionNames names = { 0 };
  wyrelog_error_t rc = provisioning_stage_name_from_operation
        (old_provisioning_uuid, &old_companion);
  if (rc == WYRELOG_E_OK)
    rc = provisioning_stage_name_from_operation (replacement_uuid,
            &new_companion);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_names_derive (restore_uuid, &names);
  if (rc == WYRELOG_E_OK
      && (g_strcmp0 (old_companion, new_companion) == 0
      || !restore_inventory_identity_valid (expected_old_main)
      || !restore_inventory_identity_valid (expected_new_main)
      || expected_old_main->domain == 0 || expected_old_main->object == 0
      || expected_new_main->domain == 0 || expected_new_main->object == 0
      || wyl_fact_artifact_inventory_identity_equal (expected_old_main,
      expected_new_main)))
    rc = WYRELOG_E_INVALID;
  if (rc == WYRELOG_E_OK)
    rc = restore_post_publish_authority (resolver, directory, lease);
  if (rc == WYRELOG_E_OK)
    rc = restore_selected_cleanup_inventory (directory, names.rollback,
            old_companion, new_companion, expected_old_main,
            expected_new_main, out_shape);
  if (rc == WYRELOG_E_OK)
    rc = restore_post_publish_authority (resolver, directory, lease);
  if (rc != WYRELOG_E_OK)
    *out_shape = WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID;
  wyl_fact_artifact_transition_names_clear (&names);
  return rc;
#endif
}

wyrelog_error_t
wyl_fact_graph_restore_selected_cleanup_execute
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *old_provisioning_uuid,
    const gchar *restore_uuid, const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main)
{
  WylFactGraphRestoreSelectedCleanupShape shape =
      WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_INVALID;
  wyrelog_error_t rc = wyl_fact_graph_restore_selected_cleanup_shape_open
        (resolver, directory, lease, old_provisioning_uuid, restore_uuid,
          replacement_uuid, expected_old_main, expected_new_main, &shape);
  if (rc != WYRELOG_E_OK)
    return rc;
#ifndef __linux__
  return WYRELOG_E_POLICY;
#else
  g_autofree gchar *old_companion = NULL;
  WylFactArtifactTransitionNames names = { 0 };
  rc = provisioning_stage_name_from_operation (old_provisioning_uuid,
          &old_companion);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_names_derive (restore_uuid, &names);
  if (rc == WYRELOG_E_OK
      && shape == WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_DUAL) {
    rc = restore_selected_unlink_bound (resolver, directory, lease,
            old_companion, expected_old_main, 2);
    if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
      rc = directory->checkpoint ("restore-selected-after-companion-unlink",
              directory->checkpoint_data);
    if (rc == WYRELOG_E_OK && !wyl_fact_artifact_durability_sync_fd_proven (directory->graph_fd))
      rc = WYRELOG_E_IO;
#ifdef WYL_TEST_HANDLE_SEAMS
    if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
      rc = directory->checkpoint ("restore-selected-after-companion-dir-sync",
              directory->checkpoint_data);
#endif
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_graph_restore_selected_cleanup_shape_open (resolver,
              directory, lease, old_provisioning_uuid, restore_uuid,
              replacement_uuid, expected_old_main, expected_new_main, &shape);
    if (rc == WYRELOG_E_OK
        && shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_PARTIAL)
      rc = WYRELOG_E_POLICY;
  }
  if (rc == WYRELOG_E_OK
      && shape == WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_PARTIAL) {
    rc = wyl_fact_graph_restore_selected_cleanup_shape_open (resolver,
            directory, lease, old_provisioning_uuid, restore_uuid,
            replacement_uuid, expected_old_main, expected_new_main, &shape);
    if (rc == WYRELOG_E_OK
        && shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_PARTIAL)
      rc = WYRELOG_E_POLICY;
    if (rc == WYRELOG_E_OK)
      rc = restore_selected_unlink_bound (resolver, directory, lease,
              names.rollback, expected_old_main, 1);
    if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
      rc = directory->checkpoint ("restore-selected-after-rollback-unlink",
              directory->checkpoint_data);
  }
  if (rc == WYRELOG_E_OK && !wyl_fact_artifact_durability_sync_fd_proven (directory->graph_fd))
    rc = WYRELOG_E_IO;
#ifdef WYL_TEST_HANDLE_SEAMS
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("restore-selected-after-final-dir-sync",
            directory->checkpoint_data);
#endif
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_restore_selected_cleanup_shape_open (resolver,
            directory, lease, old_provisioning_uuid, restore_uuid,
            replacement_uuid, expected_old_main, expected_new_main, &shape);
  if (rc == WYRELOG_E_OK
      && shape != WYL_FACT_GRAPH_RESTORE_SELECTED_CLEANUP_TERMINAL)
    rc = WYRELOG_E_POLICY;
  wyl_fact_artifact_transition_names_clear (&names);
  return rc;
#endif
}

wyrelog_error_t
wyl_fact_graph_restore_post_publish_shape_open
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *old_provisioning_uuid,
    const gchar *restore_uuid, const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    WylFactGraphRestorePostPublishLayout layout,
    WylFactGraphProvisionedRestoreWitness **out_witness)
{
  if (out_witness != NULL)
    *out_witness = NULL;
  if (resolver == NULL || directory == NULL || lease == NULL
      || expected_old_main == NULL || expected_new_main == NULL
      || out_witness == NULL
      || (layout != WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_MAIN_ONE_LINK
      && layout != WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION))
    return WYRELOG_E_INVALID;
#ifndef __linux__
  (void) old_provisioning_uuid;
  (void) restore_uuid;
  (void) replacement_uuid;
  return WYRELOG_E_POLICY;
#else
  g_autofree gchar *old_companion = NULL;
  g_autofree gchar *new_companion = NULL;
  WylFactArtifactTransitionNames names = { 0 };
  wyrelog_error_t rc = provisioning_stage_name_from_operation
        (old_provisioning_uuid, &old_companion);
  if (rc == WYRELOG_E_OK)
    rc = provisioning_stage_name_from_operation (replacement_uuid,
            &new_companion);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_names_derive (restore_uuid, &names);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_artifact_transition_names_clear (&names);
    return rc;
  }
  if (g_strcmp0 (old_companion, new_companion) == 0
      || !restore_inventory_identity_valid (expected_old_main)
      || !restore_inventory_identity_valid (expected_new_main)
      || expected_old_main->domain == 0 || expected_old_main->object == 0
      || expected_new_main->domain == 0 || expected_new_main->object == 0
      || wyl_fact_artifact_inventory_identity_equal (expected_old_main,
      expected_new_main))
    rc = WYRELOG_E_INVALID;
  if (rc == WYRELOG_E_OK)
    rc = restore_post_publish_authority (resolver, directory, lease);
  g_autoptr (WylFactGraphProvisionedRestoreWitness) witness = NULL;
  if (rc == WYRELOG_E_OK)
    rc = layout == WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_MAIN_ONE_LINK
        ? wyl_fact_graph_provisioned_restore_witness_open (directory,
            old_provisioning_uuid, restore_uuid, expected_old_main,
            WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK, &witness)
        : wyl_fact_graph_provisioned_restore_dual_witness_open (directory,
            old_provisioning_uuid, restore_uuid, replacement_uuid,
            expected_old_main, expected_new_main, &witness);
  if (rc == WYRELOG_E_OK) {
    gint main_fd = -1;
    rc = restore_post_publish_inventory (directory, names.rollback,
            old_companion, new_companion, expected_old_main,
            expected_new_main,
            layout == WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION,
            &main_fd);
    if (main_fd >= 0)
      close (main_fd);
  }
  if (rc == WYRELOG_E_OK)
    rc = restore_post_publish_authority (resolver, directory, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_provisioned_restore_witness_revalidate (witness,
            directory);
  wyl_fact_artifact_transition_names_clear (&names);
  if (rc == WYRELOG_E_OK)
    *out_witness = g_steal_pointer (&witness);
  return rc;
#endif
}

wyrelog_error_t
wyl_fact_graph_restore_tenant_post_publish_shape_open
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *old_provisioning_uuid,
    const gchar *restore_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main)
{
  if (resolver == NULL || directory == NULL || lease == NULL
      || expected_old_main == NULL || expected_new_main == NULL)
    return WYRELOG_E_INVALID;
#ifndef __linux__
  (void) old_provisioning_uuid;
  (void) restore_uuid;
  return WYRELOG_E_POLICY;
#else
  g_autofree gchar *old_companion = NULL;
  WylFactArtifactTransitionNames names = { 0 };
  wyrelog_error_t rc = provisioning_stage_name_from_operation
        (old_provisioning_uuid, &old_companion);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_names_derive (restore_uuid, &names);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_artifact_transition_names_clear (&names);
    return rc;
  }
  if (!restore_inventory_identity_valid (expected_old_main)
      || !restore_inventory_identity_valid (expected_new_main)
      || expected_old_main->domain == 0 || expected_old_main->object == 0
      || expected_new_main->domain == 0 || expected_new_main->object == 0
      || wyl_fact_artifact_inventory_identity_equal (expected_old_main,
      expected_new_main))
    rc = WYRELOG_E_INVALID;
  if (rc == WYRELOG_E_OK)
    rc = restore_post_publish_authority (resolver, directory, lease);
  g_autoptr (WylFactGraphProvisionedRestoreWitness) witness = NULL;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_provisioned_restore_witness_open (directory,
            old_provisioning_uuid, restore_uuid, expected_old_main,
            WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK, &witness);
  if (rc == WYRELOG_E_OK) {
    gint main_fd = -1;
    rc = restore_post_publish_inventory (directory, names.rollback,
            old_companion, NULL, expected_old_main, expected_new_main,
            FALSE, &main_fd);
    if (main_fd >= 0)
      close (main_fd);
  }
  if (rc == WYRELOG_E_OK)
    rc = restore_post_publish_authority (resolver, directory, lease);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_provisioned_restore_witness_revalidate (witness,
            directory);
  wyl_fact_artifact_transition_names_clear (&names);
  return rc;
#endif
}

wyrelog_error_t
wyl_fact_graph_restore_tenant_reserved_post_publish_shape_open
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *old_provisioning_uuid,
    const gchar *restore_uuid, const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main)
{
  wyrelog_error_t rc = wyl_fact_graph_restore_tenant_post_publish_shape_open
        (resolver, directory, lease, old_provisioning_uuid, restore_uuid,
          expected_old_main, expected_new_main);
  WylFactGraphProvisionedRestoreWitness *witness = NULL;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_restore_post_publish_shape_open (resolver, directory,
            lease, old_provisioning_uuid, restore_uuid, replacement_uuid,
            expected_old_main, expected_new_main,
            WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_MAIN_ONE_LINK, &witness);
  g_clear_pointer (&witness, wyl_fact_graph_provisioned_restore_witness_free);
  return rc;
}

wyrelog_error_t
wyl_fact_graph_restore_post_publish_reserved_shape_open
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *old_provisioning_uuid,
    const gchar *restore_uuid, const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    WylFactGraphRestorePostPublishLayout *out_layout,
    WylFactGraphProvisionedRestoreWitness **out_witness)
{
  if (out_layout != NULL)
    *out_layout = WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_INVALID;
  if (out_witness != NULL)
    *out_witness = NULL;
  if (resolver == NULL || directory == NULL || lease == NULL
      || expected_old_main == NULL || expected_new_main == NULL
      || out_layout == NULL || out_witness == NULL)
    return WYRELOG_E_INVALID;
#ifndef __linux__
  (void) old_provisioning_uuid;
  (void) restore_uuid;
  (void) replacement_uuid;
  return WYRELOG_E_POLICY;
#else
  g_autofree gchar *new_companion = NULL;
  wyrelog_error_t rc = provisioning_stage_name_from_operation
        (replacement_uuid, &new_companion);
  if (rc == WYRELOG_E_OK
      && (!restore_inventory_identity_valid (expected_new_main)
      || expected_new_main->domain == 0 || expected_new_main->object == 0))
    rc = WYRELOG_E_INVALID;
  if (rc == WYRELOG_E_OK)
    rc = restore_post_publish_authority (resolver, directory, lease);
  WylFactGraphRestorePostPublishLayout selected =
      WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_MAIN_ONE_LINK;
  struct stat named = { 0 };
  if (rc == WYRELOG_E_OK
      && fstatat (directory->graph_fd, new_companion, &named,
      AT_SYMLINK_NOFOLLOW) == 0) {
    if (!S_ISREG (named.st_mode) || named.st_nlink != 2
        || named.st_uid != geteuid () || (named.st_mode & 07777) != 0600
        || (guint64) named.st_dev != expected_new_main->domain
        || (guint64) named.st_ino != expected_new_main->object)
      rc = WYRELOG_E_POLICY;
    else
      selected = WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION;
  } else if (rc == WYRELOG_E_OK && errno != ENOENT)
    rc = errno_to_resolver_error (errno);
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("restore-post-publish-classified",
            directory->checkpoint_data);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_restore_post_publish_shape_open (resolver, directory,
            lease, old_provisioning_uuid, restore_uuid, replacement_uuid,
            expected_old_main, expected_new_main, selected, out_witness);
  if (rc == WYRELOG_E_OK)
    *out_layout = selected;
  return rc;
#endif
}

static wyrelog_error_t
restore_companion_link_post_publish
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease,
    WylFactGraphProvisionedRestoreWitness *retained_old,
    const gchar *old_provisioning_uuid, const gchar *restore_uuid,
    const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    WylFactGraphRestorePostPublishLayout layout,
    WylFactGraphProvisionedRestoreWitness **out_witness)
{
  if (out_witness != NULL)
    *out_witness = NULL;
  if (resolver == NULL || directory == NULL || lease == NULL
      || out_witness == NULL || expected_old_main == NULL
      || expected_new_main == NULL
      || (layout != WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_INVALID
      && layout != WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_MAIN_ONE_LINK
      && layout != WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION))
    return WYRELOG_E_INVALID;
#if !defined(__linux__) || defined(G_OS_WIN32)
  (void) retained_old;
  (void) old_provisioning_uuid;
  (void) restore_uuid;
  (void) replacement_uuid;
  return WYRELOG_E_POLICY;
#else
  g_autofree gchar *old_companion = NULL;
  g_autofree gchar *new_companion = NULL;
  WylFactArtifactTransitionNames names = { 0 };
  wyrelog_error_t rc = provisioning_stage_name_from_operation
        (old_provisioning_uuid, &old_companion);
  if (rc == WYRELOG_E_OK)
    rc = provisioning_stage_name_from_operation (replacement_uuid,
            &new_companion);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_artifact_transition_names_derive (restore_uuid, &names);
  if (rc != WYRELOG_E_OK) {
    wyl_fact_artifact_transition_names_clear (&names);
    return rc;
  }
  if (g_strcmp0 (old_companion, new_companion) == 0
      || !restore_inventory_identity_valid (expected_old_main)
      || !restore_inventory_identity_valid (expected_new_main)
      || expected_old_main->domain == 0 || expected_old_main->object == 0
      || expected_new_main->domain == 0 || expected_new_main->object == 0
      || wyl_fact_artifact_inventory_identity_equal (expected_old_main,
      expected_new_main))
    rc = WYRELOG_E_INVALID;
  if (rc == WYRELOG_E_OK)
    rc = restore_post_publish_authority (resolver, directory, lease);
  gint main_fd = -1;
  g_autoptr (WylFactGraphProvisionedRestoreWitness) dual = NULL;
  if (rc == WYRELOG_E_OK
      && layout != WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_MAIN_ONE_LINK)
    rc = wyl_fact_graph_provisioned_restore_dual_witness_open (directory,
            old_provisioning_uuid, restore_uuid, replacement_uuid,
            expected_old_main, expected_new_main, &dual);
  gboolean replay = rc == WYRELOG_E_OK
      && layout != WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_MAIN_ONE_LINK;
  if (replay)
    rc = restore_post_publish_inventory (directory, names.rollback,
            old_companion, new_companion, expected_old_main,
            expected_new_main, TRUE, &main_fd);
  else if (layout != WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_DUAL_COMPANION) {
    rc = retained_old == NULL
        ? WYRELOG_E_POLICY
        : wyl_fact_graph_provisioned_restore_witness_revalidate
          (retained_old, directory);
    if (rc == WYRELOG_E_OK
        && (retained_old->slot
        != WYL_FACT_GRAPH_PROVISIONED_RESTORE_RETAINED_ROLLBACK
        || retained_old->expected_device != expected_old_main->domain
        || retained_old->expected_inode != expected_old_main->object
        || g_strcmp0 (retained_old->old_name, names.rollback) != 0
        || g_strcmp0 (retained_old->companion_name, old_companion) != 0))
      rc = WYRELOG_E_POLICY;
    if (rc == WYRELOG_E_OK)
      rc = restore_post_publish_inventory (directory, names.rollback,
              old_companion, new_companion, expected_old_main,
              expected_new_main, FALSE, &main_fd);
    if (rc == WYRELOG_E_OK)
      rc = restore_post_publish_authority (resolver, directory, lease);
    if (rc == WYRELOG_E_OK)
      rc = wyl_fact_graph_provisioned_restore_witness_revalidate
            (retained_old, directory);
    if (rc == WYRELOG_E_OK) {
      g_autofree gchar *source = g_strdup_printf ("/proc/self/fd/%d",
              main_fd);
      if (source == NULL)
        rc = WYRELOG_E_NOMEM;
      else if (linkat (AT_FDCWD, source, directory->graph_fd,
          new_companion, AT_SYMLINK_FOLLOW) != 0)
        rc = errno == EEXIST ? WYRELOG_E_CONFLICT :
            errno_to_resolver_error (errno);
    }
    if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
      rc = directory->checkpoint ("restore-companion-linked",
              directory->checkpoint_data);
  }
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("restore-companion-before-main-fsync",
            directory->checkpoint_data);
  if (rc == WYRELOG_E_OK && !wyl_fact_artifact_durability_sync_fd_proven (main_fd))
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("restore-companion-before-dir-fsync",
            directory->checkpoint_data);
  if (rc == WYRELOG_E_OK && !wyl_fact_artifact_durability_sync_fd_proven (directory->graph_fd))
    rc = WYRELOG_E_IO;
  if (main_fd >= 0)
    close (main_fd);
  if (rc == WYRELOG_E_OK)
    rc = restore_post_publish_authority (resolver, directory, lease);
  if (rc == WYRELOG_E_OK && dual == NULL)
    rc = wyl_fact_graph_provisioned_restore_dual_witness_open (directory,
            old_provisioning_uuid, restore_uuid, replacement_uuid,
            expected_old_main, expected_new_main, &dual);
  if (rc == WYRELOG_E_OK) {
    gint final_fd = -1;
    rc = restore_post_publish_inventory (directory, names.rollback,
            old_companion, new_companion, expected_old_main,
            expected_new_main, TRUE, &final_fd);
    if (final_fd >= 0)
      close (final_fd);
  }
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_provisioned_restore_witness_revalidate (dual,
            directory);
  wyl_fact_artifact_transition_names_clear (&names);
  if (rc == WYRELOG_E_OK)
    *out_witness = g_steal_pointer (&dual);
  return rc;
#endif
}

wyrelog_error_t
wyl_fact_graph_restore_companion_link_post_publish
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease,
    WylFactGraphProvisionedRestoreWitness *retained_old,
    const gchar *old_provisioning_uuid, const gchar *restore_uuid,
    const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    WylFactGraphProvisionedRestoreWitness **out_witness)
{
  return restore_companion_link_post_publish (resolver, directory, lease,
             retained_old, old_provisioning_uuid, restore_uuid,
             replacement_uuid, expected_old_main, expected_new_main,
             WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_INVALID, out_witness);
}

wyrelog_error_t
wyl_fact_graph_restore_companion_link_post_publish_for_layout
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease,
    WylFactGraphProvisionedRestoreWitness *retained_old,
    const gchar *old_provisioning_uuid, const gchar *restore_uuid,
    const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    WylFactGraphRestorePostPublishLayout layout,
    WylFactGraphProvisionedRestoreWitness **out_witness)
{
  if (layout == WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_INVALID)
    return WYRELOG_E_INVALID;
  return restore_companion_link_post_publish (resolver, directory, lease,
             retained_old, old_provisioning_uuid, restore_uuid,
             replacement_uuid, expected_old_main, expected_new_main,
             layout, out_witness);
}

wyrelog_error_t
wyl_fact_graph_stage_sync (WylFactGraphStage *stage)
{
  if (stage == NULL || stage->fd < 0)
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = validate_fd (stage->fd, FALSE, 0600, NULL, NULL);
  if (rc != WYRELOG_E_OK)
    return rc;
  return wyl_fact_artifact_durability_sync_fd_proven (stage->fd) ? WYRELOG_E_OK : WYRELOG_E_IO;
}

static gboolean
stage_is_bound (WylFactGraphDirectory *directory, WylFactGraphStage *stage)
{
  return directory != NULL && stage != NULL && stage->fd >= 0
         && name_is_safe (stage->stage_basename)
         && name_is_safe (stage->final_basename)
         && stage->graph_device == directory->graph_device
         && stage->graph_inode == directory->graph_inode;
}

static wyrelog_error_t
named_stage_state (WylFactGraphDirectory *directory, const gchar *name,
    WylFactGraphStage *stage, gboolean *out_present, gboolean *out_exact)
{
  *out_present = FALSE;
  *out_exact = FALSE;
  struct stat named;
  if (fstatat (directory->graph_fd, name, &named, AT_SYMLINK_NOFOLLOW) != 0) {
    if (errno == ENOENT)
      return WYRELOG_E_OK;
    return errno_to_resolver_error (errno);
  }
  *out_present = TRUE;
  *out_exact = stat_matches (&named, stage->device, stage->inode, FALSE, 0600);
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_fact_graph_directory_restore_stage_revalidate
  (WylFactGraphDirectory *directory, WylFactGraphStage *stage)
{
  if (!stage_is_bound (directory, stage))
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = directory_revalidate (directory);
  gboolean present = FALSE;
  gboolean exact = FALSE;
  if (rc == WYRELOG_E_OK)
    rc = named_stage_state (directory, stage->stage_basename, stage,
            &present, &exact);
  if (rc == WYRELOG_E_OK && (!present || !exact))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = restore_stage_sidecars_absent (directory, stage->stage_basename);
  if (rc == WYRELOG_E_OK)
    rc = directory_revalidate (directory);
  return rc;
}

wyrelog_error_t
wyl_fact_graph_directory_restore_stage_get_size
  (WylFactGraphDirectory *directory, WylFactGraphStage *stage,
    guint64 *out_size)
{
  if (out_size != NULL)
    *out_size = 0;
  if (out_size == NULL || !stage_is_bound (directory, stage))
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc =
      wyl_fact_graph_directory_restore_stage_revalidate (directory, stage);
  struct stat held = { 0 };
  if (rc == WYRELOG_E_OK && fstat (stage->fd, &held) != 0)
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK && (!S_ISREG (held.st_mode) || held.st_size < 0
      || !stat_matches (&held, stage->device, stage->inode, FALSE, 0600)))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_directory_restore_stage_revalidate (directory, stage);
  if (rc == WYRELOG_E_OK)
    *out_size = (guint64) held.st_size;
  return rc;
}

wyrelog_error_t
wyl_fact_graph_directory_restore_stage_sync
  (WylFactGraphDirectory *directory, WylFactGraphStage *stage)
{
  wyrelog_error_t rc = wyl_fact_graph_directory_restore_stage_revalidate
        (directory, stage);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_stage_sync (stage);
  if (rc == WYRELOG_E_OK && !wyl_fact_artifact_durability_sync_fd_proven (directory->graph_fd))
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_directory_restore_stage_revalidate (directory, stage);
  return rc;
}

static void
stage_mark_complete (WylFactGraphStage *stage)
{
  close (stage->fd);
  stage->fd = -1;
  g_clear_pointer (&stage->stage_basename, g_free);
  g_clear_pointer (&stage->final_basename, g_free);
  stage->device = 0;
  stage->inode = 0;
  stage->graph_device = 0;
  stage->graph_inode = 0;
  stage->exact_provisioning_stage = FALSE;
  stage->offline_restore_stage = FALSE;
}

/* Link the held stage descriptor, never the mutable stage pathname.  This is
 * deliberately Linux-only: /proc/self/fd is the verified platform primitive
 * used to name the already-open descriptor while linkat keeps the destination
 * resolver-relative and no-replace.  A non-Linux POSIX build (or a Linux
 * system without a usable procfs fd view) fails closed; it must not substitute
 * a name-after-validation link. */
static wyrelog_error_t
link_held_stage_no_overwrite (WylFactGraphDirectory *directory,
    WylFactGraphStage *stage)
{
#ifdef __linux__
  g_autofree gchar *source = g_strdup_printf ("/proc/self/fd/%d", stage->fd);
  if (source == NULL)
    return WYRELOG_E_NOMEM;
  if (linkat (AT_FDCWD, source, directory->graph_fd, stage->final_basename,
      AT_SYMLINK_FOLLOW) != 0) {
    switch (errno) {
      case EEXIST:
      case EACCES:
      case EPERM:
      case ENOENT:
      case ENOTDIR:
      case ELOOP:
      case EXDEV:
      case EOPNOTSUPP:
        return WYRELOG_E_POLICY;
      default:
        return WYRELOG_E_IO;
    }
  }
  return WYRELOG_E_OK;
#else
  (void) directory;
  (void) stage;
  return WYRELOG_E_POLICY;
#endif
}

static wyrelog_error_t
exact_stage_publish (WylFactGraphDirectory *directory, WylFactGraphStage *stage)
{
  wyrelog_error_t rc = directory_revalidate (directory);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_stage_sync (stage);
  gboolean stage_present = FALSE;
  gboolean stage_exact = FALSE;
  gboolean final_present = FALSE;
  gboolean final_exact = FALSE;
  if (rc == WYRELOG_E_OK)
    rc = named_stage_state (directory, stage->stage_basename, stage,
            &stage_present, &stage_exact);
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("stage-validated", directory->checkpoint_data);
  /* A lost stage name does not make the held descriptor unsafe, but checking
   * here detects deterministic replacement races before any namespace
   * mutation.  A later replacement cannot redirect the FD-based link. */
  if (rc == WYRELOG_E_OK)
    rc = named_stage_state (directory, stage->stage_basename, stage,
            &stage_present, &stage_exact);
  if (rc == WYRELOG_E_OK)
    rc = named_stage_state (directory, stage->final_basename, stage,
            &final_present, &final_exact);
  if (rc == WYRELOG_E_OK && final_present && !final_exact)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK && !final_present)
    rc = link_held_stage_no_overwrite (directory, stage);
  if (rc == WYRELOG_E_OK && !final_present && directory->checkpoint != NULL)
    rc = directory->checkpoint ("stage-linked", directory->checkpoint_data);
  if (rc == WYRELOG_E_OK)
    rc = named_stage_state (directory, stage->final_basename, stage,
            &final_present, &final_exact);
  if (rc == WYRELOG_E_OK && (!final_present || !final_exact))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK && !wyl_fact_artifact_durability_sync_fd_proven (directory->graph_fd))
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK && directory->checkpoint != NULL)
    rc = directory->checkpoint ("stage-parent-synced",
            directory->checkpoint_data);
  if (rc == WYRELOG_E_OK)
    rc = named_stage_state (directory, stage->final_basename, stage,
            &final_present, &final_exact);
  if (rc == WYRELOG_E_OK && (!final_present || !final_exact))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK)
    rc = directory_revalidate (directory);
  /* Keep the recorded stage hard link.  POSIX offers no fd-relative unlink;
   * deleting by its mutable name could remove an attacker replacement. */
  if (rc == WYRELOG_E_OK)
    stage_mark_complete (stage);
  return rc;
}

wyrelog_error_t
wyl_fact_graph_stage_publish (WylFactGraphDirectory *directory,
    WylFactGraphStage *stage)
{
  if (directory == NULL || !stage_is_bound (directory, stage))
    return WYRELOG_E_INVALID;
  if (stage->offline_restore_stage)
    return WYRELOG_E_POLICY;
  if (stage->exact_provisioning_stage)
    return exact_stage_publish (directory, stage);
  wyrelog_error_t rc = directory_revalidate (directory);
  if (rc == WYRELOG_E_OK)
    rc = wyl_fact_graph_stage_sync (stage);
  gboolean stage_present = FALSE;
  gboolean stage_exact = FALSE;
  gboolean final_present = FALSE;
  gboolean final_exact = FALSE;
  if (rc == WYRELOG_E_OK)
    rc = named_stage_state (directory, stage->stage_basename, stage,
            &stage_present, &stage_exact);
  if (rc == WYRELOG_E_OK)
    rc = named_stage_state (directory, stage->final_basename, stage,
            &final_present, &final_exact);
  if (rc == WYRELOG_E_OK && ((!stage_present && !final_present)
      || (stage_present && !stage_exact)
      || (final_present && !final_exact)))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK && stage_exact && !final_present) {
    if (linkat (directory->graph_fd, stage->stage_basename,
        directory->graph_fd, stage->final_basename, 0) != 0)
      rc = errno_to_resolver_error (errno);
    else if (directory->checkpoint != NULL)
      rc = directory->checkpoint ("stage-linked", directory->checkpoint_data);
  }
  if (rc == WYRELOG_E_OK) {
    rc = named_stage_state (directory, stage->final_basename, stage,
            &final_present, &final_exact);
    if (rc == WYRELOG_E_OK && (!final_present || !final_exact))
      rc = WYRELOG_E_POLICY;
  }
  if (rc == WYRELOG_E_OK && !wyl_fact_artifact_durability_sync_fd_proven (directory->graph_fd))
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK && stage_exact) {
    if (unlinkat (directory->graph_fd, stage->stage_basename, 0) != 0)
      rc = WYRELOG_E_IO;
    else if (directory->checkpoint != NULL)
      rc = directory->checkpoint ("stage-unlinked", directory->checkpoint_data);
  }
  if (rc == WYRELOG_E_OK && !wyl_fact_artifact_durability_sync_fd_proven (directory->graph_fd))
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK) {
    rc = named_stage_state (directory, stage->final_basename, stage,
            &final_present, &final_exact);
    if (rc == WYRELOG_E_OK && (!final_present || !final_exact))
      rc = WYRELOG_E_POLICY;
  }
  if (rc == WYRELOG_E_OK)
    rc = directory_revalidate (directory);
  if (rc == WYRELOG_E_OK)
    stage_mark_complete (stage);
  return rc;
}

wyrelog_error_t
wyl_fact_graph_stage_abort (WylFactGraphDirectory *directory,
    WylFactGraphStage *stage)
{
  if (directory == NULL || !stage_is_bound (directory, stage))
    return WYRELOG_E_INVALID;
  /* Do not unlink an exact persisted stage by a name that may have been
   * replaced after validation.  The coordinator can degrade and retain this
   * known artifact; it must never clean up unknown bytes. */
  if (stage->exact_provisioning_stage)
    return WYRELOG_E_POLICY;
  if (stage->offline_restore_stage)
    return WYRELOG_E_POLICY;
  wyrelog_error_t rc = directory_revalidate (directory);
  gboolean stage_present = FALSE;
  gboolean stage_exact = FALSE;
  gboolean final_present = FALSE;
  gboolean final_exact = FALSE;
  if (rc == WYRELOG_E_OK)
    rc = named_stage_state (directory, stage->stage_basename, stage,
            &stage_present, &stage_exact);
  if (rc == WYRELOG_E_OK)
    rc = named_stage_state (directory, stage->final_basename, stage,
            &final_present, &final_exact);
  if (rc == WYRELOG_E_OK && final_present)
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK && (!stage_present || !stage_exact))
    rc = WYRELOG_E_POLICY;
  if (rc == WYRELOG_E_OK
      && unlinkat (directory->graph_fd, stage->stage_basename, 0) != 0)
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK && !wyl_fact_artifact_durability_sync_fd_proven (directory->graph_fd))
    rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK)
    stage_mark_complete (stage);
  return rc;
}

void
wyl_fact_graph_stage_clear (WylFactGraphStage *stage)
{
  if (stage == NULL)
    return;
  if (stage->fd >= 0)
    close (stage->fd);
  g_free (stage->stage_basename);
  g_free (stage->final_basename);
  *stage = (WylFactGraphStage) WYL_FACT_GRAPH_STAGE_INIT;
}
#endif

#ifdef G_OS_WIN32
wyrelog_error_t
wyl_fact_graph_restore_post_publish_reserved_shape_open
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *old_provisioning_uuid,
    const gchar *restore_uuid, const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    WylFactGraphRestorePostPublishLayout *out_layout,
    WylFactGraphProvisionedRestoreWitness **out_witness)
{
  if (out_layout != NULL)
    *out_layout = WYL_FACT_GRAPH_RESTORE_POST_PUBLISH_INVALID;
  if (out_witness != NULL)
    *out_witness = NULL;
  (void) resolver;
  (void) directory;
  (void) lease;
  (void) old_provisioning_uuid;
  (void) restore_uuid;
  (void) replacement_uuid;
  (void) expected_old_main;
  (void) expected_new_main;
  return WYRELOG_E_POLICY;
}

wyrelog_error_t
wyl_fact_graph_restore_companion_link_post_publish_for_layout
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease,
    WylFactGraphProvisionedRestoreWitness *retained_old,
    const gchar *old_provisioning_uuid, const gchar *restore_uuid,
    const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    WylFactGraphRestorePostPublishLayout layout,
    WylFactGraphProvisionedRestoreWitness **out_witness)
{
  (void) layout;
  return wyl_fact_graph_restore_companion_link_post_publish (resolver,
             directory, lease, retained_old, old_provisioning_uuid,
             restore_uuid, replacement_uuid, expected_old_main,
             expected_new_main, out_witness);
}

wyrelog_error_t
wyl_fact_graph_restore_post_publish_shape_open
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease, const gchar *old_provisioning_uuid,
    const gchar *restore_uuid, const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    WylFactGraphRestorePostPublishLayout layout,
    WylFactGraphProvisionedRestoreWitness **out_witness)
{
  if (out_witness != NULL)
    *out_witness = NULL;
  (void) resolver;
  (void) directory;
  (void) lease;
  (void) old_provisioning_uuid;
  (void) restore_uuid;
  (void) replacement_uuid;
  (void) expected_old_main;
  (void) expected_new_main;
  (void) layout;
  return WYRELOG_E_POLICY;
}

wyrelog_error_t
wyl_fact_graph_restore_companion_link_post_publish
  (WylFactGraphResolver *resolver, WylFactGraphDirectory *directory,
    WylFactRootWriterLease *lease,
    WylFactGraphProvisionedRestoreWitness *retained_old,
    const gchar *old_provisioning_uuid, const gchar *restore_uuid,
    const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    WylFactGraphProvisionedRestoreWitness **out_witness)
{
  if (out_witness != NULL)
    *out_witness = NULL;
  (void) resolver;
  (void) directory;
  (void) lease;
  (void) retained_old;
  (void) old_provisioning_uuid;
  (void) restore_uuid;
  (void) replacement_uuid;
  (void) expected_old_main;
  (void) expected_new_main;
  return WYRELOG_E_POLICY;
}

wyrelog_error_t
wyl_fact_graph_provisioned_restore_dual_witness_open
  (WylFactGraphDirectory *directory, const gchar *old_provisioning_uuid,
    const gchar *restore_uuid, const gchar *replacement_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    const WylFactArtifactInventoryIdentity *expected_new_main,
    WylFactGraphProvisionedRestoreWitness **out_witness)
{
  if (out_witness != NULL)
    *out_witness = NULL;
  (void) directory;
  (void) old_provisioning_uuid;
  (void) restore_uuid;
  (void) replacement_uuid;
  (void) expected_old_main;
  (void) expected_new_main;
  return WYRELOG_E_POLICY;
}

wyrelog_error_t
wyl_fact_graph_provisioned_restore_witness_open
  (WylFactGraphDirectory *directory, const gchar *provisioning_uuid,
    const gchar *restore_uuid,
    const WylFactArtifactInventoryIdentity *expected_old_main,
    WylFactGraphProvisionedRestoreSlot slot,
    WylFactGraphProvisionedRestoreWitness **out_witness)
{
  if (out_witness != NULL)
    *out_witness = NULL;
  (void) directory;
  (void) provisioning_uuid;
  (void) restore_uuid;
  (void) expected_old_main;
  (void) slot;
  return WYRELOG_E_POLICY;
}

wyrelog_error_t
wyl_fact_graph_provisioned_restore_witness_revalidate
  (WylFactGraphProvisionedRestoreWitness *witness,
    const WylFactGraphDirectory *directory)
{
  (void) witness;
  (void) directory;
  return WYRELOG_E_POLICY;
}

void
wyl_fact_graph_provisioned_restore_witness_free
  (WylFactGraphProvisionedRestoreWitness *witness)
{
  (void) witness;
}

void
wyl_fact_graph_regular_file_clear (WylFactGraphRegularFile *file)
{
  if (file == NULL)
    return;
  if (file->handle != NULL)
    CloseHandle ((HANDLE) file->handle);
  file->handle = NULL;
  memset (&file->identity, 0, sizeof file->identity);
  file->size_bytes = 0;
}
#endif

#ifndef G_OS_WIN32
/* Tenant deletion manifests are immutable SQL-journal payloads. The root
 * lease excludes cooperating processes; the handle drains tenant admission
 * before preparing this snapshot. All walks remain descriptor-relative. */
static void
tenant_delete_manifest_stat (GKeyFile *key, const gchar *group,
    const struct stat *st)
{
  g_key_file_set_uint64 (key, group, "device", (guint64) st->st_dev);
  g_key_file_set_uint64 (key, group, "inode", (guint64) st->st_ino);
  g_key_file_set_boolean (key, group, "directory", S_ISDIR (st->st_mode));
  g_key_file_set_uint64 (key, group, "size_bytes", S_ISREG (st->st_mode) && st->st_size > 0 ? (guint64) st->st_size : 0);
}

static gboolean
tenant_delete_manifest_matches (GKeyFile *key, const gchar *group,
    const struct stat *st)
{
  return g_key_file_get_uint64 (key, group, "device", NULL) == (guint64) st->st_dev
         && g_key_file_get_uint64 (key, group, "inode", NULL) == (guint64) st->st_ino
         && g_key_file_get_boolean (key, group, "directory", NULL) == S_ISDIR (st->st_mode)
         && (S_ISREG (st->st_mode) || S_ISDIR (st->st_mode))
         && st->st_uid == geteuid ();
}

static wyrelog_error_t
tenant_delete_manifest_walk (int parent, const gchar *name, const gchar *path,
    GKeyFile *key, guint *count, guint depth)
{
  if (!g_utf8_validate (name, -1, NULL)) return WYRELOG_E_POLICY;
  for (const gchar *p = name; *p != '\0'; p++)
    if ((guchar) *p < 0x20 || *p == 0x7f) return WYRELOG_E_POLICY;
  if (*count >= 100000 || depth > 32 || strchr (name, '/') != NULL
      || strchr (name, '\\') != NULL || strchr (name, '[') != NULL
      || strchr (name, ']') != NULL || strchr (name, '\n') != NULL
      || g_str_equal (name, ".") || g_str_equal (name, ".."))
    return WYRELOG_E_POLICY;
  struct stat st;
  if (fstatat (parent, name, &st, AT_SYMLINK_NOFOLLOW) != 0)
    return WYRELOG_E_IO;
  if ((!S_ISDIR (st.st_mode) && !S_ISREG (st.st_mode)) || st.st_uid != geteuid ()
      || (guint64) st.st_dev != g_key_file_get_uint64 (key, "root", "device", NULL))
    return WYRELOG_E_POLICY;
  g_autofree gchar *group = g_strdup_printf ("entry%u", (*count)++);
  g_key_file_set_string (key, group, "path", path);
  tenant_delete_manifest_stat (key, group, &st);
  /* Path-index groups let resume verify every parent as well as each leaf. */
  tenant_delete_manifest_stat (key, path, &st);
  if (!S_ISDIR (st.st_mode)) return WYRELOG_E_OK;
  int fd = openat (parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return WYRELOG_E_IO;
  struct stat opened;
  if (fstat (fd, &opened) != 0 || st.st_dev != opened.st_dev || st.st_ino != opened.st_ino) {
    close (fd); return WYRELOG_E_POLICY;
  }
  DIR *dir = fdopendir (fd);
  if (dir == NULL) {
    close (fd); return WYRELOG_E_IO;
  }
  wyrelog_error_t rc = WYRELOG_E_OK;
  struct dirent *entry;
  errno = 0;
  while ((entry = readdir (dir)) != NULL) {
    if (g_str_equal (entry->d_name, ".") || g_str_equal (entry->d_name, "..")) continue;
    g_autofree gchar *child = g_strconcat (path, "/", entry->d_name, NULL);
    rc = tenant_delete_manifest_walk (fd, entry->d_name, child, key, count, depth + 1);
    if (rc != WYRELOG_E_OK) break;
    errno = 0;
  }
  if (rc == WYRELOG_E_OK && errno != 0) rc = WYRELOG_E_IO;
  closedir (dir);
  return rc;
}

wyrelog_error_t
wyl_fact_tenant_delete_manifest_prepare (WylFactGraphResolver *resolver,
    WylFactRootWriterLease *lease, const gchar *tenant, gchar **out)
{
  if (out == NULL || tenant == NULL) return WYRELOG_E_INVALID;
  *out = NULL;
  wyrelog_error_t rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, resolver);
  if (rc != WYRELOG_E_OK) return rc;
  g_autofree gchar *component = NULL;
  rc = wyl_fact_graph_component_encode (tenant, &component);
  if (rc != WYRELOG_E_OK) return rc;
  g_autoptr (GKeyFile) key = g_key_file_new ();
  struct stat root;
  if (fstat (resolver->fd, &root) != 0) return WYRELOG_E_IO;
  tenant_delete_manifest_stat (key, "root", &root);
  g_key_file_set_integer (key, "root", "version", 1);
  g_key_file_set_string (key, "root", "tenant", component);
  guint count = 0;
  struct stat st;
  if (fstatat (resolver->fd, component, &st, AT_SYMLINK_NOFOLLOW) == 0)
    rc = tenant_delete_manifest_walk (resolver->fd, component, component, key, &count, 0);
  else if (errno != ENOENT) rc = WYRELOG_E_IO;
  if (rc == WYRELOG_E_OK) {
    g_key_file_set_integer (key, "root", "count", count);
    *out = g_key_file_to_data (key, NULL, NULL);
  }
  return rc;
}

wyrelog_error_t
wyl_fact_tenant_delete_manifest_resume (WylFactGraphResolver *resolver,
    WylFactRootWriterLease *lease, const gchar *manifest,
    wyrelog_error_t (*checkpoint)(const gchar *, gpointer), gpointer data)
{
  wyrelog_error_t rc = wyl_fact_root_writer_lease_authorizes_resolver (lease, resolver);
  if (rc != WYRELOG_E_OK) return rc;
  g_autoptr (GKeyFile) key = g_key_file_new ();
  if (manifest == NULL || !g_key_file_load_from_data (key, manifest, -1, G_KEY_FILE_NONE, NULL)
      || g_key_file_get_integer (key, "root", "version", NULL) != 1) return WYRELOG_E_POLICY;
  struct stat root;
  if (fstat (resolver->fd, &root) != 0 || !tenant_delete_manifest_matches (key, "root", &root)) return WYRELOG_E_POLICY;
  gint count = g_key_file_get_integer (key, "root", "count", NULL);
  if (count < 0 || count > 100000) return WYRELOG_E_POLICY;
  g_autofree gchar *tenant = g_key_file_get_string (key, "root", "tenant", NULL);
  if (tenant == NULL || !component_is_canonical (tenant)) return WYRELOG_E_POLICY;
  for (gint i = count - 1; i >= 0 && rc == WYRELOG_E_OK; i--) {
    g_autofree gchar *group = g_strdup_printf ("entry%d", i);
    g_autofree gchar *path = g_key_file_get_string (key, group, "path", NULL);
    if (path == NULL) return WYRELOG_E_POLICY;
    g_auto (GStrv) parts = g_strsplit (path, "/", -1);
    guint n = g_strv_length (parts);
    if (n == 0 || n > 34 || g_strcmp0 (parts[0], tenant) != 0) return WYRELOG_E_POLICY;
    int parent = dup (resolver->fd);
    if (parent < 0) return WYRELOG_E_IO;
    gboolean absent = FALSE;
    g_autoptr (GString) prefix = g_string_new ("");
    for (guint j = 0; j < n && rc == WYRELOG_E_OK; j++) {
      if (*parts[j] == '\0' || g_str_equal (parts[j], ".") || g_str_equal (parts[j], "..")
          || strchr (parts[j], '\\')) {
        rc = WYRELOG_E_POLICY; break;
      }
      if (j) g_string_append_c (prefix, '/');
      g_string_append (prefix, parts[j]);
      struct stat st;
      if (fstatat (parent, parts[j], &st, AT_SYMLINK_NOFOLLOW) != 0) {
        if (errno == ENOENT) absent = TRUE; else rc = WYRELOG_E_IO;
        break;
      }
      if (!tenant_delete_manifest_matches (key, prefix->str, &st)) {
        rc = WYRELOG_E_POLICY; break;
      }
      if (j + 1 < n) {
        int next = openat (parent, parts[j], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        struct stat opened;
        if (next < 0 || fstat (next, &opened) != 0 || opened.st_dev != st.st_dev || opened.st_ino != st.st_ino) {
          if (next >= 0) close (next);
          rc = WYRELOG_E_POLICY; break;
        }
        close (parent); parent = next;
      } else {
        if (checkpoint != NULL) rc = checkpoint ("before_unlink", data);
        /* Recheck the name after an injected checkpoint, immediately before
         * unlink; noncooperating renames are outside the secure-root contract. */
        struct stat named;
        if (rc == WYRELOG_E_OK && (fstatat (parent, parts[j], &named, AT_SYMLINK_NOFOLLOW) != 0
            || named.st_dev != st.st_dev || named.st_ino != st.st_ino)) rc = WYRELOG_E_POLICY;
        if (rc == WYRELOG_E_OK && unlinkat (parent, parts[j], S_ISDIR (st.st_mode) ? AT_REMOVEDIR : 0) != 0) rc = WYRELOG_E_IO;
        if (rc == WYRELOG_E_OK && checkpoint != NULL) rc = checkpoint ("after_unlink", data);
      }
    }
    if (rc == WYRELOG_E_OK && fsync (parent) != 0) rc = WYRELOG_E_IO;
    close (parent);
    (void) absent;
  }
  if (rc == WYRELOG_E_OK) {
    struct stat st;
    if (fstatat (resolver->fd, tenant, &st, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) rc = WYRELOG_E_POLICY;
    else if (fsync (resolver->fd) != 0) rc = WYRELOG_E_IO;
  }
  return rc;
}
#endif
