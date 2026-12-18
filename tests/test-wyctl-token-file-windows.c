/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Windows-only tests of the token-file parent anchor (#1626). The anchor
 * must keep its directory from being renamed or removed while it is open,
 * and every protected operation must still work under it. */
#include "test-exit-status.h"

#include <glib.h>
#include <string.h>

#include "wyctl-token-file.h"

#ifdef G_OS_WIN32

#include <windows.h>

/* g_dir_make_tmp under GetTempPath, spelled long. The anchor compares the
 * directory's final path with the path it was given, and GetTempPath gives
 * an 8.3 short name on hosts whose user directory needs one (C:\Users\
 * RUNNER~1 on the CI runner), which the anchor would refuse. */
static gchar *
make_long_tmp_dir (void)
{
  g_autofree gchar *made = g_dir_make_tmp ("wyctl-token-file-XXXXXX", NULL);
  g_assert_nonnull (made);
  g_autofree wchar_t *wmade = (wchar_t *) g_utf8_to_utf16 (made, -1, NULL,
          NULL, NULL);
  g_assert_nonnull (wmade);
  DWORD needed = GetLongPathNameW (wmade, NULL, 0);
  g_assert_cmpuint (needed, >, 0);
  g_autofree wchar_t *wlong = g_new0 (wchar_t, needed);
  DWORD length = GetLongPathNameW (wmade, wlong, needed);
  g_assert_cmpuint (length, >, 0);
  g_assert_cmpuint (length, <, needed);
  gchar *path = g_utf16_to_utf8 ((const gunichar2 *) wlong, -1, NULL, NULL,
          NULL);
  g_assert_nonnull (path);
  return path;
}

static wchar_t *
wide (const gchar *path)
{
  wchar_t *w = (wchar_t *) g_utf8_to_utf16 (path, -1, NULL, NULL, NULL);
  g_assert_nonnull (w);
  return w;
}

/* Clear the read-only bit the protected writer sets, then delete. */
static void
remove_file (const gchar *path)
{
  g_autofree wchar_t *w = wide (path);
  (void) SetFileAttributesW (w, FILE_ATTRIBUTE_NORMAL);
  (void) DeleteFileW (w);
}

static void
expect_token (const gchar *path, const gchar *expected)
{
  gchar *token = NULL;
  g_assert_cmpint (wyctl_token_file_read (path, &token), ==,
      WYCTL_TOKEN_FILE_OK);
  g_assert_cmpstr (token, ==, expected);
  wyctl_token_file_free_sensitive (token, 0);
}

/* While the anchor is open, its directory can be neither renamed nor, once
 * empty, removed; after it closes, both work again, so the refusals were
 * the anchor's. Share-mode checks are made per handle, so a second process
 * meets the same refusal as this one. */
static void
test_anchor_pins_parent (void)
{
  g_autofree gchar *root = make_long_tmp_dir ();
  g_autofree gchar *parent = g_build_filename (root, "parent", NULL);
  g_autofree gchar *renamed = g_build_filename (root, "renamed", NULL);
  g_autofree gchar *token = g_build_filename (parent, "token", NULL);
  g_autofree wchar_t *wparent = wide (parent);
  g_autofree wchar_t *wrenamed = wide (renamed);
  g_assert_true (CreateDirectoryW (wparent, NULL));

  WyctlTokenFileWindowsTestAnchor *anchor =
      wyctl_token_file_windows_test_anchor_open (token);
  g_assert_nonnull (anchor);
  g_assert_false (MoveFileExW (wparent, wrenamed, 0));
  g_assert_cmpuint (GetLastError (), ==, ERROR_SHARING_VIOLATION);
  g_assert_false (RemoveDirectoryW (wparent));
  g_assert_cmpuint (GetLastError (), ==, ERROR_SHARING_VIOLATION);
  wyctl_token_file_windows_test_anchor_close (anchor);

  g_assert_true (MoveFileExW (wparent, wrenamed, 0));
  g_assert_true (RemoveDirectoryW (wrenamed));
  g_autofree wchar_t *wroot = wide (root);
  g_assert_true (RemoveDirectoryW (wroot));
}

/* Every protected operation still works under the pinning anchor, including
 * while a second anchor on the same directory is open, as it is when two
 * wyctl processes share a token directory. */
static void
test_operations_under_pinning_anchor (void)
{
  g_autofree gchar *root = make_long_tmp_dir ();
  g_autofree gchar *access = g_build_filename (root, "access", NULL);
  g_autofree gchar *refresh = g_build_filename (root, "refresh", NULL);
  /* wyctl_token_file_lock_refresh locks REFRESH ".lock". */
  g_autofree gchar *lock_path = g_strconcat (refresh, ".lock", NULL);

  WyctlTokenFileWindowsTestAnchor *other =
      wyctl_token_file_windows_test_anchor_open (access);
  g_assert_nonnull (other);

  g_assert_cmpint (wyctl_token_file_check_available (access), ==,
      WYCTL_TOKEN_FILE_OK);
  g_assert_cmpint (wyctl_token_file_write_protected (access, "one", 3), ==,
      WYCTL_TOKEN_FILE_OK);
  g_assert_cmpint (wyctl_token_file_check_available (access), ==,
      WYCTL_TOKEN_FILE_ALREADY_EXISTS);
  g_assert_cmpint (wyctl_token_file_write_protected (access, "two", 3), ==,
      WYCTL_TOKEN_FILE_ALREADY_EXISTS);
  expect_token (access, "one");

  gchar *leftover = NULL;
  g_assert_cmpint (wyctl_token_file_replace_protected (access, "three", 5,
      &leftover), ==, WYCTL_TOKEN_FILE_OK);
  g_assert_null (leftover);
  expect_token (access, "three");

  g_assert_cmpint (wyctl_token_file_remove_protected (access), ==,
      WYCTL_TOKEN_FILE_OK);
  gchar *missing = NULL;
  g_assert_cmpint (wyctl_token_file_read (access, &missing), ==,
      WYCTL_TOKEN_FILE_NOT_FOUND);
  g_assert_null (missing);

  const gchar *failed = NULL;
  g_assert_cmpint (wyctl_token_file_write_pair_protected (refresh, "r1", 2,
      access, "a1", 2, &failed), ==, WYCTL_TOKEN_FILE_OK);
  g_assert_null (failed);
  expect_token (refresh, "r1");
  expect_token (access, "a1");

  WyctlTokenFileLock *lock = NULL;
  g_assert_cmpint (wyctl_token_file_lock_refresh (refresh, &lock), ==,
      WYCTL_TOKEN_FILE_OK);
  g_assert_nonnull (lock);
  wyctl_token_file_unlock_refresh (lock);

  wyctl_token_file_windows_test_anchor_close (other);
  remove_file (access);
  remove_file (refresh);
  remove_file (lock_path);
  g_autofree wchar_t *wroot = wide (root);
  g_assert_true (RemoveDirectoryW (wroot));
}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/wyctl/token-file/windows/anchor-pins-parent",
      test_anchor_pins_parent);
  g_test_add_func ("/wyctl/token-file/windows/operations-under-pinning-anchor",
      test_operations_under_pinning_anchor);
  return wyl_test_normalize_exit_status (g_test_run ());
}

#else

int
main (int argc, char **argv)
{
  (void) argc;
  (void) argv;
  return wyl_test_normalize_exit_status (77);
}

#endif
