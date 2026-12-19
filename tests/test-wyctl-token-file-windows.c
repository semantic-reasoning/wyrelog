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
#include <aclapi.h>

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
 * the anchor's. This runs in one process; a second process was measured
 * by hand to meet the same refusal (#1626). */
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
 * while a second anchor on the same directory is open. Two wyctl processes
 * sharing a token directory hold such anchors in different processes; here
 * both are in one, and the cross-process case was measured by hand. */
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

/* Deny the current user FILE_LIST_DIRECTORY on DIR, this directory only,
 * and return its previous security descriptor for restore_dacl. */
static PSECURITY_DESCRIPTOR
deny_listing (const wchar_t *dir)
{
  PACL old_dacl = NULL;
  PACL new_dacl = NULL;
  PSECURITY_DESCRIPTOR saved = NULL;
  g_assert_cmpuint (GetNamedSecurityInfoW (dir, SE_FILE_OBJECT,
      DACL_SECURITY_INFORMATION, NULL, NULL, &old_dacl, NULL, &saved), ==,
      ERROR_SUCCESS);
  HANDLE token = NULL;
  g_assert_true (OpenProcessToken (GetCurrentProcess (), TOKEN_QUERY,
      &token));
  DWORD needed = 0;
  (void) GetTokenInformation (token, TokenUser, NULL, 0, &needed);
  g_autofree TOKEN_USER *user = g_malloc0 (needed);
  g_assert_true (GetTokenInformation (token, TokenUser, user, needed,
      &needed));
  CloseHandle (token);
  EXPLICIT_ACCESSW deny = { 0 };
  deny.grfAccessPermissions = FILE_LIST_DIRECTORY;
  deny.grfAccessMode = DENY_ACCESS;
  deny.grfInheritance = NO_INHERITANCE;
  deny.Trustee.TrusteeForm = TRUSTEE_IS_SID;
  deny.Trustee.TrusteeType = TRUSTEE_IS_USER;
  deny.Trustee.ptstrName = (LPWSTR) user->User.Sid;
  g_assert_cmpuint (SetEntriesInAclW (1, &deny, old_dacl, &new_dacl), ==,
      ERROR_SUCCESS);
  g_assert_cmpuint (SetNamedSecurityInfoW ((LPWSTR) dir, SE_FILE_OBJECT,
      DACL_SECURITY_INFORMATION, NULL, NULL, new_dacl, NULL), ==,
      ERROR_SUCCESS);
  LocalFree (new_dacl);
  return saved;
}

static void
restore_dacl (const wchar_t *dir, PSECURITY_DESCRIPTOR saved)
{
  PACL dacl = NULL;
  BOOL present = FALSE;
  BOOL defaulted = FALSE;
  g_assert_true (GetSecurityDescriptorDacl (saved, &present, &dacl,
      &defaulted));
  g_assert_cmpuint (SetNamedSecurityInfoW ((LPWSTR) dir, SE_FILE_OBJECT,
      DACL_SECURITY_INFORMATION, NULL, NULL, dacl, NULL), ==, ERROR_SUCCESS);
  LocalFree (saved);
}

/* The anchor needs FILE_LIST_DIRECTORY to pin its directory. Where only
 * that is denied, the operation is refused as a permission problem, not
 * reported as a symlink or an unsafe parent, and it does not fall back to
 * an unpinned open. A token whose backup privilege is enabled opens the
 * directory regardless of its DACL, so the case is skipped there. */
static void
test_denied_listing_is_permission_denied (void)
{
  g_autofree gchar *root = make_long_tmp_dir ();
  g_autofree gchar *parent = g_build_filename (root, "parent", NULL);
  g_autofree gchar *token = g_build_filename (parent, "token", NULL);
  g_autofree gchar *pattern = g_build_filename (parent, "*", NULL);
  g_autofree wchar_t *wparent = wide (parent);
  g_autofree wchar_t *wpattern = wide (pattern);
  g_assert_true (CreateDirectoryW (wparent, NULL));

  PSECURITY_DESCRIPTOR saved = deny_listing (wparent);
  WIN32_FIND_DATAW found;
  HANDLE listing = FindFirstFileW (wpattern, &found);
  gboolean bypassed = listing != INVALID_HANDLE_VALUE;
  if (bypassed)
    FindClose (listing);
  else
    g_assert_cmpuint (GetLastError (), ==, ERROR_ACCESS_DENIED);

  WyctlTokenFileStatus check = wyctl_token_file_check_available (token);
  WyctlTokenFileStatus write = wyctl_token_file_write_protected (token, "t",
          1);
  gchar *read_token = NULL;
  WyctlTokenFileStatus read = wyctl_token_file_read (token, &read_token);
  gchar *leftover = NULL;
  WyctlTokenFileStatus replace = wyctl_token_file_replace_protected (token,
          "t", 1, &leftover);
  WyctlTokenFileStatus remove = wyctl_token_file_remove_protected (token);
  WyctlTokenFileLock *lock = NULL;
  WyctlTokenFileStatus locked = wyctl_token_file_lock_refresh (token, &lock);
  restore_dacl (wparent, saved);

  if (bypassed) {
    if (lock != NULL)
      wyctl_token_file_unlock_refresh (lock);
    g_test_skip ("this token lists the directory despite its DACL");
  } else {
    g_assert_cmpint (check, ==, WYCTL_TOKEN_FILE_PERMISSION_DENIED);
    g_assert_cmpint (write, ==, WYCTL_TOKEN_FILE_PERMISSION_DENIED);
    g_assert_cmpint (read, ==, WYCTL_TOKEN_FILE_PERMISSION_DENIED);
    g_assert_null (read_token);
    g_assert_cmpint (replace, ==, WYCTL_TOKEN_FILE_PERMISSION_DENIED);
    g_assert_null (leftover);
    g_assert_cmpint (remove, ==, WYCTL_TOKEN_FILE_PERMISSION_DENIED);
    g_assert_cmpint (locked, ==, WYCTL_TOKEN_FILE_PERMISSION_DENIED);
    g_assert_null (lock);
  }

  g_autofree gchar *lock_path = g_strconcat (token, ".lock", NULL);
  remove_file (token);
  remove_file (lock_path);
  g_assert_true (RemoveDirectoryW (wparent));
  g_autofree wchar_t *wroot = wide (root);
  g_assert_true (RemoveDirectoryW (wroot));
}

/* Return the owner of PATH; free with LocalFree. */
static PSECURITY_DESCRIPTOR
owner_of (const gchar *path, PSID *out_owner)
{
  g_autofree wchar_t *w = wide (path);
  PSECURITY_DESCRIPTOR descriptor = NULL;
  g_assert_cmpuint (GetNamedSecurityInfoW (w, SE_FILE_OBJECT,
      OWNER_SECURITY_INFORMATION, out_owner, NULL, NULL, NULL, &descriptor),
      ==, ERROR_SUCCESS);
  return descriptor;
}

/* An administrator whose token is elevated with UAC off, like the CI
 * runner's, has BUILTIN\Administrators as its default owner. The files
 * the protected writers create must still be owned by the user, or
 * lock_refresh refuses the lock it just made. Force that default owner on
 * this process's token when the token allows it; skip otherwise. */
static void
test_files_owned_by_user_under_admin_default_owner (void)
{
  HANDLE token = NULL;
  g_assert_true (OpenProcessToken (GetCurrentProcess (),
      TOKEN_QUERY | TOKEN_ADJUST_DEFAULT, &token));
  DWORD needed = 0;
  (void) GetTokenInformation (token, TokenUser, NULL, 0, &needed);
  g_autofree TOKEN_USER *user = g_malloc0 (needed);
  g_assert_true (GetTokenInformation (token, TokenUser, user, needed,
      &needed));
  (void) GetTokenInformation (token, TokenOwner, NULL, 0, &needed);
  g_autofree TOKEN_OWNER *saved = g_malloc0 (needed);
  g_assert_true (GetTokenInformation (token, TokenOwner, saved, needed,
      &needed));

  BYTE admins[SECURITY_MAX_SID_SIZE];
  DWORD admins_size = sizeof admins;
  g_assert_true (CreateWellKnownSid (WinBuiltinAdministratorsSid, NULL,
      admins, &admins_size));
  TOKEN_OWNER forced = { (PSID) admins };
  if (!SetTokenInformation (token, TokenOwner, &forced, sizeof forced)) {
    g_assert_cmpuint (GetLastError (), ==, ERROR_INVALID_OWNER);
    CloseHandle (token);
    g_test_skip ("this token cannot make Administrators its owner");
    return;
  }

  g_autofree gchar *root = make_long_tmp_dir ();
  g_autofree gchar *access = g_build_filename (root, "access", NULL);
  g_autofree gchar *refresh = g_build_filename (root, "refresh", NULL);
  g_autofree gchar *lock_path = g_strconcat (refresh, ".lock", NULL);
  WyctlTokenFileStatus written = wyctl_token_file_write_protected (access,
          "one", 3);
  gchar *leftover = NULL;
  WyctlTokenFileStatus replaced = wyctl_token_file_replace_protected (access,
          "two", 3, &leftover);
  WyctlTokenFileLock *lock = NULL;
  WyctlTokenFileStatus locked = wyctl_token_file_lock_refresh (refresh,
          &lock);
  if (lock != NULL)
    wyctl_token_file_unlock_refresh (lock);
  g_assert_true (SetTokenInformation (token, TokenOwner, saved, needed));
  CloseHandle (token);

  g_assert_cmpint (written, ==, WYCTL_TOKEN_FILE_OK);
  g_assert_cmpint (replaced, ==, WYCTL_TOKEN_FILE_OK);
  g_assert_null (leftover);
  g_assert_cmpint (locked, ==, WYCTL_TOKEN_FILE_OK);
  PSID owner = NULL;
  PSECURITY_DESCRIPTOR held = owner_of (access, &owner);
  g_assert_true (EqualSid (owner, user->User.Sid));
  LocalFree (held);
  held = owner_of (lock_path, &owner);
  g_assert_true (EqualSid (owner, user->User.Sid));
  LocalFree (held);

  remove_file (access);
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
  g_test_add_func ("/wyctl/token-file/windows/denied-listing",
      test_denied_listing_is_permission_denied);
  g_test_add_func ("/wyctl/token-file/windows/admin-default-owner",
      test_files_owned_by_user_under_admin_default_owner);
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
