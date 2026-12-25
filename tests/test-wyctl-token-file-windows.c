/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Windows-only tests of the token file. The parent anchor (#1626) must keep
 * its directory from being renamed or removed while it is open, and every
 * protected operation must still work under it. In enable_fault_injection
 * builds the failure paths of the protected writes run too (#1559). A pair
 * whose second write fails must not leave the first file (#1643). */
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

/* A scanner that holds a file being deleted keeps its name, and answers
 * ERROR_ACCESS_DENIED for it, until it lets go; that is retried for about
 * two seconds. */
static gboolean
file_exists (const gchar *path)
{
  g_autofree wchar_t *w = wide (path);
  DWORD error = ERROR_SUCCESS;
  for (guint attempt = 0; attempt < 100; attempt++) {
    if (GetFileAttributesW (w) != INVALID_FILE_ATTRIBUTES)
      return TRUE;
    error = GetLastError ();
    if (error != ERROR_ACCESS_DENIED)
      break;
    Sleep (20);
  }
  g_assert_cmpuint (error, ==, ERROR_FILE_NOT_FOUND);
  return FALSE;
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

static HANDLE
create_readonly_file (const gchar *path)
{
  g_autofree wchar_t *w = wide (path);
  HANDLE h = CreateFileW (w, GENERIC_WRITE | DELETE, FILE_SHARE_DELETE, NULL,
          CREATE_NEW, FILE_ATTRIBUTE_READONLY, NULL);
  g_assert_true (h != INVALID_HANDLE_VALUE);
  return h;
}

/* The premise of the cleanup tests below: neither way the cleanups delete
 * works on a file that is still read-only, so a cleanup that removed a
 * protected file must have cleared the attribute first (#1554). */
static void
test_readonly_file_refuses_deletion (void)
{
  g_autofree gchar *root = make_long_tmp_dir ();
  g_autofree gchar *path = g_build_filename (root, "readonly", NULL);
  g_autofree wchar_t *w = wide (path);

  HANDLE h = create_readonly_file (path);
  FILE_DISPOSITION_INFO disposition = { TRUE };
  g_assert_false (SetFileInformationByHandle (h, FileDispositionInfo,
      &disposition, sizeof disposition));
  g_assert_cmpuint (GetLastError (), ==, ERROR_ACCESS_DENIED);
  g_assert_true (CloseHandle (h));
  g_assert_false (DeleteFileW (w));
  g_assert_cmpuint (GetLastError (), ==, ERROR_ACCESS_DENIED);

  remove_file (path);
  g_autofree wchar_t *wroot = wide (root);
  g_assert_true (RemoveDirectoryW (wroot));
}

/* A pair whose second write is refused reports that refusal and removes the
 * read-only first file, so the same call can be made again (#1643). */
static void
test_pair_rollback_removes_first_file (void)
{
  g_autofree gchar *root = make_long_tmp_dir ();
  g_autofree gchar *refresh_path = g_build_filename (root, "refresh", NULL);
  g_autofree gchar *access_path = g_build_filename (root, "access", NULL);
  g_assert_cmpint (wyctl_token_file_write_protected (access_path,
      "preexisting", 11), ==, WYCTL_TOKEN_FILE_OK);

  for (guint attempt = 0; attempt < 2; attempt++) {
    const gchar *failed_path = NULL;
    g_assert_cmpint (wyctl_token_file_write_pair_protected (refresh_path,
        "refresh-1", 9, access_path, "access-1", 8, &failed_path), ==,
        WYCTL_TOKEN_FILE_ALREADY_EXISTS);
    g_assert_true (failed_path == access_path);
    g_assert_false (file_exists (refresh_path));
    expect_token (access_path, "preexisting");
  }

  remove_file (access_path);
  g_autofree wchar_t *wroot = wide (root);
  g_assert_true (RemoveDirectoryW (wroot));
}

static void
file_id (const gchar *path, guint64 *id_a, guint64 *id_b)
{
  g_autofree wchar_t *w = wide (path);
  HANDLE h = CreateFileW (w, FILE_READ_ATTRIBUTES, FILE_SHARE_READ
          | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
  g_assert_true (h != INVALID_HANDLE_VALUE);
  BY_HANDLE_FILE_INFORMATION info;
  g_assert_true (GetFileInformationByHandle (h, &info));
  g_assert_true (CloseHandle (h));
  *id_a = info.dwVolumeSerialNumber;
  *id_b = ((guint64) info.nFileIndexHigh << 32) | info.nFileIndexLow;
}

static FILE_BASIC_INFO
file_basic_info (const gchar *path)
{
  g_autofree wchar_t *w = wide (path);
  HANDLE h = CreateFileW (w, FILE_READ_ATTRIBUTES, FILE_SHARE_READ
          | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
  g_assert_true (h != INVALID_HANDLE_VALUE);
  FILE_BASIC_INFO basic;
  g_assert_true (GetFileInformationByHandleEx (h, FileBasicInfo, &basic,
      sizeof basic));
  g_assert_true (CloseHandle (h));
  return basic;
}

/* The rollback deletes only the file it wrote, and one it cannot delete
 * stays a valid token. */
static void
test_rollback_same_file_only (void)
{
  g_autofree gchar *root = make_long_tmp_dir ();
  g_autofree gchar *path = g_build_filename (root, "token", NULL);
  g_autofree gchar *other_path = g_build_filename (root, "other", NULL);
  g_assert_cmpint (wyctl_token_file_write_protected (path, "refresh-1", 9),
      ==, WYCTL_TOKEN_FILE_OK);
  g_assert_cmpint (wyctl_token_file_write_protected (other_path, "other", 5),
      ==, WYCTL_TOKEN_FILE_OK);
  guint64 id_a = 0, id_b = 0, other_a = 0, other_b = 0;
  file_id (path, &id_a, &id_b);
  file_id (other_path, &other_a, &other_b);
  g_assert_cmpuint (id_b, !=, other_b);

  /* Another file's id: PATH is not touched. Clearing and restoring its
   * attribute would show in the change time, which an open and close leave
   * alone; the sleep makes a change visible. */
  FILE_BASIC_INFO before = file_basic_info (path);
  g_assert_cmpuint (before.FileAttributes & FILE_ATTRIBUTE_READONLY, !=, 0);
  Sleep (50);
  g_assert_false (wyctl_token_file_windows_test_remove_if_same_file (path,
      other_a, other_b));
  g_assert_cmpint (file_basic_info (path).ChangeTime.QuadPart, ==,
      before.ChangeTime.QuadPart);
  expect_token (path, "refresh-1");

  /* Without the attribute Windows would delete PATH, so only the identity
   * check, of index and of volume, keeps it. */
  g_autofree wchar_t *w = wide (path);
  g_assert_true (SetFileAttributesW (w, FILE_ATTRIBUTE_NORMAL));
  g_assert_false (wyctl_token_file_windows_test_remove_if_same_file (path,
      other_a, other_b));
  g_assert_true (file_exists (path));
  g_assert_false (wyctl_token_file_windows_test_remove_if_same_file (path,
      id_a + 1, id_b));
  g_assert_true (file_exists (path));
  g_assert_true (SetFileAttributesW (w, before.FileAttributes));

  /* A holder that does not share deletion: the file cannot be opened. */
  HANDLE h = CreateFileW (w, GENERIC_READ, FILE_SHARE_READ, NULL,
          OPEN_EXISTING, 0, NULL);
  g_assert_true (h != INVALID_HANDLE_VALUE);
  g_assert_false (wyctl_token_file_windows_test_remove_if_same_file (path,
      id_a, id_b));
  g_assert_true (CloseHandle (h));
  expect_token (path, "refresh-1");

  /* A mapped file can be opened, but Windows refuses to delete it. The
   * attribute that was cleared for the attempt is back afterwards. */
  h = CreateFileW (w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE
          | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
  g_assert_true (h != INVALID_HANDLE_VALUE);
  HANDLE mapping = CreateFileMappingW (h, NULL, PAGE_READONLY, 0, 0, NULL);
  g_assert_nonnull (mapping);
  void *view = MapViewOfFile (mapping, FILE_MAP_READ, 0, 0, 0);
  g_assert_nonnull (view);
  g_assert_false (wyctl_token_file_windows_test_remove_if_same_file (path,
      id_a, id_b));
  g_assert_true (UnmapViewOfFile (view));
  g_assert_true (CloseHandle (mapping));
  g_assert_true (CloseHandle (h));
  g_assert_cmpuint (file_basic_info (path).FileAttributes, ==,
      before.FileAttributes);
  expect_token (path, "refresh-1");

  g_assert_true (wyctl_token_file_windows_test_remove_if_same_file (path,
      id_a, id_b));
  g_assert_false (file_exists (path));
  expect_token (other_path, "other");

  remove_file (other_path);
  g_autofree wchar_t *wroot = wide (root);
  g_assert_true (RemoveDirectoryW (wroot));
}

#ifdef WYL_ENABLE_FAULT_INJECTION
typedef struct
{
  gchar *root;
  gchar *path;
  gchar *second_path;
} FaultFixture;

static void
fault_fixture_init (FaultFixture *fixture)
{
  wyctl_token_file_arm_faults_once (0);
  wyctl_token_file_fault_skip_protected_writes (0);
  fixture->root = make_long_tmp_dir ();
  fixture->path = g_build_filename (fixture->root, "token", NULL);
  fixture->second_path = g_build_filename (fixture->root, "second", NULL);
}

/* Fails if anything but the two token files is still in the directory. */
static void
fault_fixture_clear (FaultFixture *fixture)
{
  wyctl_token_file_arm_faults_once (0);
  wyctl_token_file_fault_skip_protected_writes (0);
  remove_file (fixture->path);
  remove_file (fixture->second_path);
  g_autofree wchar_t *wroot = wide (fixture->root);
  g_assert_true (RemoveDirectoryW (wroot));
  g_free (fixture->root);
  g_free (fixture->path);
  g_free (fixture->second_path);
}

/* PATH holds exactly EXPECTED and nobody has it open: the open shares
 * nothing, so a handle the writer leaked makes it fail. A scanner may hold a
 * new file for a moment, so a sharing violation is retried for about two
 * seconds. */
static void
expect_contents (const gchar *path, const gchar *expected)
{
  g_autofree wchar_t *w = wide (path);
  HANDLE h = INVALID_HANDLE_VALUE;
  for (guint attempt = 0; attempt < 100; attempt++) {
    h = CreateFileW (w, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (h != INVALID_HANDLE_VALUE)
      break;
    g_assert_cmpuint (GetLastError (), ==, ERROR_SHARING_VIOLATION);
    Sleep (20);
  }
  g_assert_true (h != INVALID_HANDLE_VALUE);
  gchar contents[64];
  DWORD length = 0;
  g_assert_true (ReadFile (h, contents, sizeof contents, &length, NULL));
  g_assert_true (CloseHandle (h));
  g_assert_cmpmem (contents, length, expected, strlen (expected));
}

/* PATH is owned by the user and its protected DACL grants full access to
 * its owner and nothing to anyone else. */
static void
expect_owner_only (const gchar *path)
{
  HANDLE token = NULL;
  g_assert_true (OpenProcessToken (GetCurrentProcess (), TOKEN_QUERY,
      &token));
  DWORD needed = 0;
  (void) GetTokenInformation (token, TokenUser, NULL, 0, &needed);
  g_autofree TOKEN_USER *user = g_malloc0 (needed);
  g_assert_true (GetTokenInformation (token, TokenUser, user, needed,
      &needed));
  CloseHandle (token);

  g_autofree wchar_t *w = wide (path);
  PSECURITY_DESCRIPTOR descriptor = NULL;
  PSID owner = NULL;
  PACL dacl = NULL;
  g_assert_cmpuint (GetNamedSecurityInfoW (w, SE_FILE_OBJECT,
      OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, NULL,
      &dacl, NULL, &descriptor), ==, ERROR_SUCCESS);
  g_assert_true (EqualSid (owner, user->User.Sid));
  SECURITY_DESCRIPTOR_CONTROL control = 0;
  DWORD revision = 0;
  g_assert_true (GetSecurityDescriptorControl (descriptor, &control,
      &revision));
  g_assert_cmpuint (control & SE_DACL_PROTECTED, !=, 0);
  g_assert_nonnull (dacl);
  g_assert_cmpuint (dacl->AceCount, ==, 1);
  ACCESS_ALLOWED_ACE *ace = NULL;
  g_assert_true (GetAce (dacl, 0, (LPVOID *) &ace));
  g_assert_cmpuint (ace->Header.AceType, ==, ACCESS_ALLOWED_ACE_TYPE);
  g_assert_cmpuint (ace->Mask, ==, FILE_ALL_ACCESS);
  BYTE owner_rights[SECURITY_MAX_SID_SIZE];
  DWORD owner_rights_size = sizeof owner_rights;
  g_assert_true (CreateWellKnownSid (WinCreatorOwnerRightsSid, NULL,
      owner_rights, &owner_rights_size));
  g_assert_true (EqualSid ((PSID) &ace->SidStart, (PSID) owner_rights));
  LocalFree (descriptor);
}

/* What a failed cleanup leaves: CONTENTS, still owner-only, and no longer
 * read-only, since the cleanup clears that before it tries to delete. */
static void
expect_leftover (const gchar *path, const gchar *contents)
{
  g_autofree wchar_t *w = wide (path);
  DWORD attrs = GetFileAttributesW (w);
  g_assert_cmpuint (attrs, !=, INVALID_FILE_ATTRIBUTES);
  g_assert_cmpuint (attrs & FILE_ATTRIBUTE_READONLY, ==, 0);
  expect_owner_only (path);
  expect_contents (path, contents);
}

/* Number of replace temporaries (token.tmp.*) in DIR; the first one's name
 * is stored in *first when FIRST is non-NULL. */
static guint
count_replace_temporaries (const gchar *dir, gchar **first)
{
  GDir *entries = g_dir_open (dir, 0, NULL);
  g_assert_nonnull (entries);
  guint count = 0;
  const gchar *name;
  while ((name = g_dir_read_name (entries)) != NULL) {
    if (!g_str_has_prefix (name, "token.tmp."))
      continue;
    if (count == 0 && first != NULL)
      *first = g_strdup (name);
    count++;
  }
  g_dir_close (entries);
  return count;
}

/* The directory points have no Windows counterpart, so their names are
 * refused instead of arming a fault that could never fire. */
static void
test_fault_spec_parse (void)
{
  static const struct
  {
    const gchar *name;
    guint bit;
  } names[] = {
    { "write", WYCTL_TOKEN_FILE_FAULT_WRITE },
    { "file-sync", WYCTL_TOKEN_FILE_FAULT_FILE_SYNC },
    { "file-close", WYCTL_TOKEN_FILE_FAULT_FILE_CLOSE },
    { "cleanup-unlink", WYCTL_TOKEN_FILE_FAULT_CLEANUP_UNLINK },
    { "cleanup-enoent", WYCTL_TOKEN_FILE_FAULT_CLEANUP_ENOENT },
    { "rename", WYCTL_TOKEN_FILE_FAULT_RENAME },
  };
  for (gsize i = 0; i < G_N_ELEMENTS (names); i++) {
    guint mask = 0;
    g_assert_true (wyctl_token_file_parse_faults (names[i].name, &mask));
    g_assert_cmpuint (mask, ==, names[i].bit);
  }
  guint mask = 0;
  g_assert_true (wyctl_token_file_parse_faults ("file-sync,cleanup-unlink",
      &mask));
  g_assert_cmpuint (mask, ==, WYCTL_TOKEN_FILE_FAULT_FILE_SYNC
      | WYCTL_TOKEN_FILE_FAULT_CLEANUP_UNLINK);
  static const gchar *const rejected[] = {
    "", "bogus", "write,", "dir-sync", "dir-close", "write,dir-sync",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (rejected); i++)
    g_assert_false (wyctl_token_file_parse_faults (rejected[i], &mask));
  g_assert_false (wyctl_token_file_parse_faults (NULL, &mask));
}

/* A create whose write or flush fails removes its file, which it made
 * read-only: IO, and the name is gone. */
static void
test_create_fault_is_io (void)
{
  static const guint faults[] = {
    WYCTL_TOKEN_FILE_FAULT_WRITE,
    WYCTL_TOKEN_FILE_FAULT_FILE_SYNC,
  };
  for (gsize i = 0; i < G_N_ELEMENTS (faults); i++) {
    FaultFixture fixture;
    fault_fixture_init (&fixture);
    wyctl_token_file_arm_faults_once (faults[i]);
    g_assert_cmpint (wyctl_token_file_write_protected (fixture.path,
        "secret-1", 8), ==, WYCTL_TOKEN_FILE_IO);
    g_assert_cmpuint (wyctl_token_file_armed_faults (), ==, 0);
    g_assert_false (file_exists (fixture.path));
    fault_fixture_clear (&fixture);
  }
}

/* When that cleanup cannot delete, the file remains: empty after a failed
 * write, complete after a failed flush. The create deletes through its
 * handle and looks no name up, so CLEANUP_ENOENT is not reached. */
static void
test_create_incomplete_remains (void)
{
  static const struct
  {
    guint fault;
    const gchar *left;
  } faults[] = {
    { WYCTL_TOKEN_FILE_FAULT_WRITE, "" },
    { WYCTL_TOKEN_FILE_FAULT_FILE_SYNC, "secret-1" },
  };
  for (gsize i = 0; i < G_N_ELEMENTS (faults); i++) {
    FaultFixture fixture;
    fault_fixture_init (&fixture);
    wyctl_token_file_arm_faults_once (faults[i].fault
        | WYCTL_TOKEN_FILE_FAULT_CLEANUP_UNLINK
        | WYCTL_TOKEN_FILE_FAULT_CLEANUP_ENOENT);
    g_assert_cmpint (wyctl_token_file_write_protected (fixture.path,
        "secret-1", 8), ==, WYCTL_TOKEN_FILE_INCOMPLETE_REMAINS);
    g_assert_cmpuint (wyctl_token_file_armed_faults (), ==,
        WYCTL_TOKEN_FILE_FAULT_CLEANUP_ENOENT);
    expect_leftover (fixture.path, faults[i].left);
    fault_fixture_clear (&fixture);
  }
}

/* A create ignores the result of closing its file: the data was flushed
 * before it. The token is complete and readable. */
static void
test_create_close_fault_is_ok (void)
{
  FaultFixture fixture;
  fault_fixture_init (&fixture);
  wyctl_token_file_arm_faults_once (WYCTL_TOKEN_FILE_FAULT_FILE_CLOSE);
  g_assert_cmpint (wyctl_token_file_write_protected (fixture.path,
      "secret-1", 8), ==, WYCTL_TOKEN_FILE_OK);
  g_assert_cmpuint (wyctl_token_file_armed_faults (), ==, 0);
  expect_contents (fixture.path, "secret-1");
  expect_token (fixture.path, "secret-1");
  fault_fixture_clear (&fixture);
}

/* The faults a replace reaches: writing, flushing and closing its temporary
 * file, and moving it over the target. */
static const guint replace_faults[] = {
  WYCTL_TOKEN_FILE_FAULT_WRITE,
  WYCTL_TOKEN_FILE_FAULT_FILE_SYNC,
  WYCTL_TOKEN_FILE_FAULT_FILE_CLOSE,
  WYCTL_TOKEN_FILE_FAULT_RENAME,
};

static void
replace_fixture_init (FaultFixture *fixture)
{
  fault_fixture_init (fixture);
  g_assert_cmpint (wyctl_token_file_write_protected (fixture->path,
      "old-token", 9), ==, WYCTL_TOKEN_FILE_OK);
}

/* A failed replace removes its read-only temporary file: IO, no leftover.
 * The target keeps the old token, and its read-only attribute, without
 * which expect_token would fail. */
static void
test_replace_fault_is_io (void)
{
  for (gsize i = 0; i < G_N_ELEMENTS (replace_faults); i++) {
    FaultFixture fixture;
    replace_fixture_init (&fixture);
    wyctl_token_file_arm_faults_once (replace_faults[i]);
    gchar *leftover = NULL;
    g_assert_cmpint (wyctl_token_file_replace_protected (fixture.path,
        "new-token", 9, &leftover), ==, WYCTL_TOKEN_FILE_IO);
    g_assert_null (leftover);
    g_assert_cmpuint (wyctl_token_file_armed_faults (), ==, 0);
    g_assert_cmpuint (count_replace_temporaries (fixture.root, NULL), ==, 0);
    expect_token (fixture.path, "old-token");
    fault_fixture_clear (&fixture);
  }
}

/* A failed replace whose cleanup cannot delete the temporary file names it:
 * PATH as the caller spelled it, here also with forward slashes, then
 * ".tmp." and a random id. Both cleanup faults are armed: CLEANUP_UNLINK
 * fires and CLEANUP_ENOENT stays armed. */
static void
test_replace_incomplete_remains (void)
{
  for (gsize i = 0; i < 2 * G_N_ELEMENTS (replace_faults); i++) {
    guint fault = replace_faults[i / 2];
    FaultFixture fixture;
    replace_fixture_init (&fixture);
    g_autofree gchar *spelled = g_strdup (fixture.path);
    if (i % 2 != 0)
      g_strdelimit (spelled, "\\", '/');
    wyctl_token_file_arm_faults_once (fault
        | WYCTL_TOKEN_FILE_FAULT_CLEANUP_UNLINK
        | WYCTL_TOKEN_FILE_FAULT_CLEANUP_ENOENT);
    g_autofree gchar *leftover = NULL;
    g_assert_cmpint (wyctl_token_file_replace_protected (spelled,
        "new-token", 9, &leftover), ==, WYCTL_TOKEN_FILE_INCOMPLETE_REMAINS);
    g_assert_cmpuint (wyctl_token_file_armed_faults (), ==,
        WYCTL_TOKEN_FILE_FAULT_CLEANUP_ENOENT);
    g_assert_cmpuint (wyctl_token_file_fault_cleanup_enoent_seen (), ==, 0);

    g_assert_nonnull (leftover);
    g_autofree gchar *prefix = g_strconcat (spelled, ".tmp.", NULL);
    g_assert_true (g_str_has_prefix (leftover, prefix));
    g_assert_true (g_uuid_string_is_valid (leftover + strlen (prefix)));
    g_autofree gchar *temporary = NULL;
    g_assert_cmpuint (count_replace_temporaries (fixture.root, &temporary),
        ==, 1);
    g_assert_true (g_str_has_suffix (leftover, temporary));
    expect_leftover (leftover,
        fault == WYCTL_TOKEN_FILE_FAULT_WRITE ? "" : "new-token");
    expect_token (fixture.path, "old-token");
    remove_file (leftover);
    fault_fixture_clear (&fixture);
  }
}

/* A replace cleanup that finds its temporary already gone stays IO, with no
 * leftover. The seen counter proves the real delete met
 * ERROR_FILE_NOT_FOUND, not a plain success. */
static void
test_replace_cleanup_not_found_is_io (void)
{
  for (gsize i = 0; i < G_N_ELEMENTS (replace_faults); i++) {
    FaultFixture fixture;
    replace_fixture_init (&fixture);
    wyctl_token_file_arm_faults_once (replace_faults[i]
        | WYCTL_TOKEN_FILE_FAULT_CLEANUP_ENOENT);
    gchar *leftover = NULL;
    g_assert_cmpint (wyctl_token_file_replace_protected (fixture.path,
        "new-token", 9, &leftover), ==, WYCTL_TOKEN_FILE_IO);
    g_assert_cmpuint (wyctl_token_file_fault_cleanup_enoent_seen (), ==, 1);
    g_assert_null (leftover);
    g_assert_cmpuint (wyctl_token_file_armed_faults (), ==, 0);
    g_assert_cmpuint (count_replace_temporaries (fixture.root, NULL), ==, 0);
    expect_token (fixture.path, "old-token");
    fault_fixture_clear (&fixture);
  }
}

/* The cleanup faults are reached only by a cleanup. */
static void
test_cleanup_fault_not_reached_on_success (void)
{
  const guint cleanup = WYCTL_TOKEN_FILE_FAULT_CLEANUP_UNLINK
      | WYCTL_TOKEN_FILE_FAULT_CLEANUP_ENOENT;
  FaultFixture fixture;
  fault_fixture_init (&fixture);
  wyctl_token_file_arm_faults_once (cleanup);
  g_assert_cmpint (wyctl_token_file_write_protected (fixture.path,
      "old-token", 9), ==, WYCTL_TOKEN_FILE_OK);
  g_assert_cmpint (wyctl_token_file_replace_protected (fixture.path,
      "new-token", 9, NULL), ==, WYCTL_TOKEN_FILE_OK);
  g_assert_cmpuint (wyctl_token_file_armed_faults (), ==, cleanup);
  expect_token (fixture.path, "new-token");
  fault_fixture_clear (&fixture);
}

/* A pair whose first write leaves an incomplete file reports it and never
 * makes the second. When the second write leaves one, that is reported and
 * the first file is still rolled back. */
static void
test_pair_incomplete_remains (void)
{
  FaultFixture fixture;
  fault_fixture_init (&fixture);
  wyctl_token_file_arm_faults_once (WYCTL_TOKEN_FILE_FAULT_FILE_SYNC
      | WYCTL_TOKEN_FILE_FAULT_CLEANUP_UNLINK);
  const gchar *failed_path = NULL;
  g_assert_cmpint (wyctl_token_file_write_pair_protected (fixture.path,
      "refresh-1", 9, fixture.second_path, "access-1", 8, &failed_path), ==,
      WYCTL_TOKEN_FILE_INCOMPLETE_REMAINS);
  g_assert_true (failed_path == fixture.path);
  g_assert_cmpuint (wyctl_token_file_armed_faults (), ==, 0);
  expect_leftover (fixture.path, "refresh-1");
  g_assert_false (file_exists (fixture.second_path));
  remove_file (fixture.path);

  wyctl_token_file_fault_skip_protected_writes (1);
  wyctl_token_file_arm_faults_once (WYCTL_TOKEN_FILE_FAULT_FILE_SYNC
      | WYCTL_TOKEN_FILE_FAULT_CLEANUP_UNLINK);
  g_assert_cmpint (wyctl_token_file_write_pair_protected (fixture.path,
      "refresh-1", 9, fixture.second_path, "access-1", 8, &failed_path), ==,
      WYCTL_TOKEN_FILE_INCOMPLETE_REMAINS);
  g_assert_true (failed_path == fixture.second_path);
  g_assert_cmpuint (wyctl_token_file_armed_faults (), ==, 0);
  g_assert_false (file_exists (fixture.path));
  expect_leftover (fixture.second_path, "access-1");
  fault_fixture_clear (&fixture);
}

/* A pair whose second write fails and is cleaned up leaves neither file. */
static void
test_pair_second_write_fault_is_io (void)
{
  FaultFixture fixture;
  fault_fixture_init (&fixture);
  wyctl_token_file_fault_skip_protected_writes (1);
  wyctl_token_file_arm_faults_once (WYCTL_TOKEN_FILE_FAULT_FILE_SYNC);
  const gchar *failed_path = NULL;
  g_assert_cmpint (wyctl_token_file_write_pair_protected (fixture.path,
      "refresh-1", 9, fixture.second_path, "access-1", 8, &failed_path), ==,
      WYCTL_TOKEN_FILE_IO);
  g_assert_true (failed_path == fixture.second_path);
  g_assert_cmpuint (wyctl_token_file_armed_faults (), ==, 0);
  g_assert_false (file_exists (fixture.path));
  g_assert_false (file_exists (fixture.second_path));
  fault_fixture_clear (&fixture);
}

/* A pair whose second write fails and whose first file cannot be rolled
 * back: DURABILITY_UNCERTAIN, with the first file left as a valid token,
 * read-only again. The armed set shows that the rollback reached the
 * delete: CLEANUP_UNLINK is consumed, and CLEANUP_ENOENT, which a delete by
 * handle cannot honour, is not. */
static void
test_pair_rollback_fault_is_durability_uncertain (void)
{
  FaultFixture fixture;
  fault_fixture_init (&fixture);
  g_assert_cmpint (wyctl_token_file_write_protected (fixture.second_path,
      "preexisting", 11), ==, WYCTL_TOKEN_FILE_OK);
  wyctl_token_file_arm_faults_once (WYCTL_TOKEN_FILE_FAULT_CLEANUP_UNLINK
      | WYCTL_TOKEN_FILE_FAULT_CLEANUP_ENOENT);
  const gchar *failed_path = NULL;
  g_assert_cmpint (wyctl_token_file_write_pair_protected (fixture.path,
      "refresh-1", 9, fixture.second_path, "access-1", 8, &failed_path), ==,
      WYCTL_TOKEN_FILE_DURABILITY_UNCERTAIN);
  g_assert_true (failed_path == fixture.second_path);
  g_assert_cmpuint (wyctl_token_file_armed_faults (), ==,
      WYCTL_TOKEN_FILE_FAULT_CLEANUP_ENOENT);
  expect_contents (fixture.path, "refresh-1");
  expect_token (fixture.path, "refresh-1");
  expect_token (fixture.second_path, "preexisting");
  fault_fixture_clear (&fixture);
}

/* A skipped protected write, create or replace, runs with every fault point
 * suspended; the armed fault lands on the next one. */
static void
test_fault_skip_protected_writes (void)
{
  FaultFixture fixture;
  fault_fixture_init (&fixture);
  wyctl_token_file_fault_skip_protected_writes (2);
  wyctl_token_file_arm_faults_once (WYCTL_TOKEN_FILE_FAULT_FILE_SYNC);
  g_assert_cmpint (wyctl_token_file_write_protected (fixture.path,
      "old-token", 9), ==, WYCTL_TOKEN_FILE_OK);
  g_assert_cmpint (wyctl_token_file_replace_protected (fixture.path,
      "new-token", 9, NULL), ==, WYCTL_TOKEN_FILE_OK);
  g_assert_cmpuint (wyctl_token_file_armed_faults (), ==,
      WYCTL_TOKEN_FILE_FAULT_FILE_SYNC);
  g_assert_cmpint (wyctl_token_file_replace_protected (fixture.path,
      "newer-token", 11, NULL), ==, WYCTL_TOKEN_FILE_IO);
  g_assert_cmpuint (wyctl_token_file_armed_faults (), ==, 0);
  expect_token (fixture.path, "new-token");
  fault_fixture_clear (&fixture);
}
#endif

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
  g_test_add_func ("/wyctl/token-file/windows/readonly-refuses-deletion",
      test_readonly_file_refuses_deletion);
  g_test_add_func ("/wyctl/token-file/windows/pair-rollback-removes-first-file",
      test_pair_rollback_removes_first_file);
  g_test_add_func ("/wyctl/token-file/windows/rollback-same-file-only",
      test_rollback_same_file_only);
#ifdef WYL_ENABLE_FAULT_INJECTION
  g_test_add_func ("/wyctl/token-file/windows/fault-spec-parse",
      test_fault_spec_parse);
  g_test_add_func ("/wyctl/token-file/windows/create-fault-is-io",
      test_create_fault_is_io);
  g_test_add_func ("/wyctl/token-file/windows/create-incomplete-remains",
      test_create_incomplete_remains);
  g_test_add_func ("/wyctl/token-file/windows/create-close-fault-is-ok",
      test_create_close_fault_is_ok);
  g_test_add_func ("/wyctl/token-file/windows/replace-fault-is-io",
      test_replace_fault_is_io);
  g_test_add_func ("/wyctl/token-file/windows/replace-incomplete-remains",
      test_replace_incomplete_remains);
  g_test_add_func ("/wyctl/token-file/windows/replace-cleanup-not-found-is-io",
      test_replace_cleanup_not_found_is_io);
  g_test_add_func ("/wyctl/token-file/windows/cleanup-fault-not-reached-on-success",
      test_cleanup_fault_not_reached_on_success);
  g_test_add_func ("/wyctl/token-file/windows/pair-incomplete-remains",
      test_pair_incomplete_remains);
  g_test_add_func ("/wyctl/token-file/windows/pair-second-write-fault-is-io",
      test_pair_second_write_fault_is_io);
  g_test_add_func ("/wyctl/token-file/windows/pair-rollback-fault-is-durability-uncertain",
      test_pair_rollback_fault_is_durability_uncertain);
  g_test_add_func ("/wyctl/token-file/windows/fault-skip-protected-writes",
      test_fault_skip_protected_writes);
#endif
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
