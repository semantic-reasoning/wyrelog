/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Expose POSIX.1-2008 open(O_NOFOLLOW|O_CLOEXEC|O_NOCTTY) and the
 * fstat/read/close trio under strict c_std=c17. Must precede every
 * system header. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
/* Apple SDKs gate POSIX-only BSD features behind _DARWIN_C_SOURCE
 * when the compiler is invoked under -std=cNN (clang predefines
 * __STRICT_ANSI__). _POSIX_C_SOURCE alone does not expose
 * O_NOFOLLOW on macOS. */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1
#endif

#include "wyctl-token-file.h"

#include <errno.h>
#include <glib/gstdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef G_OS_WIN32
#include <aclapi.h>
#include <sddl.h>
#include <windows.h>
#include <wchar.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>
#endif

#ifdef WYL_ENABLE_FAULT_INJECTION
static guint wyctl_token_file_faults_armed;
static guint wyctl_token_file_faults_skip;
static gint wyctl_token_file_faults_suspended;
static guint wyctl_token_file_faults_enoent_seen;

static const struct
{
  const gchar *name;
  guint bit;
} wyctl_token_file_fault_names[] = {
  { "write", WYCTL_TOKEN_FILE_FAULT_WRITE },
  { "file-sync", WYCTL_TOKEN_FILE_FAULT_FILE_SYNC },
  { "file-close", WYCTL_TOKEN_FILE_FAULT_FILE_CLOSE },
#ifndef G_OS_WIN32
  { "dir-sync", WYCTL_TOKEN_FILE_FAULT_DIR_SYNC },
  { "dir-close", WYCTL_TOKEN_FILE_FAULT_DIR_CLOSE },
#endif
  { "cleanup-unlink", WYCTL_TOKEN_FILE_FAULT_CLEANUP_UNLINK },
  { "cleanup-enoent", WYCTL_TOKEN_FILE_FAULT_CLEANUP_ENOENT },
  { "rename", WYCTL_TOKEN_FILE_FAULT_RENAME },
};

void
wyctl_token_file_arm_faults_once (guint mask)
{
  g_atomic_int_set (&wyctl_token_file_faults_armed, mask);
  g_atomic_int_set (&wyctl_token_file_faults_enoent_seen, 0);
}

guint
wyctl_token_file_fault_cleanup_enoent_seen (void)
{
  return (guint) g_atomic_int_get (&wyctl_token_file_faults_enoent_seen);
}

guint
wyctl_token_file_armed_faults (void)
{
  return (guint) g_atomic_int_get (&wyctl_token_file_faults_armed);
}

void
wyctl_token_file_fault_skip_protected_writes (guint count)
{
  g_atomic_int_set (&wyctl_token_file_faults_skip, count);
}

gboolean
wyctl_token_file_parse_faults (const gchar *spec, guint *out)
{
  if (spec == NULL || spec[0] == '\0')
    return FALSE;
  g_auto (GStrv) parts = g_strsplit (spec, ",", -1);
  guint mask = 0;
  for (gsize i = 0; parts[i] != NULL; i++) {
    guint bit = 0;
    for (gsize j = 0; j < G_N_ELEMENTS (wyctl_token_file_fault_names); j++)
      if (g_strcmp0 (parts[i], wyctl_token_file_fault_names[j].name) == 0)
        bit = wyctl_token_file_fault_names[j].bit;
    if (bit == 0)
      return FALSE;
    mask |= bit;
  }
  *out = mask;
  return TRUE;
}

/* Called once per protected write, create or replace: consume one skip, if
 * any, and suspend every fault point for this write. */
static void
wyctl_token_file_fault_begin_write (void)
{
  guint skip = (guint) g_atomic_int_get (&wyctl_token_file_faults_skip);
  gboolean suspend = skip > 0;
  if (suspend)
    g_atomic_int_set (&wyctl_token_file_faults_skip, skip - 1);
  g_atomic_int_set (&wyctl_token_file_faults_suspended, suspend);
}

static gboolean
wyctl_token_file_fault_take (guint bit)
{
  if (g_atomic_int_get (&wyctl_token_file_faults_suspended))
    return FALSE;
  return (g_atomic_int_and (&wyctl_token_file_faults_armed, ~bit) & bit) != 0;
}

#define WYCTL_TOKEN_FILE_FAULT_BEGIN_WRITE() \
  wyctl_token_file_fault_begin_write ()

#ifdef G_OS_WIN32
static BOOL
wyctl_token_file_fault_write_file (HANDLE h, const void *buf, DWORD count,
    DWORD *written)
{
  if (wyctl_token_file_fault_take (WYCTL_TOKEN_FILE_FAULT_WRITE)) {
    *written = 0;
    SetLastError (ERROR_WRITE_FAULT);
    return FALSE;
  }
  return WriteFile (h, buf, count, written, NULL);
}

static BOOL
wyctl_token_file_fault_flush_file (HANDLE h)
{
  if (wyctl_token_file_fault_take (WYCTL_TOKEN_FILE_FAULT_FILE_SYNC)) {
    SetLastError (ERROR_WRITE_FAULT);
    return FALSE;
  }
  return FlushFileBuffers (h);
}

static BOOL
wyctl_token_file_fault_close_file (HANDLE h)
{
  BOOL result = CloseHandle (h);
  if (wyctl_token_file_fault_take (WYCTL_TOKEN_FILE_FAULT_FILE_CLOSE)) {
    SetLastError (ERROR_WRITE_FAULT);
    return FALSE;
  }
  return result;
}

static BOOL
wyctl_token_file_fault_move_file (const wchar_t *from, const wchar_t *to,
    DWORD flags)
{
  if (wyctl_token_file_fault_take (WYCTL_TOKEN_FILE_FAULT_RENAME)) {
    SetLastError (ERROR_ACCESS_DENIED);
    return FALSE;
  }
  return MoveFileExW (from, to, flags);
}

/* A delete by handle looks no name up, so it cannot find the name gone:
 * CLEANUP_ENOENT is not looked at here and stays armed. */
static BOOL
wyctl_token_file_fault_dispose_file (HANDLE h,
    FILE_DISPOSITION_INFO *disposition)
{
  if (wyctl_token_file_fault_take (WYCTL_TOKEN_FILE_FAULT_CLEANUP_UNLINK)) {
    SetLastError (ERROR_ACCESS_DENIED);
    return FALSE;
  }
  return SetFileInformationByHandle (h, FileDispositionInfo, disposition,
             sizeof *disposition);
}

/* As the POSIX unlink below: CLEANUP_UNLINK is taken first, and
 * CLEANUP_ENOENT removes the name so the real call fails with a genuine
 * ERROR_FILE_NOT_FOUND, which is counted. */
static BOOL
wyctl_token_file_fault_delete_file (const wchar_t *path)
{
  if (wyctl_token_file_fault_take (WYCTL_TOKEN_FILE_FAULT_CLEANUP_UNLINK)) {
    SetLastError (ERROR_ACCESS_DENIED);
    return FALSE;
  }
  if (!wyctl_token_file_fault_take (WYCTL_TOKEN_FILE_FAULT_CLEANUP_ENOENT))
    return DeleteFileW (path);
  (void) DeleteFileW (path);
  BOOL result = DeleteFileW (path);
  DWORD error = result ? ERROR_SUCCESS : GetLastError ();
  if (error == ERROR_FILE_NOT_FOUND)
    g_atomic_int_inc (&wyctl_token_file_faults_enoent_seen);
  SetLastError (error);
  return result;
}

#define WYCTL_TOKEN_FILE_WRITE_FILE(h, buf, count, written) \
  wyctl_token_file_fault_write_file (h, buf, count, written)
#define WYCTL_TOKEN_FILE_FLUSH_FILE(h) wyctl_token_file_fault_flush_file (h)
#define WYCTL_TOKEN_FILE_CLOSE_HANDLE(h) wyctl_token_file_fault_close_file (h)
#define WYCTL_TOKEN_FILE_MOVE_FILE(from, to, flags) \
  wyctl_token_file_fault_move_file (from, to, flags)
#define WYCTL_TOKEN_FILE_DISPOSE_FILE(h, disposition) \
  wyctl_token_file_fault_dispose_file (h, disposition)
#define WYCTL_TOKEN_FILE_CLEANUP_DELETE_FILE(path) \
  wyctl_token_file_fault_delete_file (path)
#else
static ssize_t
wyctl_token_file_fault_write (int fd, const void *buf, size_t count)
{
  if (wyctl_token_file_fault_take (WYCTL_TOKEN_FILE_FAULT_WRITE)) {
    errno = EIO;
    return -1;
  }
  return write (fd, buf, count);
}

static int
wyctl_token_file_fault_fsync (int fd, guint bit)
{
  if (wyctl_token_file_fault_take (bit)) {
    errno = EIO;
    return -1;
  }
  return fsync (fd);
}

static int
wyctl_token_file_fault_close (int fd, guint bit)
{
  int result = close (fd);
  if (wyctl_token_file_fault_take (bit)) {
    errno = EIO;
    return -1;
  }
  return result;
}

/* CLEANUP_UNLINK is taken before CLEANUP_ENOENT is looked at, so when both
 * are armed the unlink fault fires and CLEANUP_ENOENT stays armed. */
static int
wyctl_token_file_fault_unlinkat (int dirfd, const char *name, int flags)
{
  if (wyctl_token_file_fault_take (WYCTL_TOKEN_FILE_FAULT_CLEANUP_UNLINK)) {
    errno = EIO;
    return -1;
  }
  if (!wyctl_token_file_fault_take (WYCTL_TOKEN_FILE_FAULT_CLEANUP_ENOENT))
    return unlinkat (dirfd, name, flags);
  /* Remove the name first, so the real call below fails with a genuine
   * ENOENT, as when something else removed it in between. Count that
   * failure, keeping errno for the caller. */
  (void) unlinkat (dirfd, name, flags);
  int result = unlinkat (dirfd, name, flags);
  int saved_errno = errno;
  if (result != 0 && saved_errno == ENOENT)
    g_atomic_int_inc (&wyctl_token_file_faults_enoent_seen);
  errno = saved_errno;
  return result;
}

static int
wyctl_token_file_fault_renameat (int olddirfd, const char *oldname,
    int newdirfd, const char *newname)
{
  if (wyctl_token_file_fault_take (WYCTL_TOKEN_FILE_FAULT_RENAME)) {
    errno = EIO;
    return -1;
  }
  return renameat (olddirfd, oldname, newdirfd, newname);
}

static WyctlTokenFileFaultHook wyctl_token_file_identity_hook;
static gpointer wyctl_token_file_identity_hook_data;

void
wyctl_token_file_fault_set_identity_hook (WyctlTokenFileFaultHook hook,
    gpointer user_data)
{
  wyctl_token_file_identity_hook = hook;
  wyctl_token_file_identity_hook_data = user_data;
}

/* Clear the hook before calling it, so it runs once even if it replaces
 * the target with another replace. */
static void
wyctl_token_file_fault_run_identity_hook (void)
{
  WyctlTokenFileFaultHook hook = wyctl_token_file_identity_hook;
  gpointer user_data = wyctl_token_file_identity_hook_data;
  if (hook == NULL)
    return;
  wyctl_token_file_fault_set_identity_hook (NULL, NULL);
  hook (user_data);
}

#define WYCTL_TOKEN_FILE_BEFORE_IDENTITY_CHECK() \
  wyctl_token_file_fault_run_identity_hook ()
#define WYCTL_TOKEN_FILE_WRITE(fd, buf, count) \
  wyctl_token_file_fault_write (fd, buf, count)
#define WYCTL_TOKEN_FILE_FSYNC_FILE(fd) \
  wyctl_token_file_fault_fsync (fd, WYCTL_TOKEN_FILE_FAULT_FILE_SYNC)
#define WYCTL_TOKEN_FILE_CLOSE_FILE(fd) \
  wyctl_token_file_fault_close (fd, WYCTL_TOKEN_FILE_FAULT_FILE_CLOSE)
#define WYCTL_TOKEN_FILE_FSYNC_DIR(fd) \
  wyctl_token_file_fault_fsync (fd, WYCTL_TOKEN_FILE_FAULT_DIR_SYNC)
#define WYCTL_TOKEN_FILE_CLOSE_DIR(fd) \
  wyctl_token_file_fault_close (fd, WYCTL_TOKEN_FILE_FAULT_DIR_CLOSE)
#define WYCTL_TOKEN_FILE_CLEANUP_UNLINKAT(dirfd, name, flags) \
  wyctl_token_file_fault_unlinkat (dirfd, name, flags)
#define WYCTL_TOKEN_FILE_RENAMEAT(olddirfd, oldname, newdirfd, newname) \
  wyctl_token_file_fault_renameat (olddirfd, oldname, newdirfd, newname)
#endif
#else
#define WYCTL_TOKEN_FILE_FAULT_BEGIN_WRITE() ((void) 0)
#ifdef G_OS_WIN32
#define WYCTL_TOKEN_FILE_WRITE_FILE(h, buf, count, written) \
  WriteFile (h, buf, count, written, NULL)
#define WYCTL_TOKEN_FILE_FLUSH_FILE(h) FlushFileBuffers (h)
#define WYCTL_TOKEN_FILE_CLOSE_HANDLE(h) CloseHandle (h)
#define WYCTL_TOKEN_FILE_MOVE_FILE(from, to, flags) \
  MoveFileExW (from, to, flags)
#define WYCTL_TOKEN_FILE_DISPOSE_FILE(h, disposition) \
  SetFileInformationByHandle (h, FileDispositionInfo, disposition, \
      sizeof *(disposition))
#define WYCTL_TOKEN_FILE_CLEANUP_DELETE_FILE(path) DeleteFileW (path)
#else
#define WYCTL_TOKEN_FILE_BEFORE_IDENTITY_CHECK() ((void) 0)
#define WYCTL_TOKEN_FILE_WRITE(fd, buf, count) write (fd, buf, count)
#define WYCTL_TOKEN_FILE_FSYNC_FILE(fd) fsync (fd)
#define WYCTL_TOKEN_FILE_CLOSE_FILE(fd) close (fd)
#define WYCTL_TOKEN_FILE_FSYNC_DIR(fd) fsync (fd)
#define WYCTL_TOKEN_FILE_CLOSE_DIR(fd) close (fd)
#define WYCTL_TOKEN_FILE_CLEANUP_UNLINKAT(dirfd, name, flags) \
  unlinkat (dirfd, name, flags)
#define WYCTL_TOKEN_FILE_RENAMEAT(olddirfd, oldname, newdirfd, newname) \
  renameat (olddirfd, oldname, newdirfd, newname)
#endif
#endif

struct _WyctlTokenFileLock
{
#ifdef G_OS_WIN32
  HANDLE handle;
  OVERLAPPED overlap;
#else
  int fd;
#endif
};

#ifdef G_OS_WIN32
static gboolean
wyctl_token_file_windows_handle_is_reparse (HANDLE handle)
{
  BY_HANDLE_FILE_INFORMATION info;
  if (!GetFileInformationByHandle (handle, &info))
    return TRUE;
  return (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

/* A descriptor for a new token-directory file: owned by the user, with one
 * protected ACE that gives the owner full access. The owner is named
 * explicitly because a token's default owner need not be its user: an
 * administrator whose token is elevated with UAC off (the CI runner) gets
 * BUILTIN\Administrators, and handle_is_owner_only would then refuse the
 * file this process just made. Free the result with LocalFree. */
static PSECURITY_DESCRIPTOR
wyctl_token_file_windows_owner_only_descriptor (void)
{
  HANDLE token = NULL;
  DWORD needed = 0;
  TOKEN_USER *user = NULL;
  wchar_t *sid = NULL;
  gchar *usid = NULL;
  gchar *sddl = NULL;
  wchar_t *wsddl = NULL;
  PSECURITY_DESCRIPTOR descriptor = NULL;

  if (!OpenProcessToken (GetCurrentProcess (), TOKEN_QUERY, &token))
    return NULL;
  if (!GetTokenInformation (token, TokenUser, NULL, 0, &needed)
      && GetLastError () != ERROR_INSUFFICIENT_BUFFER)
    goto done;
  user = g_malloc0 (needed);
  if (!GetTokenInformation (token, TokenUser, user, needed, &needed)
      || !ConvertSidToStringSidW (user->User.Sid, &sid))
    goto done;
  usid = g_utf16_to_utf8 ((const gunichar2 *) sid, -1, NULL, NULL, NULL);
  if (usid == NULL)
    goto done;
  sddl = g_strdup_printf ("O:%sD:P(A;;GA;;;OW)", usid);
  wsddl = (wchar_t *) g_utf8_to_utf16 (sddl, -1, NULL, NULL, NULL);
  if (wsddl == NULL
      || !ConvertStringSecurityDescriptorToSecurityDescriptorW (wsddl,
      SDDL_REVISION_1, &descriptor, NULL))
    descriptor = NULL;

done:
  g_free (wsddl);
  g_free (sddl);
  g_free (usid);
  if (sid != NULL)
    LocalFree (sid);
  g_free (user);
  CloseHandle (token);
  return descriptor;
}

static gboolean
wyctl_token_file_windows_handle_is_owner_only (HANDLE handle)
{
  DWORD needed = 0;
  PSECURITY_DESCRIPTOR descriptor = NULL;
  PACL dacl = NULL;
  PSID owner = NULL;
  BOOL dacl_present = FALSE;
  BOOL dacl_defaulted = FALSE;
  BOOL owner_defaulted = FALSE;
  SECURITY_DESCRIPTOR_CONTROL control = 0;
  DWORD revision = 0;
  TOKEN_USER *user = NULL;
  HANDLE token = NULL;
  gboolean ok = FALSE;

  if (handle == INVALID_HANDLE_VALUE || handle == NULL
      || !OpenProcessToken (GetCurrentProcess (), TOKEN_QUERY, &token))
    return FALSE;
  if (!GetTokenInformation (token, TokenUser, NULL, 0, &needed)
      && GetLastError () != ERROR_INSUFFICIENT_BUFFER)
    goto done;
  user = g_malloc0 (needed);
  if (user == NULL || !GetTokenInformation (token, TokenUser, user, needed,
      &needed))
    goto done;
  if (!GetKernelObjectSecurity (handle,
      OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, NULL, 0,
      &needed) && GetLastError () != ERROR_INSUFFICIENT_BUFFER)
    goto done;
  descriptor = g_malloc0 (needed);
  if (descriptor == NULL || !GetKernelObjectSecurity (handle,
      OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, descriptor,
      needed, &needed))
    goto done;
  if (!GetSecurityDescriptorControl (descriptor, &control, &revision)
      || (control & SE_DACL_PROTECTED) == 0
      || !GetSecurityDescriptorOwner (descriptor, &owner, &owner_defaulted)
      || owner == NULL || !EqualSid (owner, user->User.Sid)
      || !GetSecurityDescriptorDacl (descriptor, &dacl_present, &dacl,
      &dacl_defaulted)
      || !dacl_present || dacl == NULL || dacl_defaulted)
    goto done;
  ACL_SIZE_INFORMATION acl_info = { 0 };
  ACCESS_ALLOWED_ACE *ace = NULL;
  BYTE owner_rights[SECURITY_MAX_SID_SIZE];
  DWORD owner_rights_size = sizeof owner_rights;
  if (!GetAclInformation (dacl, &acl_info, sizeof acl_info,
      AclSizeInformation) || acl_info.AceCount != 1
      || !GetAce (dacl, 0, (LPVOID *) &ace) || ace == NULL
      || ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE
      || !CreateWellKnownSid (WinCreatorOwnerRightsSid, NULL, owner_rights,
      &owner_rights_size))
    goto done;
  ok = EqualSid ((PSID) &ace->SidStart, owner_rights)
      && ace->Mask == FILE_ALL_ACCESS;

done:
  g_free (descriptor);
  g_free (user);
  if (token != NULL)
    CloseHandle (token);
  return ok;
}

typedef struct
{
  HANDLE handle;
  wchar_t *child_path;
  /* When the open fails, its GetLastError; 0 when the anchor refused a
   * directory it did open, or refused the path before opening anything. */
  DWORD error;
} WyctlTokenFileWindowsParentAnchor;

static wchar_t *
wyctl_token_file_windows_normalize_final_path (const wchar_t *path)
{
  const wchar_t *start = path;
  gboolean unc = wcsncmp (start, L"\\\\?\\UNC\\", 8) == 0;
  if (unc)
    start += 8;
  else if (wcsncmp (start, L"\\\\?\\", 4) == 0)
    start += 4;
  gsize payload_length = wcslen (start);
  while (payload_length > 1 && (start[payload_length - 1] == L'\\'
      || start[payload_length - 1] == L'/'))
    payload_length--;
  gsize length = payload_length + (unc ? 2 : 0);
  wchar_t *normalized = g_new (wchar_t, length + 1);
  if (unc) {
    normalized[0] = L'\\';
    normalized[1] = L'\\';
    memcpy (normalized + 2, start, sizeof (wchar_t) * payload_length);
  } else {
    memcpy (normalized, start, sizeof (wchar_t) * length);
  }
  normalized[length] = L'\0';
  return normalized;
}

static gboolean
wyctl_token_file_windows_parent_matches_input (HANDLE handle,
    const wchar_t *input_parent)
{
  DWORD capacity = 512;
  wchar_t *full = NULL;
  wchar_t *actual = NULL;
  DWORD full_length = 0;
  DWORD actual_length = 0;
  for (;;) {
    full = g_realloc (full, sizeof (wchar_t) * capacity);
    full_length = GetFullPathNameW (input_parent, capacity, full, NULL);
    if (full_length == 0) {
      g_free (full);
      return FALSE;
    }
    if (full_length < capacity)
      break;
    if (capacity > UINT32_MAX / 2) {
      g_free (full);
      return FALSE;
    }
    capacity *= 2;
  }
  capacity = 512;
  for (;;) {
    actual = g_realloc (actual, sizeof (wchar_t) * capacity);
    actual_length = GetFinalPathNameByHandleW (handle, actual, capacity,
            VOLUME_NAME_DOS);
    if (actual_length == 0) {
      g_free (full);
      g_free (actual);
      return FALSE;
    }
    if (actual_length < capacity)
      break;
    if (capacity > UINT32_MAX / 2) {
      g_free (full);
      g_free (actual);
      return FALSE;
    }
    capacity *= 2;
  }
  wchar_t *normalized_full =
      wyctl_token_file_windows_normalize_final_path (full);
  wchar_t *normalized_actual =
      wyctl_token_file_windows_normalize_final_path (actual);
  gboolean matches = _wcsicmp (normalized_full, normalized_actual) == 0;
  g_free (normalized_full);
  g_free (normalized_actual);
  g_free (full);
  g_free (actual);
  return matches;
}

static void
wyctl_token_file_windows_parent_anchor_clear (WyctlTokenFileWindowsParentAnchor
    *anchor)
{
  if (anchor == NULL)
    return;
  if (anchor->handle != NULL && anchor->handle != INVALID_HANDLE_VALUE)
    CloseHandle (anchor->handle);
  g_free (anchor->child_path);
  anchor->handle = NULL;
  anchor->child_path = NULL;
}

/* Open and pin the real parent directory, then construct the final path
 * from its handle-resolved canonical name. The handle asks for
 * FILE_LIST_DIRECTORY and shares no delete, so while it is open no other
 * open may rename or remove the directory (ERROR_SHARING_VIOLATION). An
 * open for FILE_READ_ATTRIBUTES alone would not do: it takes no part in
 * share-mode checks, and the directory could be renamed, or removed once
 * empty, under it (#1558, #1626). Measured on NTFS, across processes, for
 * the pinned directory itself; the directories above an open directory
 * were measured (#1558, one process, an attribute-only handle) not to be
 * renamable either, so the canonical path keeps leading to the pinned
 * directory. Opens of files inside it were measured to be unaffected, as
 * were other anchors on it, which share read and write.
 *
 * The cost is that the caller must be allowed to list the directory: where
 * FILE_LIST_DIRECTORY is denied the open fails with ERROR_ACCESS_DENIED and
 * the operation is refused with PERMISSION_DENIED; it does not fall back to
 * an unpinned open. Another process holding the directory open for delete,
 * or without sharing read, now makes the open fail with
 * ERROR_SHARING_VIOLATION, reported as IO. The error of a failed open is
 * kept in the anchor for wyctl_token_file_classify_windows_anchor_error. */
static gboolean
wyctl_token_file_windows_parent_anchor_open (const gchar *path,
    WyctlTokenFileWindowsParentAnchor *anchor)
{
  g_autofree gchar *parent = g_path_get_dirname (path);
  g_autofree gchar *basename = g_path_get_basename (path);
  g_autofree wchar_t *wparent = (wchar_t *) g_utf8_to_utf16 (parent, -1,
          NULL, NULL, NULL);
  g_autofree wchar_t *wbasename = (wchar_t *) g_utf8_to_utf16 (basename, -1,
          NULL, NULL, NULL);
  if (wparent == NULL || wbasename == NULL || basename[0] == '\0'
      || g_strcmp0 (basename, ".") == 0 || g_strcmp0 (basename, "..") == 0)
    return FALSE;
  /* Drive-relative paths (for example C:token) depend on a per-drive
   * current directory and cannot be safely anchored by this contract. */
  if (wparent[0] != L'\0' && wparent[1] == L':'
      && wparent[2] != L'\\' && wparent[2] != L'/')
    return FALSE;
  for (const wchar_t *p = wbasename; *p != L'\0'; p++) {
    if (*p == L'\\' || *p == L'/')
      return FALSE;
  }

  HANDLE handle = CreateFileW (wparent,
          FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY,
          FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
          FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  if (handle == INVALID_HANDLE_VALUE) {
    anchor->error = GetLastError ();
    return FALSE;
  }

  BY_HANDLE_FILE_INFORMATION info;
  if (!GetFileInformationByHandle (handle, &info)
      || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0
      || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    CloseHandle (handle);
    return FALSE;
  }
  /* OPEN_REPARSE_POINT protects only the final parent component. Comparing
   * the handle-resolved DOS path with the lexical absolute input rejects an
   * already-present junction/reparse in any ancestor component. */
  if (!wyctl_token_file_windows_parent_matches_input (handle, wparent)) {
    CloseHandle (handle);
    return FALSE;
  }

  DWORD capacity = 512;
  wchar_t *canonical = NULL;
  DWORD length = 0;
  for (;;) {
    canonical = g_realloc (canonical, sizeof (wchar_t) * capacity);
    length = GetFinalPathNameByHandleW (handle, canonical, capacity,
            VOLUME_NAME_GUID);
    if (length == 0) {
      g_free (canonical);
      CloseHandle (handle);
      return FALSE;
    }
    if (length < capacity)
      break;
    if (capacity > UINT32_MAX / 2) {
      g_free (canonical);
      CloseHandle (handle);
      return FALSE;
    }
    capacity *= 2;
  }

  gboolean separator = length > 0 && canonical[length - 1] != L'\\'
      && canonical[length - 1] != L'/';
  gsize basename_len = wcslen (wbasename);
  wchar_t *child = g_new (wchar_t, length + (separator ? 1 : 0)
          + basename_len + 1);
  memcpy (child, canonical, sizeof (wchar_t) * length);
  g_free (canonical);
  gsize offset = length;
  if (separator)
    child[offset++] = L'\\';
  memcpy (child + offset, wbasename, sizeof (wchar_t) * basename_len);
  child[offset + basename_len] = L'\0';
  anchor->handle = handle;
  anchor->child_path = child;
  return TRUE;
}
#endif

void
wyctl_token_file_free_sensitive (gchar *value, gsize capacity)
{
  if (value == NULL)
    return;
  if (capacity == 0)
    capacity = strlen (value) + 1;
  volatile gchar *wipe = (volatile gchar *) value;
  for (gsize i = 0; i < capacity; i++)
    wipe[i] = 0;
  g_free (value);
}

#ifndef G_OS_WIN32
/* Match replace/remove/refresh locking: parent aliases are permitted on
 * POSIX, under the documented trusted, stable ancestor-path boundary.
 * Resolve only the parent; terminal token names must never be followed. */
static int
wyctl_token_file_open_resolved_parent (const gchar *parent)
{
  gchar *resolved = realpath (parent, NULL);
  if (resolved == NULL)
    return -1;
  int dirfd = open (resolved, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  int saved_errno = errno;
  free (resolved);
  errno = saved_errno;
  return dirfd;
}
#endif

#if defined (WYL_TEST_WYCTL_TOKEN_FILE_WINDOWS) && defined (G_OS_WIN32)
struct _WyctlTokenFileWindowsTestAnchor
{
  WyctlTokenFileWindowsParentAnchor anchor;
};

WyctlTokenFileWindowsTestAnchor *
wyctl_token_file_windows_test_anchor_open (const gchar *path)
{
  WyctlTokenFileWindowsTestAnchor *held =
      g_new0 (WyctlTokenFileWindowsTestAnchor, 1);
  if (!wyctl_token_file_windows_parent_anchor_open (path, &held->anchor)) {
    g_free (held);
    return NULL;
  }
  return held;
}

void
wyctl_token_file_windows_test_anchor_close (WyctlTokenFileWindowsTestAnchor
    *held)
{
  if (held == NULL)
    return;
  wyctl_token_file_windows_parent_anchor_clear (&held->anchor);
  g_free (held);
}
#endif

WyctlTokenFileStatus
wyctl_token_file_classify_windows_lookup_error (WyctlTokenFileWindowsLookup
    lookup, guint32 error)
{
  /* Literal codes, so this builds and is tested on every platform; the
   * Windows build checks them against <winerror.h> below. */
  const guint32 file_not_found = 2u;
  const guint32 path_not_found = 3u;
  const guint32 access_denied = 5u;
  const guint32 file_exists = 80u;
  const guint32 already_exists = 183u;
  switch (lookup) {
    case WYCTL_TOKEN_FILE_WINDOWS_LOOKUP_CHECK:
    case WYCTL_TOKEN_FILE_WINDOWS_LOOKUP_CREATE:
      if (lookup == WYCTL_TOKEN_FILE_WINDOWS_LOOKUP_CHECK
          && error == file_not_found)
        return WYCTL_TOKEN_FILE_OK;
      if (lookup == WYCTL_TOKEN_FILE_WINDOWS_LOOKUP_CREATE
          && (error == file_exists || error == already_exists))
        return WYCTL_TOKEN_FILE_ALREADY_EXISTS;
      if (error == path_not_found)
        return WYCTL_TOKEN_FILE_UNSAFE_PARENT;
      return error == access_denied ? WYCTL_TOKEN_FILE_PERMISSION_DENIED
                                    : WYCTL_TOKEN_FILE_IO;
    case WYCTL_TOKEN_FILE_WINDOWS_LOOKUP_READ:
      return error == file_not_found ? WYCTL_TOKEN_FILE_NOT_FOUND
                                     : WYCTL_TOKEN_FILE_IO;
    case WYCTL_TOKEN_FILE_WINDOWS_LOOKUP_CLEANUP:
      return error == file_not_found ? WYCTL_TOKEN_FILE_OK
                                     : WYCTL_TOKEN_FILE_INCOMPLETE_REMAINS;
  }
  return WYCTL_TOKEN_FILE_IO;
}

WyctlTokenFileStatus
wyctl_token_file_classify_windows_anchor_error (guint32 error,
    WyctlTokenFileStatus refused)
{
  const guint32 access_denied = 5u;
  const guint32 sharing_violation = 32u;
  if (error == access_denied)
    return WYCTL_TOKEN_FILE_PERMISSION_DENIED;
  if (error == sharing_violation)
    return WYCTL_TOKEN_FILE_IO;
  return refused;
}

#ifdef G_OS_WIN32
G_STATIC_ASSERT (ERROR_FILE_NOT_FOUND == 2);
G_STATIC_ASSERT (ERROR_PATH_NOT_FOUND == 3);
G_STATIC_ASSERT (ERROR_ACCESS_DENIED == 5);
G_STATIC_ASSERT (ERROR_SHARING_VIOLATION == 32);
G_STATIC_ASSERT (ERROR_FILE_EXISTS == 80);
G_STATIC_ASSERT (ERROR_ALREADY_EXISTS == 183);
#endif

WyctlTokenFileStatus
wyctl_token_file_check_available (const gchar *path)
{
  if (path == NULL || path[0] == '\0')
    return WYCTL_TOKEN_FILE_MISSING_PATH;
#ifdef G_OS_WIN32
  WyctlTokenFileWindowsParentAnchor anchor = { NULL, NULL };
  if (!wyctl_token_file_windows_parent_anchor_open (path, &anchor))
    return wyctl_token_file_classify_windows_anchor_error (anchor.error,
               WYCTL_TOKEN_FILE_UNSAFE_PARENT);
  DWORD attrs = GetFileAttributesW (anchor.child_path);
  DWORD error = attrs == INVALID_FILE_ATTRIBUTES ? GetLastError () : 0;
  wyctl_token_file_windows_parent_anchor_clear (&anchor);
  if (attrs != INVALID_FILE_ATTRIBUTES)
    return WYCTL_TOKEN_FILE_ALREADY_EXISTS;
  return wyctl_token_file_classify_windows_lookup_error
           (WYCTL_TOKEN_FILE_WINDOWS_LOOKUP_CHECK, error);
#else
  g_autofree gchar *parent = g_path_get_dirname (path);
  g_autofree gchar *basename = g_path_get_basename (path);
  int dirfd = wyctl_token_file_open_resolved_parent (parent);
  if (dirfd < 0) {
    if (errno == ELOOP || errno == ENOTDIR)
      return WYCTL_TOKEN_FILE_UNSAFE_PARENT;
    return errno == EACCES || errno == EPERM
           ? WYCTL_TOKEN_FILE_PERMISSION_DENIED : WYCTL_TOKEN_FILE_IO;
  }
  struct stat st;
  int result = fstatat (dirfd, basename, &st, AT_SYMLINK_NOFOLLOW);
  int saved_errno = errno;
  close (dirfd);
  if (result == 0)
    return WYCTL_TOKEN_FILE_ALREADY_EXISTS;
  if (saved_errno == ENOENT)
    return WYCTL_TOKEN_FILE_OK;
  return saved_errno == EACCES || saved_errno == EPERM
         ? WYCTL_TOKEN_FILE_PERMISSION_DENIED : WYCTL_TOKEN_FILE_IO;
#endif
}

/* The status of a failed operation after its cleanup tried to remove the new
 * file: `failed` (IO, or SYMLINK for a Windows create that met a reparse
 * point) when the file's name is gone, INCOMPLETE_REMAINS when it is still
 * there. Shared by the POSIX and Windows cleanups. */
static WyctlTokenFileStatus
wyctl_token_file_cleanup_status (gboolean name_gone,
    WyctlTokenFileStatus failed)
{
  return name_gone ? failed : WYCTL_TOKEN_FILE_INCOMPLETE_REMAINS;
}

#ifdef G_OS_WIN32
/* Set the attributes of the file open as H, which needs
 * FILE_WRITE_ATTRIBUTES. The zeroed times leave the file's own unchanged. */
static gboolean
wyctl_token_file_windows_set_attributes (HANDLE h, DWORD attributes)
{
  FILE_BASIC_INFO basic;
  memset (&basic, 0, sizeof basic);
  basic.FileAttributes = attributes;
  return SetFileInformationByHandle (h, FileBasicInfo, &basic,
             sizeof basic) != 0;
}

/* Remove a protected file this process just created through H and failed to
 * finish, then close H. The file was created read-only, so that attribute
 * is cleared first (H has GENERIC_WRITE, which includes
 * FILE_WRITE_ATTRIBUTES). The delete disposition is attempted even if that
 * fails, since some filesystems ignore the attribute, and its result
 * decides. */
static WyctlTokenFileStatus
wyctl_token_file_windows_discard_handle (HANDLE h,
    WyctlTokenFileStatus failed)
{
  (void) wyctl_token_file_windows_set_attributes (h, FILE_ATTRIBUTE_NORMAL);
  FILE_DISPOSITION_INFO disposition = { TRUE };
  /* A successful disposition means the name goes when the last handle to the
   * file closes, not that it is already removed: a handle another process of
   * the same owner opened meanwhile (H shares only FILE_SHARE_DELETE) keeps
   * the name visible until it closes, and no new open can succeed once the
   * delete is pending. */
  gboolean name_gone = WYCTL_TOKEN_FILE_DISPOSE_FILE (h, &disposition) != 0;
  CloseHandle (h);
  return wyctl_token_file_cleanup_status (name_gone, failed);
}

/* Remove a closed temporary file of a failed replace. It was created
 * read-only, so the attribute is cleared first. A name that is already gone
 * counts as removed; a path that no longer reaches the parent does not
 * (see wyctl_token_file_classify_windows_lookup_error). If another process
 * holds it open with FILE_SHARE_DELETE, DeleteFileW succeeds but only marks
 * it for deletion: the name goes when the last handle closes, and no new
 * open can succeed meanwhile. Without that share mode DeleteFileW fails and
 * the name remains. */
static WyctlTokenFileStatus
wyctl_token_file_windows_discard_path (const wchar_t *tmp_path,
    WyctlTokenFileStatus failed)
{
  (void) SetFileAttributesW (tmp_path, FILE_ATTRIBUTE_NORMAL);
  gboolean deleted = WYCTL_TOKEN_FILE_CLEANUP_DELETE_FILE (tmp_path) != 0;
  /* Read before any other call can change it. */
  DWORD error = deleted ? ERROR_SUCCESS : GetLastError ();
  gboolean name_gone = deleted
      || wyctl_token_file_classify_windows_lookup_error
        (WYCTL_TOKEN_FILE_WINDOWS_LOOKUP_CLEANUP, error) == WYCTL_TOKEN_FILE_OK;
  return wyctl_token_file_cleanup_status (name_gone, failed);
}

/* The cleanup of a failed Windows replace: discard TMP_PATH and, on
 * INCOMPLETE_REMAINS, name it in *out_leftover as the caller spells PATH,
 * with the same ".tmp." and NONCE suffix tmp_path carries. */
static WyctlTokenFileStatus
wyctl_token_file_windows_replace_discard (const wchar_t *tmp_path,
    const gchar *path, const gchar *nonce, gchar **out_leftover)
{
  WyctlTokenFileStatus status = wyctl_token_file_windows_discard_path
        (tmp_path, WYCTL_TOKEN_FILE_IO);
  if (status == WYCTL_TOKEN_FILE_INCOMPLETE_REMAINS && out_leftover != NULL)
    *out_leftover = g_strconcat (path, ".tmp.", nonce, NULL);
  return status;
}
#else
/* Remove a protected file this process just created and failed to finish.
 * IO when it is gone; INCOMPLETE_REMAINS when it is still there. */
static WyctlTokenFileStatus
wyctl_token_file_discard_new (int dirfd, const gchar *basename)
{
  int result = WYCTL_TOKEN_FILE_CLEANUP_UNLINKAT (dirfd, basename, 0);
  /* ENOENT means the name is already gone, which is all the cleanup wants:
   * no file of ours remains under it for anyone to mistake for a token.
   * errno is read before any other call can change it. */
  gboolean name_gone = result == 0 || errno == ENOENT;
  /* The removal is flushed on a best-effort basis: the file's creation was
   * never flushed either, so a failure here cannot resurrect a complete
   * token, and the status stays IO. */
  if (name_gone)
    (void) WYCTL_TOKEN_FILE_FSYNC_DIR (dirfd);
  return wyctl_token_file_cleanup_status (name_gone, WYCTL_TOKEN_FILE_IO);
}

/* The cleanup of a failed replace: discard its temporary file TMP, close
 * DIRFD, and on INCOMPLETE_REMAINS name the temporary in *out_leftover. */
static WyctlTokenFileStatus
wyctl_token_file_replace_discard (int dirfd, const gchar *resolved_parent,
    const gchar *tmp, gchar **out_leftover)
{
  WyctlTokenFileStatus status = wyctl_token_file_discard_new (dirfd, tmp);
  close (dirfd);
  if (status == WYCTL_TOKEN_FILE_INCOMPLETE_REMAINS && out_leftover != NULL)
    *out_leftover = g_build_filename (resolved_parent, tmp, NULL);
  return status;
}
#endif

/* write_protected, and on OK the identity of the file it created in
 * *out_file_id_a and *out_file_id_b, in the form remove_if_same_file
 * compares. The identity is read from the descriptor or handle that creates
 * the file, before any token byte is written, so it names that file even if
 * the path names another one by the time the caller uses it; and when it
 * cannot be read, the file is still empty and is discarded like any failed
 * write, though on Windows the status is SYMLINK (#1646). The out
 * parameters are left alone on any other status. */
static WyctlTokenFileStatus
wyctl_token_file_write_protected_identified (const gchar *path,
    const gchar *token, gsize token_len, guint64 *out_file_id_a,
    guint64 *out_file_id_b)
{
  if (path == NULL || path[0] == '\0')
    return WYCTL_TOKEN_FILE_MISSING_PATH;
  if (token == NULL || token_len == 0 || token_len > WYCTL_TOKEN_FILE_MAX_BYTES)
    return WYCTL_TOKEN_FILE_INVALID_BYTES;
  WYCTL_TOKEN_FILE_FAULT_BEGIN_WRITE ();
#ifdef G_OS_WIN32
  WyctlTokenFileWindowsParentAnchor anchor = { NULL, NULL };
  if (!wyctl_token_file_windows_parent_anchor_open (path, &anchor))
    return wyctl_token_file_classify_windows_anchor_error (anchor.error,
               WYCTL_TOKEN_FILE_UNSAFE_PARENT);
  PSECURITY_DESCRIPTOR descriptor = NULL;
  SECURITY_ATTRIBUTES security = { 0 };
  descriptor = wyctl_token_file_windows_owner_only_descriptor ();
  if (descriptor == NULL) {
    wyctl_token_file_windows_parent_anchor_clear (&anchor);
    return WYCTL_TOKEN_FILE_IO;
  }
  security.nLength = sizeof security;
  security.lpSecurityDescriptor = descriptor;
  HANDLE h = CreateFileW (anchor.child_path, GENERIC_WRITE | DELETE,
          FILE_SHARE_DELETE,
          &security, CREATE_NEW,
          FILE_ATTRIBUTE_READONLY | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  LocalFree (descriptor);
  if (h == INVALID_HANDLE_VALUE) {
    DWORD error = GetLastError ();
    wyctl_token_file_windows_parent_anchor_clear (&anchor);
    return wyctl_token_file_classify_windows_lookup_error
             (WYCTL_TOKEN_FILE_WINDOWS_LOOKUP_CREATE, error);
  }
  /* One lookup both refuses a reparse point and takes the identity; a
   * failed lookup is classified as SYMLINK, as handle_is_reparse does. */
  BY_HANDLE_FILE_INFORMATION info;
  if (!GetFileInformationByHandle (h, &info)
      || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    WyctlTokenFileStatus status = wyctl_token_file_windows_discard_handle (h,
            WYCTL_TOKEN_FILE_SYMLINK);
    wyctl_token_file_windows_parent_anchor_clear (&anchor);
    return status;
  }
  DWORD written = 0;
  gboolean ok = WYCTL_TOKEN_FILE_WRITE_FILE (h, token, (DWORD) token_len,
          &written)
      && written == token_len && WYCTL_TOKEN_FILE_FLUSH_FILE (h);
  if (!ok) {
    WyctlTokenFileStatus status = wyctl_token_file_windows_discard_handle (h,
            WYCTL_TOKEN_FILE_IO);
    wyctl_token_file_windows_parent_anchor_clear (&anchor);
    return status;
  }
  /* Discard the close result: the data was flushed above. */
  (void) WYCTL_TOKEN_FILE_CLOSE_HANDLE (h);
  wyctl_token_file_windows_parent_anchor_clear (&anchor);
  if (out_file_id_a != NULL)
    *out_file_id_a = info.dwVolumeSerialNumber;
  if (out_file_id_b != NULL)
    *out_file_id_b = ((guint64) info.nFileIndexHigh << 32)
        | info.nFileIndexLow;
  return WYCTL_TOKEN_FILE_OK;
#else
  g_autofree gchar *parent = g_path_get_dirname (path);
  g_autofree gchar *basename = g_path_get_basename (path);
  int dirfd = wyctl_token_file_open_resolved_parent (parent);
  if (dirfd < 0) {
    if (errno == ELOOP || errno == ENOTDIR)
      return WYCTL_TOKEN_FILE_UNSAFE_PARENT;
    return errno == EACCES || errno == EPERM
           ? WYCTL_TOKEN_FILE_PERMISSION_DENIED : WYCTL_TOKEN_FILE_IO;
  }
  int fd = openat (dirfd, basename,
          O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOCTTY | O_NOFOLLOW, 0600);
  if (fd < 0) {
    int saved_errno = errno;
    close (dirfd);
    if (saved_errno == EEXIST)
      return WYCTL_TOKEN_FILE_ALREADY_EXISTS;
    if (saved_errno == ELOOP || saved_errno == ENOTDIR)
      return WYCTL_TOKEN_FILE_UNSAFE_PARENT;
    return saved_errno == EACCES || saved_errno == EPERM
           ? WYCTL_TOKEN_FILE_PERMISSION_DENIED : WYCTL_TOKEN_FILE_IO;
  }
  struct stat st;
  if (fstat (fd, &st) != 0) {
    close (fd);
    WyctlTokenFileStatus status = wyctl_token_file_discard_new (dirfd,
            basename);
    close (dirfd);
    return status;
  }
  gsize written = 0;
  while (written < token_len) {
    ssize_t n = WYCTL_TOKEN_FILE_WRITE (fd, token + written,
            token_len - written);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0) {
      close (fd);
      WyctlTokenFileStatus status = wyctl_token_file_discard_new (dirfd,
              basename);
      close (dirfd);
      return status;
    }
    written += (gsize) n;
  }
  gboolean sync_ok = WYCTL_TOKEN_FILE_FSYNC_FILE (fd) == 0;
  /* A failed close of the written file stays IO and is cleaned up: close can
   * report a deferred write error (on NFS, for example). */
  gboolean close_ok = WYCTL_TOKEN_FILE_CLOSE_FILE (fd) == 0;
  if (!sync_ok || !close_ok) {
    WyctlTokenFileStatus status = wyctl_token_file_discard_new (dirfd,
            basename);
    close (dirfd);
    return status;
  }
  gboolean parent_sync_ok = WYCTL_TOKEN_FILE_FSYNC_DIR (dirfd) == 0;
  /* Discard the close result: the fd is read-only, so close cannot lose
   * data; durability is decided by the fsync above alone. */
  (void) WYCTL_TOKEN_FILE_CLOSE_DIR (dirfd);
  if (!parent_sync_ok)
    return WYCTL_TOKEN_FILE_DURABILITY_UNCERTAIN;
  if (out_file_id_a != NULL)
    *out_file_id_a = (guint64) st.st_dev;
  if (out_file_id_b != NULL)
    *out_file_id_b = (guint64) st.st_ino;
  return WYCTL_TOKEN_FILE_OK;
#endif
}

WyctlTokenFileStatus
wyctl_token_file_write_protected (const gchar *path, const gchar *token,
    gsize token_len)
{
  return wyctl_token_file_write_protected_identified (path, token, token_len,
             NULL, NULL);
}

static gchar *
wyctl_token_file_lock_path (const gchar *path)
{
  if (path == NULL || path[0] == '\0')
    return NULL;
  g_autofree gchar *parent = g_path_get_dirname (path);
  g_autofree gchar *basename = g_path_get_basename (path);
#ifndef G_OS_WIN32
  gchar *resolved_parent = realpath (parent, NULL);
  if (resolved_parent == NULL)
    return NULL;
  gchar *canonical = g_build_filename (resolved_parent, basename, NULL);
  free (resolved_parent);
#else
  g_autofree gchar *absolute_parent = g_canonicalize_filename (parent, NULL);
  gchar *canonical = g_build_filename (absolute_parent, basename, NULL);
#endif
  gchar *lock_path = g_strconcat (canonical, ".lock", NULL);
  g_free (canonical);
  return lock_path;
}

WyctlTokenFileStatus
wyctl_token_file_lock_refresh (const gchar *path, WyctlTokenFileLock **out_lock)
{
  if (out_lock == NULL)
    return WYCTL_TOKEN_FILE_IO;
  *out_lock = NULL;
  g_autofree gchar *lock_path = wyctl_token_file_lock_path (path);
  if (lock_path == NULL)
    return WYCTL_TOKEN_FILE_IO;
  WyctlTokenFileLock *lock = g_new0 (WyctlTokenFileLock, 1);
#ifdef G_OS_WIN32
  WyctlTokenFileWindowsParentAnchor anchor = { NULL, NULL };
  PSECURITY_DESCRIPTOR descriptor = NULL;
  SECURITY_ATTRIBUTES security = { 0 };
  if (!wyctl_token_file_windows_parent_anchor_open (lock_path, &anchor)) {
    g_free (lock);
    return wyctl_token_file_classify_windows_anchor_error (anchor.error,
               WYCTL_TOKEN_FILE_IO);
  }
  descriptor = wyctl_token_file_windows_owner_only_descriptor ();
  if (descriptor == NULL) {
    wyctl_token_file_windows_parent_anchor_clear (&anchor);
    g_free (lock);
    return WYCTL_TOKEN_FILE_IO;
  }
  security.nLength = sizeof security;
  security.lpSecurityDescriptor = descriptor;
  lock->handle = CreateFileW (anchor.child_path,
          GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
          FILE_SHARE_READ | FILE_SHARE_WRITE, &security, OPEN_ALWAYS,
          FILE_ATTRIBUTE_HIDDEN | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  LocalFree (descriptor);
  wyctl_token_file_windows_parent_anchor_clear (&anchor);
  BY_HANDLE_FILE_INFORMATION lock_info;
  if (lock->handle == INVALID_HANDLE_VALUE ||
      !GetFileInformationByHandle (lock->handle, &lock_info)
      || (lock_info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
      || (lock_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
      || lock_info.nNumberOfLinks != 1
      || !wyctl_token_file_windows_handle_is_owner_only (lock->handle)) {
    if (lock->handle != INVALID_HANDLE_VALUE)
      CloseHandle (lock->handle);
    g_free (lock);
    return WYCTL_TOKEN_FILE_SYMLINK;
  }
  if (!LockFileEx (lock->handle, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0,
      &lock->overlap)) {
    CloseHandle (lock->handle);
    g_free (lock);
    return WYCTL_TOKEN_FILE_IO;
  }
#else
  g_autofree gchar *parent = g_path_get_dirname (lock_path);
  g_autofree gchar *basename = g_path_get_basename (lock_path);
  int dirfd = open (parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (dirfd < 0) {
    g_free (lock);
    return WYCTL_TOKEN_FILE_IO;
  }
  lock->fd = openat (dirfd, basename,
          O_RDWR | O_CREAT | O_CLOEXEC | O_NOCTTY | O_NOFOLLOW, 0600);
  close (dirfd);
  if (lock->fd < 0) {
    g_free (lock);
    return WYCTL_TOKEN_FILE_IO;
  }
  struct stat st;
  if (fstat (lock->fd, &st) != 0 || !S_ISREG (st.st_mode)
      || st.st_uid != geteuid () || (st.st_mode & (S_IRWXG | S_IRWXO)) != 0
      || flock (lock->fd, LOCK_EX) != 0) {
    close (lock->fd);
    g_free (lock);
    return WYCTL_TOKEN_FILE_IO;
  }
#endif
  *out_lock = lock;
  return WYCTL_TOKEN_FILE_OK;
}

void
wyctl_token_file_unlock_refresh (WyctlTokenFileLock *lock)
{
  if (lock == NULL)
    return;
#ifdef G_OS_WIN32
  (void) UnlockFileEx (lock->handle, 0, 1, 0, &lock->overlap);
  CloseHandle (lock->handle);
#else
  (void) flock (lock->fd, LOCK_UN);
  close (lock->fd);
#endif
  g_free (lock);
}

WyctlTokenFileStatus
wyctl_token_file_replace_protected (const gchar *path, const gchar *token,
    gsize token_len, gchar **out_leftover)
{
  if (out_leftover != NULL)
    *out_leftover = NULL;
  if (path == NULL || path[0] == '\0')
    return WYCTL_TOKEN_FILE_MISSING_PATH;
  if (token == NULL || token_len == 0 || token_len > WYCTL_TOKEN_FILE_MAX_BYTES)
    return WYCTL_TOKEN_FILE_INVALID_BYTES;
  WYCTL_TOKEN_FILE_FAULT_BEGIN_WRITE ();
#ifdef G_OS_WIN32
  WyctlTokenFileWindowsParentAnchor anchor = { NULL, NULL };
  if (!wyctl_token_file_windows_parent_anchor_open (path, &anchor))
    return wyctl_token_file_classify_windows_anchor_error (anchor.error,
               WYCTL_TOKEN_FILE_SYMLINK);
  HANDLE current = CreateFileW (anchor.child_path, GENERIC_READ,
          FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
          FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  if (current == INVALID_HANDLE_VALUE ||
      wyctl_token_file_windows_handle_is_reparse (current)) {
    if (current != INVALID_HANDLE_VALUE)
      CloseHandle (current);
    wyctl_token_file_windows_parent_anchor_clear (&anchor);
    return WYCTL_TOKEN_FILE_SYMLINK;
  }
  CloseHandle (current);
  g_autofree gchar *nonce = g_uuid_string_random ();
  g_autofree wchar_t *wnonce = (wchar_t *) g_utf8_to_utf16 (nonce, -1,
          NULL, NULL, NULL);
  gsize child_length = wcslen (anchor.child_path);
  gsize nonce_length = wnonce != NULL ? wcslen (wnonce) : 0;
  wchar_t *tmp_path = wnonce != NULL
      ? g_new (wchar_t, child_length + wcslen (L".tmp.") + nonce_length + 1)
      : NULL;
  if (tmp_path == NULL) {
    wyctl_token_file_windows_parent_anchor_clear (&anchor);
    return WYCTL_TOKEN_FILE_IO;
  }
  memcpy (tmp_path, anchor.child_path, sizeof (wchar_t) * child_length);
  memcpy (tmp_path + child_length, L".tmp.", sizeof (wchar_t) * wcslen (L".tmp."));
  memcpy (tmp_path + child_length + wcslen (L".tmp."), wnonce,
      sizeof (wchar_t) * (nonce_length + 1));
  PSECURITY_DESCRIPTOR descriptor = NULL;
  SECURITY_ATTRIBUTES security = { 0 };
  descriptor = wyctl_token_file_windows_owner_only_descriptor ();
  if (descriptor == NULL) {
    g_free (tmp_path);
    wyctl_token_file_windows_parent_anchor_clear (&anchor);
    return WYCTL_TOKEN_FILE_IO;
  }
  security.nLength = sizeof security;
  security.lpSecurityDescriptor = descriptor;
  HANDLE temporary = CreateFileW (tmp_path, GENERIC_WRITE | DELETE,
          FILE_SHARE_DELETE, &security, CREATE_NEW,
          FILE_ATTRIBUTE_READONLY | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  LocalFree (descriptor);
  if (temporary == INVALID_HANDLE_VALUE) {
    g_free (tmp_path);
    wyctl_token_file_windows_parent_anchor_clear (&anchor);
    return WYCTL_TOKEN_FILE_IO;
  }
  gsize written = 0;
  gboolean write_ok = TRUE;
  while (written < token_len) {
    DWORD chunk = (DWORD) MIN (token_len - written, (gsize) G_MAXUINT32);
    DWORD count = 0;
    if (!WYCTL_TOKEN_FILE_WRITE_FILE (temporary, token + written, chunk,
        &count) || count == 0) {
      write_ok = FALSE;
      break;
    }
    written += count;
  }
  gboolean flush_ok = write_ok && WYCTL_TOKEN_FILE_FLUSH_FILE (temporary);
  gboolean close_ok = WYCTL_TOKEN_FILE_CLOSE_HANDLE (temporary);
  if (!flush_ok || !close_ok) {
    WyctlTokenFileStatus status = wyctl_token_file_windows_replace_discard
          (tmp_path, path, nonce, out_leftover);
    g_free (tmp_path);
    wyctl_token_file_windows_parent_anchor_clear (&anchor);
    return status;
  }
  DWORD old_attrs = GetFileAttributesW (anchor.child_path);
  gboolean cleared_readonly = old_attrs != INVALID_FILE_ATTRIBUTES
      && (old_attrs & FILE_ATTRIBUTE_READONLY) != 0;
  if (cleared_readonly && !SetFileAttributesW (anchor.child_path,
      old_attrs & ~FILE_ATTRIBUTE_READONLY)) {
    WyctlTokenFileStatus status = wyctl_token_file_windows_replace_discard
          (tmp_path, path, nonce, out_leftover);
    g_free (tmp_path);
    wyctl_token_file_windows_parent_anchor_clear (&anchor);
    return status;
  }
  BOOL moved = WYCTL_TOKEN_FILE_MOVE_FILE (tmp_path, anchor.child_path,
          MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
  if (!moved && cleared_readonly)
    (void) SetFileAttributesW (anchor.child_path, old_attrs);
  if (!moved) {
    WyctlTokenFileStatus status = wyctl_token_file_windows_replace_discard
          (tmp_path, path, nonce, out_leftover);
    g_free (tmp_path);
    wyctl_token_file_windows_parent_anchor_clear (&anchor);
    return status;
  }
  g_free (tmp_path);
  wyctl_token_file_windows_parent_anchor_clear (&anchor);
  /* MoveFileExW with WRITE_THROUGH is the strongest directory-entry
   * durability primitive Win32 exposes here; unlike POSIX, a parent
   * directory flush guarantee is not available on all supported filesystems. */
  return WYCTL_TOKEN_FILE_OK;
#else
  g_autofree gchar *parent = g_path_get_dirname (path);
  g_autofree gchar *basename = g_path_get_basename (path);
  gchar *resolved = realpath (parent, NULL);
  if (resolved == NULL)
    return WYCTL_TOKEN_FILE_IO;
  /* Kept to name a leftover temporary: it is the directory dirfd opens. */
  g_autofree gchar *resolved_parent = g_strdup (resolved);
  free (resolved);
  int dirfd = open (resolved_parent,
          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (dirfd < 0)
    return WYCTL_TOKEN_FILE_IO;
  struct stat before;
  if (fstatat (dirfd, basename, &before, AT_SYMLINK_NOFOLLOW) != 0) {
    close (dirfd);
    return WYCTL_TOKEN_FILE_NOT_FOUND;
  }
  if (S_ISLNK (before.st_mode)) {
    close (dirfd);
    return WYCTL_TOKEN_FILE_SYMLINK;
  }
  if (!S_ISREG (before.st_mode) || before.st_uid != geteuid ()
      || (before.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
    close (dirfd);
    return WYCTL_TOKEN_FILE_PERMISSIONS_TOO_BROAD;
  }
  g_autofree gchar *tmp = NULL;
  int fd = -1;
  for (guint attempt = 0; attempt < 32; attempt++) {
    g_free (tmp);
    tmp = g_strdup_printf (".wyctl-token-%08x-%08x", g_random_int (),
            g_random_int ());
    fd = openat (dirfd, tmp,
            O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW | O_NOCTTY,
            0600);
    if (fd >= 0 || errno != EEXIST)
      break;
  }
  if (fd < 0) {
    close (dirfd);
    return WYCTL_TOKEN_FILE_IO;
  }
  gsize written = 0;
  while (written < token_len) {
    ssize_t n = WYCTL_TOKEN_FILE_WRITE (fd, token + written,
            token_len - written);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0) {
      close (fd);
      return wyctl_token_file_replace_discard (dirfd, resolved_parent, tmp,
                 out_leftover);
    }
    written += (gsize) n;
  }
  gboolean file_sync_ok = WYCTL_TOKEN_FILE_FSYNC_FILE (fd) == 0;
  gboolean file_close_ok = WYCTL_TOKEN_FILE_CLOSE_FILE (fd) == 0;
  if (!file_sync_ok || !file_close_ok)
    return wyctl_token_file_replace_discard (dirfd, resolved_parent, tmp,
               out_leftover);
  WYCTL_TOKEN_FILE_BEFORE_IDENTITY_CHECK ();
  /* The target must still be the file validated above, or the rename would
   * replace something else; that and a failed rename both discard the
   * temporary. */
  struct stat current;
  gboolean same = fstatat (dirfd, basename, &current,
          AT_SYMLINK_NOFOLLOW) == 0 && current.st_dev == before.st_dev
      && current.st_ino == before.st_ino;
  if (!same || WYCTL_TOKEN_FILE_RENAMEAT (dirfd, tmp, dirfd, basename) != 0)
    return wyctl_token_file_replace_discard (dirfd, resolved_parent, tmp,
               out_leftover);
  gboolean durable = WYCTL_TOKEN_FILE_FSYNC_DIR (dirfd) == 0;
  close (dirfd);
  return durable ? WYCTL_TOKEN_FILE_OK : WYCTL_TOKEN_FILE_DURABILITY_UNCERTAIN;
#endif
}

WyctlTokenFileStatus
wyctl_token_file_remove_protected (const gchar *path)
{
  if (path == NULL || path[0] == '\0')
    return WYCTL_TOKEN_FILE_MISSING_PATH;
#ifdef G_OS_WIN32
  WyctlTokenFileWindowsParentAnchor anchor = { NULL, NULL };
  if (!wyctl_token_file_windows_parent_anchor_open (path, &anchor))
    return wyctl_token_file_classify_windows_anchor_error (anchor.error,
               WYCTL_TOKEN_FILE_SYMLINK);
  HANDLE current = CreateFileW (anchor.child_path, DELETE | FILE_READ_ATTRIBUTES,
          FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  if (current == INVALID_HANDLE_VALUE ||
      wyctl_token_file_windows_handle_is_reparse (current)) {
    if (current != INVALID_HANDLE_VALUE)
      CloseHandle (current);
    wyctl_token_file_windows_parent_anchor_clear (&anchor);
    return WYCTL_TOKEN_FILE_SYMLINK;
  }
  CloseHandle (current);
  DWORD attrs = GetFileAttributesW (anchor.child_path);
  gboolean cleared_readonly = attrs != INVALID_FILE_ATTRIBUTES
      && (attrs & FILE_ATTRIBUTE_READONLY) != 0;
  if (cleared_readonly)
    (void) SetFileAttributesW (anchor.child_path,
        attrs & ~FILE_ATTRIBUTE_READONLY);
  gboolean removed = DeleteFileW (anchor.child_path);
  if (!removed && cleared_readonly)
    (void) SetFileAttributesW (anchor.child_path, attrs);
  wyctl_token_file_windows_parent_anchor_clear (&anchor);
  return removed ? WYCTL_TOKEN_FILE_OK : WYCTL_TOKEN_FILE_IO;
#else
  g_autofree gchar *parent = g_path_get_dirname (path);
  g_autofree gchar *basename = g_path_get_basename (path);
  gchar *resolved_parent = realpath (parent, NULL);
  if (resolved_parent == NULL)
    return WYCTL_TOKEN_FILE_IO;
  int dirfd = open (resolved_parent,
          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  free (resolved_parent);
  if (dirfd < 0)
    return WYCTL_TOKEN_FILE_IO;
  struct stat st;
  if (fstatat (dirfd, basename, &st, AT_SYMLINK_NOFOLLOW) != 0 ||
      !S_ISREG (st.st_mode) || st.st_uid != geteuid () ||
      (st.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
    close (dirfd);
    return WYCTL_TOKEN_FILE_IO;
  }
  gboolean removed = unlinkat (dirfd, basename, 0) == 0;
  gboolean durable = removed && fsync (dirfd) == 0;
  close (dirfd);
  return !removed ? WYCTL_TOKEN_FILE_IO :
         (durable ? WYCTL_TOKEN_FILE_OK : WYCTL_TOKEN_FILE_DURABILITY_UNCERTAIN);
#endif
}

/* Remove the first file of a pair whose second write failed, if PATH is
 * still that file. On Windows it is read-only by now, which refuses the
 * delete, so once its identity is known the attribute is cleared through
 * the same handle (#1643). If the delete then fails, the attribute is put
 * back: the file is complete, and stays a valid protected token. */
static gboolean
wyctl_token_file_remove_if_same_file (const gchar *path,
    guint64 file_id_a, guint64 file_id_b)
{
#ifdef G_OS_WIN32
  WyctlTokenFileWindowsParentAnchor anchor = { NULL, NULL };
  if (!wyctl_token_file_windows_parent_anchor_open (path, &anchor))
    return FALSE;
  HANDLE handle = CreateFileW (anchor.child_path,
          DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
          FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT,
          NULL);
  if (handle == INVALID_HANDLE_VALUE ||
      wyctl_token_file_windows_handle_is_reparse (handle)) {
    if (handle != INVALID_HANDLE_VALUE)
      CloseHandle (handle);
    wyctl_token_file_windows_parent_anchor_clear (&anchor);
    return FALSE;
  }
  BY_HANDLE_FILE_INFORMATION info;
  gboolean same = GetFileInformationByHandle (handle, &info)
      && info.dwVolumeSerialNumber == (DWORD) file_id_a
      && (((guint64) info.nFileIndexHigh << 32) | info.nFileIndexLow)
      == file_id_b;
  gboolean cleared_readonly = same
      && (info.dwFileAttributes & FILE_ATTRIBUTE_READONLY) != 0
      && wyctl_token_file_windows_set_attributes (handle,
          FILE_ATTRIBUTE_NORMAL);
  FILE_DISPOSITION_INFO disposition = { TRUE };
  gboolean removed = same && WYCTL_TOKEN_FILE_DISPOSE_FILE (handle,
          &disposition);
  if (!removed && cleared_readonly)
    (void) wyctl_token_file_windows_set_attributes (handle,
        info.dwFileAttributes);
  CloseHandle (handle);
  wyctl_token_file_windows_parent_anchor_clear (&anchor);
  return removed;
#else
  g_autofree gchar *parent = g_path_get_dirname (path);
  g_autofree gchar *basename = g_path_get_basename (path);
  gchar *resolved_parent = realpath (parent, NULL);
  if (resolved_parent == NULL)
    return FALSE;
  int dirfd = open (resolved_parent,
          O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  free (resolved_parent);
  if (dirfd < 0)
    return FALSE;
  struct stat st;
  gboolean same = fstatat (dirfd, basename, &st, AT_SYMLINK_NOFOLLOW) == 0
      && S_ISREG (st.st_mode) && st.st_uid == geteuid ()
      && (guint64) st.st_dev == file_id_a && (guint64) st.st_ino == file_id_b;
  gboolean removed = same && unlinkat (dirfd, basename, 0) == 0;
  gboolean durable = removed && fsync (dirfd) == 0;
  close (dirfd);
  return removed && durable;
#endif
}

#if defined (WYL_TEST_WYCTL_TOKEN_FILE_WINDOWS) && defined (G_OS_WIN32)
gboolean
wyctl_token_file_windows_test_remove_if_same_file (const gchar *path,
    guint64 file_id_a, guint64 file_id_b)
{
  return wyctl_token_file_remove_if_same_file (path, file_id_a, file_id_b);
}
#endif

WyctlTokenFileStatus
wyctl_token_file_write_pair_protected (const gchar *refresh_path,
    const gchar *refresh_token, gsize refresh_token_len,
    const gchar *access_path, const gchar *access_token,
    gsize access_token_len, const gchar **failed_path)
{
  if (failed_path != NULL)
    *failed_path = NULL;
  g_autofree gchar *refresh_canonical = refresh_path != NULL
      ? g_canonicalize_filename (refresh_path, NULL) : NULL;
  g_autofree gchar *access_canonical = access_path != NULL
      ? g_canonicalize_filename (access_path, NULL) : NULL;
  if (refresh_path == NULL || access_path == NULL
      || g_strcmp0 (refresh_canonical, access_canonical) == 0)
    return WYCTL_TOKEN_FILE_INVALID_BYTES;
  guint64 file_id_a = 0;
  guint64 file_id_b = 0;
  WyctlTokenFileStatus status = wyctl_token_file_write_protected_identified
        (refresh_path, refresh_token, refresh_token_len, &file_id_a,
          &file_id_b);
  if (status != WYCTL_TOKEN_FILE_OK) {
    if (failed_path != NULL)
      *failed_path = refresh_path;
    return status;
  }
#ifndef G_OS_WIN32
  /* Test only: a concurrent replacement of the refresh file between the
   * two writes. The rollback below must then leave the new file alone. */
  WYCTL_TOKEN_FILE_BEFORE_IDENTITY_CHECK ();
#endif
  status = wyctl_token_file_write_protected
        (access_path, access_token, access_token_len);
  /* When the access write leaves an incomplete file (INCOMPLETE_REMAINS)
   * and the refresh rollback below also fails, DURABILITY_UNCERTAIN wins
   * and masks the access leftover; failed_path still names it. */
  if (status != WYCTL_TOKEN_FILE_OK && failed_path != NULL)
    *failed_path = access_path;
  if (status != WYCTL_TOKEN_FILE_OK
      && !wyctl_token_file_remove_if_same_file (refresh_path,
      file_id_a, file_id_b))
    return WYCTL_TOKEN_FILE_DURABILITY_UNCERTAIN;
  return status;
}

const gchar *
wyctl_token_file_status_message (WyctlTokenFileStatus status)
{
  switch (status) {
    case WYCTL_TOKEN_FILE_OK:
      return NULL;
    case WYCTL_TOKEN_FILE_MISSING_PATH:
      return "wyctl: missing --access-token-file";
    case WYCTL_TOKEN_FILE_NOT_FOUND:
      return "wyctl: access token file not found: %s";
    case WYCTL_TOKEN_FILE_SYMLINK:
      return "wyctl: access token file is a symlink"
             " (refusing to follow): %s";
    case WYCTL_TOKEN_FILE_NOT_REGULAR:
      return "wyctl: access token file is not a regular file: %s";
    case WYCTL_TOKEN_FILE_OWNER_MISMATCH:
      return "wyctl: access token file not owned by current user: %s";
    case WYCTL_TOKEN_FILE_PERMISSIONS_TOO_BROAD:
      return "wyctl: access token file permissions too broad"
             " (require 0600): %s";
    case WYCTL_TOKEN_FILE_IO:
      return "wyctl: unable to read access token file: %s";
    case WYCTL_TOKEN_FILE_EMPTY:
      return "wyctl: empty access token file: %s";
    case WYCTL_TOKEN_FILE_INVALID_BYTES:
      return "wyctl: invalid access token file: %s";
    case WYCTL_TOKEN_FILE_TOO_LARGE:
      return "wyctl: access token file too large: %s";
    case WYCTL_TOKEN_FILE_WINDOWS_NOT_READONLY:
      return "wyctl: access token file not marked read-only: %s";
    case WYCTL_TOKEN_FILE_WINDOWS_ACL_UNAVAILABLE:
      return "wyctl: access token file ACL validation unavailable: %s";
    case WYCTL_TOKEN_FILE_DURABILITY_UNCERTAIN:
      return "wyctl: token update durability uncertain: %s";
    case WYCTL_TOKEN_FILE_ALREADY_EXISTS:
      return "wyctl: token output already exists: %s";
    case WYCTL_TOKEN_FILE_UNSAFE_PARENT:
      return "wyctl: unsafe token output parent: %s";
    case WYCTL_TOKEN_FILE_PERMISSION_DENIED:
      return "wyctl: permission denied for token file: %s";
    case WYCTL_TOKEN_FILE_INCOMPLETE_REMAINS:
      return "wyctl: token output failed and an incomplete file remains: %s";
  }
  return NULL;
}

#ifndef G_OS_WIN32
WyctlTokenFileStatus
wyctl_token_file_classify_stat (const struct stat *st, uid_t euid)
{
  if (st == NULL)
    return WYCTL_TOKEN_FILE_IO;
  if (!S_ISREG (st->st_mode))
    return WYCTL_TOKEN_FILE_NOT_REGULAR;
  if (st->st_uid != euid)
    return WYCTL_TOKEN_FILE_OWNER_MISMATCH;
  if ((st->st_mode & (S_IRWXG | S_IRWXO)) != 0)
    return WYCTL_TOKEN_FILE_PERMISSIONS_TOO_BROAD;
  return WYCTL_TOKEN_FILE_OK;
}
#endif

/* Pure attribute-bit-mask classifier (Windows semantics). Compiled
 * on every platform so the Linux unit-test runner exercises the
 * Windows rejection rules with synthetic inputs. */
WyctlTokenFileStatus
wyctl_token_file_classify_windows_attrs (guint32 attrs)
{
  /* FILE_ATTRIBUTE_REPARSE_POINT — symlink, mountpoint, or any
   * other reparse target. We refuse the same way the POSIX path
   * refuses a terminal symlink. */
  if (attrs & 0x00000400u)
    return WYCTL_TOKEN_FILE_SYMLINK;
  /* FILE_ATTRIBUTE_READONLY missing — the issue requires at least
   * this much hardening on Windows. */
  if ((attrs & 0x00000001u) == 0)
    return WYCTL_TOKEN_FILE_WINDOWS_NOT_READONLY;
  return WYCTL_TOKEN_FILE_OK;
}

WyctlTokenFileStatus
wyctl_token_file_read (const gchar *path, gchar **out_token)
{
  if (out_token == NULL)
    return WYCTL_TOKEN_FILE_IO;
  *out_token = NULL;

  if (path == NULL || path[0] == '\0')
    return WYCTL_TOKEN_FILE_MISSING_PATH;

#ifdef G_OS_WIN32
  /* Convert the operator-supplied UTF-8 path to UTF-16 for the
   * Win32 wide-string API. */
  WyctlTokenFileWindowsParentAnchor anchor = { NULL, NULL };
  if (!wyctl_token_file_windows_parent_anchor_open (path, &anchor))
    return wyctl_token_file_classify_windows_anchor_error (anchor.error,
               WYCTL_TOKEN_FILE_SYMLINK);

  HANDLE h = CreateFileW (anchor.child_path, GENERIC_READ, FILE_SHARE_READ,
          NULL,
          OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
          NULL);
  DWORD err = (h == INVALID_HANDLE_VALUE) ? GetLastError () : 0;
  if (h == INVALID_HANDLE_VALUE) {
    wyctl_token_file_windows_parent_anchor_clear (&anchor);
    return wyctl_token_file_classify_windows_lookup_error
             (WYCTL_TOKEN_FILE_WINDOWS_LOOKUP_READ, err);
  }
  BY_HANDLE_FILE_INFORMATION info;
  if (!GetFileInformationByHandle (h, &info)) {
    CloseHandle (h);
    wyctl_token_file_windows_parent_anchor_clear (&anchor);
    return WYCTL_TOKEN_FILE_IO;
  }
  WyctlTokenFileStatus classify =
      wyctl_token_file_classify_windows_attrs (info.dwFileAttributes);
  if (classify != WYCTL_TOKEN_FILE_OK) {
    CloseHandle (h);
    wyctl_token_file_windows_parent_anchor_clear (&anchor);
    return classify;
  }

  gsize cap = WYCTL_TOKEN_FILE_MAX_BYTES;
  gchar *buf = g_malloc (cap + 1);
  gsize got = 0;
  while (got < cap) {
    DWORD chunk = (DWORD) (cap - got);
    DWORD read_n = 0;
    if (!ReadFile (h, buf + got, chunk, &read_n, NULL)) {
      CloseHandle (h);
      wyctl_token_file_windows_parent_anchor_clear (&anchor);
      wyctl_token_file_free_sensitive (buf, cap + 1);
      return WYCTL_TOKEN_FILE_IO;
    }
    if (read_n == 0)
      break;
    got += (gsize) read_n;
  }
  if (got >= cap) {
    gchar overflow = 0;
    DWORD probe = 0;
    if (ReadFile (h, &overflow, 1, &probe, NULL) && probe > 0) {
      CloseHandle (h);
      wyctl_token_file_windows_parent_anchor_clear (&anchor);
      wyctl_token_file_free_sensitive (buf, cap + 1);
      return WYCTL_TOKEN_FILE_TOO_LARGE;
    }
  }
  CloseHandle (h);
  wyctl_token_file_windows_parent_anchor_clear (&anchor);
  buf[got] = '\0';

  if (got == 0) {
    wyctl_token_file_free_sensitive (buf, cap + 1);
    return WYCTL_TOKEN_FILE_EMPTY;
  }
  if (memchr (buf, '\0', got) != NULL) {
    wyctl_token_file_free_sensitive (buf, cap + 1);
    return WYCTL_TOKEN_FILE_INVALID_BYTES;
  }

  *out_token = buf;
  return WYCTL_TOKEN_FILE_OK;
#else
  int fd = open (path, O_NOFOLLOW | O_CLOEXEC | O_RDONLY | O_NOCTTY);
  if (fd < 0) {
    int saved = errno;
    if (saved == ELOOP)
      return WYCTL_TOKEN_FILE_SYMLINK;
    if (saved == ENOENT || saved == ENOTDIR)
      return WYCTL_TOKEN_FILE_NOT_FOUND;
    return WYCTL_TOKEN_FILE_IO;
  }

  struct stat st;
  if (fstat (fd, &st) != 0) {
    close (fd);
    return WYCTL_TOKEN_FILE_IO;
  }

  WyctlTokenFileStatus classify = wyctl_token_file_classify_stat (&st,
          geteuid ());
  if (classify != WYCTL_TOKEN_FILE_OK) {
    close (fd);
    return classify;
  }

  if (st.st_size > (off_t) WYCTL_TOKEN_FILE_MAX_BYTES) {
    close (fd);
    return WYCTL_TOKEN_FILE_TOO_LARGE;
  }

  /* Read from the same fd we fstatted. No second path-based syscall
   * is allowed past this point — that would reopen the TOCTOU
   * window the open(O_NOFOLLOW) + fstat sequence just closed. */
  gsize cap = WYCTL_TOKEN_FILE_MAX_BYTES;
  gchar *buf = g_malloc (cap + 1);
  gsize got = 0;
  while (got < cap) {
    ssize_t n = read (fd, buf + got, cap - got);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      close (fd);
      wyctl_token_file_free_sensitive (buf, cap + 1);
      return WYCTL_TOKEN_FILE_IO;
    }
    if (n == 0)
      break;
    got += (gsize) n;
  }
  if (got >= cap) {
    /* Probe for additional bytes; if the file grew during read or
     * the initial st.st_size was misleading (e.g. sparse), we still
     * refuse to truncate. */
    gchar overflow = 0;
    ssize_t n = read (fd, &overflow, 1);
    if (n > 0) {
      close (fd);
      wyctl_token_file_free_sensitive (buf, cap + 1);
      return WYCTL_TOKEN_FILE_TOO_LARGE;
    }
  }
  close (fd);
  buf[got] = '\0';

  if (got == 0) {
    wyctl_token_file_free_sensitive (buf, cap + 1);
    return WYCTL_TOKEN_FILE_EMPTY;
  }

  /* Embedded NUL bytes never belong in a bearer token. Surfacing
   * INVALID_BYTES here keeps higher-level normalize logic from
   * mis-classifying the file. */
  if (memchr (buf, '\0', got) != NULL) {
    wyctl_token_file_free_sensitive (buf, cap + 1);
    return WYCTL_TOKEN_FILE_INVALID_BYTES;
  }

  *out_token = buf;
  return WYCTL_TOKEN_FILE_OK;
#endif
}
