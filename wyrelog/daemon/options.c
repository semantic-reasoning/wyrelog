/* SPDX-License-Identifier: GPL-3.0-or-later */
#if defined(__unix__) || defined(__APPLE__)
#define _XOPEN_SOURCE 700
#endif
/* macOS hides Darwin-specific fcntl flags (notably O_NOFOLLOW) when
 * _XOPEN_SOURCE is set strict; _DARWIN_C_SOURCE restores them without
 * loosening the POSIX surface elsewhere. */
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
#endif
#include "daemon/options.h"

#include <errno.h>
#ifdef WYL_HAS_DAEMON_HTTP
#include <libsoup/soup.h>
#include <sodium.h>
#endif
#ifdef G_OS_UNIX
#include <fcntl.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#endif
#include <string.h>

#include "wyl-log-private.h"

/* Conf-file size ceiling (defense-in-depth). The parser tolerates
 * arbitrarily large keyfiles; we cap at 64 KiB so a hostile or
 * accidentally-large conf cannot exhaust memory or hide a tail of
 * malicious content past where an operator would skim. */
#define WYL_DAEMON_CONF_MAX_BYTES (64 * 1024)

#define WYL_DAEMON_DEFAULT_EVENT_QUEUE_LIMIT 1024

typedef enum
{
  WYL_DAEMON_STRING_CONFIG_PATH,
  WYL_DAEMON_STRING_PROFILE_ARG,
  WYL_DAEMON_STRING_TEMPLATE_DIR,
  WYL_DAEMON_STRING_POLICY_STORE_PATH,
  WYL_DAEMON_STRING_POLICY_KEYPROVIDER_PATH,
  WYL_DAEMON_STRING_AUDIT_STORE_PATH,
  WYL_DAEMON_STRING_FACT_ROOT,
  WYL_DAEMON_STRING_FACT_STORE_MODE,
  WYL_DAEMON_STRING_OPERATION_ROOT,
  WYL_DAEMON_STRING_CREDENTIAL_PUBLICATION_ROOT,
  WYL_DAEMON_STRING_EVENT_SPOOL_DIR,
  WYL_DAEMON_STRING_SYSTEM_URL,
  WYL_DAEMON_STRING_LISTEN_PORT_ARG,
  WYL_DAEMON_STRING_EVENT_QUEUE_LIMIT_ARG,
  WYL_DAEMON_STRING_FACT_REPLAY_GLOBAL_CONCURRENCY_ARG,
  WYL_DAEMON_STRING_FACT_REPLAY_TENANT_CONCURRENCY_ARG,
  WYL_DAEMON_STRING_FACT_REPLAY_GLOBAL_QUEUE_LIMIT_ARG,
  WYL_DAEMON_STRING_FACT_REPLAY_TENANT_QUEUE_LIMIT_ARG,
  WYL_DAEMON_STRING_FACT_REPLAY_ROW_LIMIT_ARG,
  WYL_DAEMON_STRING_FACT_REPLAY_TIME_LIMIT_MS_ARG,
  WYL_DAEMON_STRING_REMOTE_HUMAN_MODE,
  WYL_DAEMON_STRING_REMOTE_HUMAN_LISTEN,
  WYL_DAEMON_STRING_REMOTE_DATA_LISTEN,
  WYL_DAEMON_STRING_REMOTE_DATA_TLS,
  WYL_DAEMON_STRING_REMOTE_DATA_CLIENT_CA,
  WYL_DAEMON_STRING_REMOTE_DATA_TRUSTED_PROXIES,
  WYL_DAEMON_STRING_REMOTE_HUMAN_CERT,
  WYL_DAEMON_STRING_REMOTE_HUMAN_KEY,
  WYL_DAEMON_STRING_REMOTE_HUMAN_PROXY_CA,
  WYL_DAEMON_STRING_REMOTE_HUMAN_PROXY_CERT,
  WYL_DAEMON_STRING_BOOTSTRAP_ADMIN_SUBJECT,
} WylDaemonStringField;

#define WYL_DAEMON_STRING_BIT(field) (G_GUINT64_CONSTANT (1) << (field))

static const gchar *
options_get_string (const WylDaemonOptions *opts, WylDaemonStringField field)
{
  switch (field) {
    case WYL_DAEMON_STRING_CONFIG_PATH:
      return opts->config_path;
    case WYL_DAEMON_STRING_PROFILE_ARG:
      return opts->profile_arg;
    case WYL_DAEMON_STRING_TEMPLATE_DIR:
      return opts->template_dir;
    case WYL_DAEMON_STRING_POLICY_STORE_PATH:
      return opts->policy_store_path;
    case WYL_DAEMON_STRING_POLICY_KEYPROVIDER_PATH:
      return opts->policy_keyprovider_path;
    case WYL_DAEMON_STRING_AUDIT_STORE_PATH:
      return opts->audit_store_path;
    case WYL_DAEMON_STRING_FACT_ROOT:
      return opts->fact_root;
    case WYL_DAEMON_STRING_FACT_STORE_MODE:
      return opts->fact_store_mode;
    case WYL_DAEMON_STRING_OPERATION_ROOT:
      return opts->operation_root;
    case WYL_DAEMON_STRING_CREDENTIAL_PUBLICATION_ROOT:
      return opts->credential_publication_root;
    case WYL_DAEMON_STRING_EVENT_SPOOL_DIR:
      return opts->event_spool_dir;
    case WYL_DAEMON_STRING_SYSTEM_URL:
      return opts->system_url;
    case WYL_DAEMON_STRING_LISTEN_PORT_ARG:
      return opts->listen_port_arg;
    case WYL_DAEMON_STRING_EVENT_QUEUE_LIMIT_ARG:
      return opts->event_queue_limit_arg;
    case WYL_DAEMON_STRING_FACT_REPLAY_GLOBAL_CONCURRENCY_ARG:
      return opts->fact_replay_global_concurrency_arg;
    case WYL_DAEMON_STRING_FACT_REPLAY_TENANT_CONCURRENCY_ARG:
      return opts->fact_replay_tenant_concurrency_arg;
    case WYL_DAEMON_STRING_FACT_REPLAY_GLOBAL_QUEUE_LIMIT_ARG:
      return opts->fact_replay_global_queue_limit_arg;
    case WYL_DAEMON_STRING_FACT_REPLAY_TENANT_QUEUE_LIMIT_ARG:
      return opts->fact_replay_tenant_queue_limit_arg;
    case WYL_DAEMON_STRING_FACT_REPLAY_ROW_LIMIT_ARG:
      return opts->fact_replay_row_limit_arg;
    case WYL_DAEMON_STRING_FACT_REPLAY_TIME_LIMIT_MS_ARG:
      return opts->fact_replay_time_limit_ms_arg;
    case WYL_DAEMON_STRING_REMOTE_HUMAN_MODE:
      return opts->remote_human_mode;
    case WYL_DAEMON_STRING_REMOTE_HUMAN_LISTEN:
      return opts->remote_human_listen;
    case WYL_DAEMON_STRING_REMOTE_DATA_LISTEN:
      return opts->remote_data_listen;
    case WYL_DAEMON_STRING_REMOTE_DATA_TLS:
      return opts->remote_data_tls;
    case WYL_DAEMON_STRING_REMOTE_DATA_CLIENT_CA:
      return opts->remote_data_client_ca;
    case WYL_DAEMON_STRING_REMOTE_DATA_TRUSTED_PROXIES:
      return opts->remote_data_trusted_proxies;
    case WYL_DAEMON_STRING_REMOTE_HUMAN_CERT:
      return opts->remote_human_cert;
    case WYL_DAEMON_STRING_REMOTE_HUMAN_KEY:
      return opts->remote_human_key;
    case WYL_DAEMON_STRING_REMOTE_HUMAN_PROXY_CA:
      return opts->remote_human_proxy_ca;
    case WYL_DAEMON_STRING_REMOTE_HUMAN_PROXY_CERT:
      return opts->remote_human_proxy_cert;
    case WYL_DAEMON_STRING_BOOTSTRAP_ADMIN_SUBJECT:
      return opts->bootstrap_admin_subject;
  }
  g_assert_not_reached ();
}

static void
options_set_string (WylDaemonOptions *opts, WylDaemonStringField field,
    gchar *value)
{
  switch (field) {
    case WYL_DAEMON_STRING_CONFIG_PATH:
      opts->config_path = value;
      return;
    case WYL_DAEMON_STRING_PROFILE_ARG:
      opts->profile_arg = value;
      return;
    case WYL_DAEMON_STRING_TEMPLATE_DIR:
      opts->template_dir = value;
      return;
    case WYL_DAEMON_STRING_POLICY_STORE_PATH:
      opts->policy_store_path = value;
      return;
    case WYL_DAEMON_STRING_POLICY_KEYPROVIDER_PATH:
      opts->policy_keyprovider_path = value;
      return;
    case WYL_DAEMON_STRING_AUDIT_STORE_PATH:
      opts->audit_store_path = value;
      return;
    case WYL_DAEMON_STRING_FACT_ROOT:
      opts->fact_root = value;
      return;
    case WYL_DAEMON_STRING_FACT_STORE_MODE:
      opts->fact_store_mode = value;
      return;
    case WYL_DAEMON_STRING_OPERATION_ROOT:
      opts->operation_root = value;
      return;
    case WYL_DAEMON_STRING_CREDENTIAL_PUBLICATION_ROOT:
      opts->credential_publication_root = value;
      return;
    case WYL_DAEMON_STRING_EVENT_SPOOL_DIR:
      opts->event_spool_dir = value;
      return;
    case WYL_DAEMON_STRING_SYSTEM_URL:
      opts->system_url = value;
      return;
    case WYL_DAEMON_STRING_LISTEN_PORT_ARG:
      opts->listen_port_arg = value;
      return;
    case WYL_DAEMON_STRING_EVENT_QUEUE_LIMIT_ARG:
      opts->event_queue_limit_arg = value;
      return;
    case WYL_DAEMON_STRING_FACT_REPLAY_GLOBAL_CONCURRENCY_ARG:
      opts->fact_replay_global_concurrency_arg = value;
      return;
    case WYL_DAEMON_STRING_FACT_REPLAY_TENANT_CONCURRENCY_ARG:
      opts->fact_replay_tenant_concurrency_arg = value;
      return;
    case WYL_DAEMON_STRING_FACT_REPLAY_GLOBAL_QUEUE_LIMIT_ARG:
      opts->fact_replay_global_queue_limit_arg = value;
      return;
    case WYL_DAEMON_STRING_FACT_REPLAY_TENANT_QUEUE_LIMIT_ARG:
      opts->fact_replay_tenant_queue_limit_arg = value;
      return;
    case WYL_DAEMON_STRING_FACT_REPLAY_ROW_LIMIT_ARG:
      opts->fact_replay_row_limit_arg = value;
      return;
    case WYL_DAEMON_STRING_FACT_REPLAY_TIME_LIMIT_MS_ARG:
      opts->fact_replay_time_limit_ms_arg = value;
      return;
    case WYL_DAEMON_STRING_REMOTE_HUMAN_MODE:
      opts->remote_human_mode = value;
      return;
    case WYL_DAEMON_STRING_REMOTE_HUMAN_LISTEN:
      opts->remote_human_listen = value;
      return;
    case WYL_DAEMON_STRING_REMOTE_DATA_LISTEN:
      opts->remote_data_listen = value;
      return;
    case WYL_DAEMON_STRING_REMOTE_DATA_TLS:
      opts->remote_data_tls = value;
      return;
    case WYL_DAEMON_STRING_REMOTE_DATA_CLIENT_CA:
      opts->remote_data_client_ca = value;
      return;
    case WYL_DAEMON_STRING_REMOTE_DATA_TRUSTED_PROXIES:
      opts->remote_data_trusted_proxies = value;
      return;
    case WYL_DAEMON_STRING_REMOTE_HUMAN_CERT:
      opts->remote_human_cert = value;
      return;
    case WYL_DAEMON_STRING_REMOTE_HUMAN_KEY:
      opts->remote_human_key = value;
      return;
    case WYL_DAEMON_STRING_REMOTE_HUMAN_PROXY_CA:
      opts->remote_human_proxy_ca = value;
      return;
    case WYL_DAEMON_STRING_REMOTE_HUMAN_PROXY_CERT:
      opts->remote_human_proxy_cert = value;
      return;
    case WYL_DAEMON_STRING_BOOTSTRAP_ADMIN_SUBJECT:
      opts->bootstrap_admin_subject = value;
      return;
  }
  g_assert_not_reached ();
}

static void
options_replace_owned_string (WylDaemonOptions *opts,
    WylDaemonStringField field, const gchar *value)
{
  gchar *replacement = g_strdup (value);
  guint64 bit = WYL_DAEMON_STRING_BIT (field);
  if ((opts->_owned_string_mask & bit) != 0)
    g_free ((gpointer) options_get_string (opts, field));
  options_set_string (opts, field, replacement);
  opts->_owned_string_mask |= bit;
}

void
wyl_daemon_options_init (WylDaemonOptions *opts)
{
  g_return_if_fail (opts != NULL);

  *opts = (WylDaemonOptions) {
    .listen_port = -1,
  };
}

void
wyl_daemon_options_clear (WylDaemonOptions *opts)
{
  if (opts == NULL)
    return;

  for (guint field = WYL_DAEMON_STRING_CONFIG_PATH;
      field <= WYL_DAEMON_STRING_BOOTSTRAP_ADMIN_SUBJECT; field++) {
    guint64 bit = WYL_DAEMON_STRING_BIT (field);
    if ((opts->_owned_string_mask & bit) != 0)
      g_free ((gpointer) options_get_string (opts, field));
  }
  g_clear_object (&opts->remote_human_address);
  g_clear_pointer (&opts->remote_data_proxy_addresses, g_hash_table_unref);
  g_clear_object (&opts->remote_data_address);
  g_clear_object (&opts->remote_human_tls);
  g_clear_object (&opts->remote_human_tls_database);
  g_clear_object (&opts->remote_human_proxy_identity);
  wyl_daemon_options_init (opts);
}

const gchar *
wyl_daemon_profile_name (WylDaemonProfile profile)
{
  switch (profile) {
    case WYL_DAEMON_PROFILE_SYSTEM:
      return "system";
    case WYL_DAEMON_PROFILE_SERVICE:
      return "service";
  }
  return "unknown";
}

static gboolean
parse_profile (const gchar *value, WylDaemonProfile *out_profile)
{
  if (value == NULL || value[0] == '\0' || out_profile == NULL)
    return FALSE;
  if (g_strcmp0 (value, "system") == 0) {
    *out_profile = WYL_DAEMON_PROFILE_SYSTEM;
    return TRUE;
  }
  if (g_strcmp0 (value, "service") == 0) {
    *out_profile = WYL_DAEMON_PROFILE_SERVICE;
    return TRUE;
  }
  return FALSE;
}

static gboolean
parse_uint_arg (const gchar *value, guint min_value, guint max_value,
    guint *out_value)
{
  if (out_value == NULL)
    return FALSE;
  if (value == NULL || value[0] == '\0')
    return FALSE;

  errno = 0;
  gchar *end = NULL;
  guint64 parsed = g_ascii_strtoull (value, &end, 10);
  if (errno != 0 || end == value || *end != '\0' || parsed < min_value ||
      parsed > max_value)
    return FALSE;

  *out_value = (guint) parsed;
  return TRUE;
}

static gboolean
parse_uint64_arg (const gchar *value, guint64 min_value, guint64 max_value,
    guint64 *out_value)
{
  if (out_value == NULL || value == NULL || value[0] == '\0'
      || value[0] == '-')
    return FALSE;
  errno = 0;
  gchar *end = NULL;
  guint64 parsed = g_ascii_strtoull (value, &end, 10);
  if (errno != 0 || end == value || *end != '\0' || parsed < min_value
      || parsed > max_value)
    return FALSE;
  *out_value = parsed;
  return TRUE;
}

static gchar *
path_resolve_existing_prefix (const gchar *path)
{
  g_autofree gchar *canon_path = g_canonicalize_filename (path, NULL);
#ifdef G_OS_UNIX
  g_autofree gchar *probe = g_strdup (canon_path);
  g_autoptr (GString) suffix = g_string_new (NULL);

  while (TRUE) {
    gchar *resolved = realpath (probe, NULL);
    if (resolved != NULL) {
      if (suffix->len == 0)
        return resolved;

      g_autofree gchar *resolved_owner = resolved;
      return g_build_filename (resolved_owner, suffix->str, NULL);
    }

    if (g_strcmp0 (probe, G_DIR_SEPARATOR_S) == 0)
      return g_strdup (canon_path);

    g_autofree gchar *basename = g_path_get_basename (probe);
    g_autofree gchar *dirname = g_path_get_dirname (probe);
    if (suffix->len == 0) {
      g_string_assign (suffix, basename);
    } else {
      g_string_prepend_c (suffix, G_DIR_SEPARATOR);
      g_string_prepend (suffix, basename);
    }
    g_free (probe);
    probe = g_steal_pointer (&dirname);
  }
#else
  return g_steal_pointer (&canon_path);
#endif
}

static gboolean
path_equal_or_contains (const gchar *root, const gchar *path)
{
  if (root == NULL || root[0] == '\0' || path == NULL || path[0] == '\0')
    return FALSE;

  g_autofree gchar *canon_root = path_resolve_existing_prefix (root);
  g_autofree gchar *canon_path = path_resolve_existing_prefix (path);
  if (g_strcmp0 (canon_root, canon_path) == 0)
    return TRUE;

  g_autofree gchar *root_prefix =
      g_strconcat (canon_root, G_DIR_SEPARATOR_S, NULL);
  return g_str_has_prefix (canon_path, root_prefix);
}

static void
keyfile_take_string (WylDaemonOptions *opts, GKeyFile *key_file,
    const gchar *key, WylDaemonStringField field)
{
  if (options_get_string (opts, field) != NULL)
    return;
  g_autoptr (GError) error = NULL;
  g_autofree gchar *value =
      g_key_file_get_string (key_file, "daemon", key, &error);
  if (value == NULL || value[0] == '\0') {
    return;
  }
  options_replace_owned_string (opts, field, value);
}

static void
load_config_defaults (WylDaemonOptions *opts, GKeyFile *key_file)
{
  keyfile_take_string (opts, key_file, "profile",
      WYL_DAEMON_STRING_PROFILE_ARG);
  keyfile_take_string (opts, key_file, "template_dir",
      WYL_DAEMON_STRING_TEMPLATE_DIR);
  keyfile_take_string (opts, key_file, "policy_db",
      WYL_DAEMON_STRING_POLICY_STORE_PATH);
  keyfile_take_string (opts, key_file, "policy_keyprovider",
      WYL_DAEMON_STRING_POLICY_KEYPROVIDER_PATH);
  keyfile_take_string (opts, key_file, "audit_db",
      WYL_DAEMON_STRING_AUDIT_STORE_PATH);
  keyfile_take_string (opts, key_file, "fact_root",
      WYL_DAEMON_STRING_FACT_ROOT);
  keyfile_take_string (opts, key_file, "fact_store_mode",
      WYL_DAEMON_STRING_FACT_STORE_MODE);
  keyfile_take_string (opts, key_file, "operation_root",
      WYL_DAEMON_STRING_OPERATION_ROOT);
  keyfile_take_string (opts, key_file, "credential_publication_root",
      WYL_DAEMON_STRING_CREDENTIAL_PUBLICATION_ROOT);
  keyfile_take_string (opts, key_file, "event_spool_dir",
      WYL_DAEMON_STRING_EVENT_SPOOL_DIR);
  keyfile_take_string (opts, key_file, "system_url",
      WYL_DAEMON_STRING_SYSTEM_URL);
  keyfile_take_string (opts, key_file, "listen_port",
      WYL_DAEMON_STRING_LISTEN_PORT_ARG);
  keyfile_take_string (opts, key_file, "event_queue_limit",
      WYL_DAEMON_STRING_EVENT_QUEUE_LIMIT_ARG);
  keyfile_take_string (opts, key_file, "fact_replay_global_concurrency",
      WYL_DAEMON_STRING_FACT_REPLAY_GLOBAL_CONCURRENCY_ARG);
  keyfile_take_string (opts, key_file, "fact_replay_tenant_concurrency",
      WYL_DAEMON_STRING_FACT_REPLAY_TENANT_CONCURRENCY_ARG);
  keyfile_take_string (opts, key_file, "fact_replay_global_queue_limit",
      WYL_DAEMON_STRING_FACT_REPLAY_GLOBAL_QUEUE_LIMIT_ARG);
  keyfile_take_string (opts, key_file, "fact_replay_tenant_queue_limit",
      WYL_DAEMON_STRING_FACT_REPLAY_TENANT_QUEUE_LIMIT_ARG);
  keyfile_take_string (opts, key_file, "fact_replay_row_limit",
      WYL_DAEMON_STRING_FACT_REPLAY_ROW_LIMIT_ARG);
  keyfile_take_string (opts, key_file, "fact_replay_time_limit_ms",
      WYL_DAEMON_STRING_FACT_REPLAY_TIME_LIMIT_MS_ARG);
  keyfile_take_string (opts, key_file, "remote_human_mode",
      WYL_DAEMON_STRING_REMOTE_HUMAN_MODE);
  keyfile_take_string (opts, key_file, "remote_human_listen",
      WYL_DAEMON_STRING_REMOTE_HUMAN_LISTEN);
  keyfile_take_string (opts, key_file, "remote_data_listen",
      WYL_DAEMON_STRING_REMOTE_DATA_LISTEN);
  keyfile_take_string (opts, key_file, "remote_data_tls",
      WYL_DAEMON_STRING_REMOTE_DATA_TLS);
  keyfile_take_string (opts, key_file, "remote_data_client_ca",
      WYL_DAEMON_STRING_REMOTE_DATA_CLIENT_CA);
  keyfile_take_string (opts, key_file, "remote_data_trusted_proxies",
      WYL_DAEMON_STRING_REMOTE_DATA_TRUSTED_PROXIES);
  keyfile_take_string (opts, key_file, "remote_human_cert",
      WYL_DAEMON_STRING_REMOTE_HUMAN_CERT);
  keyfile_take_string (opts, key_file, "remote_human_key",
      WYL_DAEMON_STRING_REMOTE_HUMAN_KEY);
  keyfile_take_string (opts, key_file, "remote_human_proxy_ca",
      WYL_DAEMON_STRING_REMOTE_HUMAN_PROXY_CA);
  keyfile_take_string (opts, key_file, "remote_human_proxy_cert",
      WYL_DAEMON_STRING_REMOTE_HUMAN_PROXY_CERT);
  keyfile_take_string (opts, key_file, "bootstrap_admin_subject",
      WYL_DAEMON_STRING_BOOTSTRAP_ADMIN_SUBJECT);

  if (!opts->production_mode && g_key_file_has_key (key_file, "daemon",
      "production", NULL)) {
    g_autoptr (GError) error = NULL;
    opts->production_mode =
        g_key_file_get_boolean (key_file, "daemon", "production", &error);
  }

  if (!opts->bootstrap_admin_allow_skip_mfa &&
      g_key_file_has_key (key_file, "daemon",
      "bootstrap_admin_allow_skip_mfa", NULL)) {
    g_autoptr (GError) error = NULL;
    opts->bootstrap_admin_allow_skip_mfa =
        g_key_file_get_boolean (key_file, "daemon",
            "bootstrap_admin_allow_skip_mfa", &error);
  }
}

/* conf_file_open_safely -- TOCTOU-safe conf-file loader.
 *
 * Why this exists:
 *   The conf file ships secrets-adjacent settings (bootstrap_admin_*,
 *   policy_keyprovider, paths to the policy authority store). Reading
 *   it with g_key_file_load_from_file leaves three windows open:
 *
 *     1. The path may resolve to a symlink the operator did not write.
 *        O_NOFOLLOW closes that window at open(2) time -- ELOOP fires
 *        before any byte is read.
 *     2. The path may be group/world writable, letting a same-uid
 *        attacker rewrite it between checks. fstat()ing the fd we
 *        already hold removes the time-of-check/time-of-use gap;
 *        whatever inode we examined is the inode we read from.
 *     3. The file may be enormous or non-regular (FIFO, char device).
 *        The size cap and S_ISREG check both defuse that.
 *
 * Behavior matrix (locked):
 *   production + unsafe  -> return FALSE with greppable error token
 *                           "wyrelogd: conf: refusing <path>: <reason>".
 *   production + safe    -> return TRUE, *out_data populated.
 *   non-prod  + unsafe   -> WYL_LOG_WARN with "wyrelogd: conf:" prefix
 *                           (no "refusing"), continue and return TRUE
 *                           with the file content. Hard failures
 *                           (ELOOP, non-regular, size cap, I/O error)
 *                           always return FALSE regardless of mode.
 *   non-prod  + safe     -> return TRUE silently.
 *
 * Non-UNIX (Windows) skips the stat-based perm check but still routes
 * through g_file_get_contents so the caller observes the same
 * (data, len) shape. Size cap is enforced on both platforms after the
 * content is in hand.
 *
 * Linkage note: declared with WYL_OPTIONS_TEST_INTERNAL so that the
 * unit-test binary (tests/test-daemon-options.c) can call this gate
 * directly. Production builds keep it file-local (static); the test
 * build defines WYL_OPTIONS_TEST_INTERNAL to elide the static keyword
 * so the symbol becomes externally linkable. There is no other
 * supported caller. */
#ifndef WYL_OPTIONS_TEST_INTERNAL
#define WYL_OPTIONS_TEST_INTERNAL static
#endif

WYL_OPTIONS_TEST_INTERNAL gboolean
conf_file_open_safely (const gchar *path, gboolean production,
    gchar **out_data, gsize *out_len, GError **error)
{
  g_return_val_if_fail (path != NULL, FALSE);
  g_return_val_if_fail (out_data != NULL, FALSE);
  g_return_val_if_fail (out_len != NULL, FALSE);

  *out_data = NULL;
  *out_len = 0;

#ifdef G_OS_UNIX
  int fd = open (path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) {
    int saved = errno;
    if (saved == ELOOP) {
      g_set_error (error, G_FILE_ERROR, G_FILE_ERROR_FAILED,
          "wyrelogd: conf: refusing %s: symlink not permitted", path);
    } else {
      g_set_error (error, G_FILE_ERROR, g_file_error_from_errno (saved),
          "wyrelogd: conf: refusing %s: open failed: %s",
          path, g_strerror (saved));
    }
    return FALSE;
  }

  struct stat st = { 0 };
  if (fstat (fd, &st) != 0) {
    int saved = errno;
    close (fd);
    g_set_error (error, G_FILE_ERROR, g_file_error_from_errno (saved),
        "wyrelogd: conf: refusing %s: fstat failed: %s",
        path, g_strerror (saved));
    return FALSE;
  }

  if (!S_ISREG (st.st_mode)) {
    close (fd);
    g_set_error (error, G_FILE_ERROR, G_FILE_ERROR_FAILED,
        "wyrelogd: conf: refusing %s: not a regular file", path);
    return FALSE;
  }

  if (st.st_size < 0 || (guint64) st.st_size > WYL_DAEMON_CONF_MAX_BYTES) {
    close (fd);
    g_set_error (error, G_FILE_ERROR, G_FILE_ERROR_FAILED,
        "wyrelogd: conf: refusing %s: size %" G_GINT64_FORMAT
        " exceeds %d-byte cap",
        path, (gint64) st.st_size, WYL_DAEMON_CONF_MAX_BYTES);
    return FALSE;
  }

  gboolean group_or_world_writable = (st.st_mode & (S_IWGRP | S_IWOTH)) != 0;
  if (group_or_world_writable) {
    if (production) {
      close (fd);
      g_set_error (error, G_FILE_ERROR, G_FILE_ERROR_FAILED,
          "wyrelogd: conf: refusing %s: mode 0%o is group/world writable",
          path, (unsigned int) (st.st_mode & 07777));
      return FALSE;
    }
    /* Non-production: emit a WARN but keep going so dev workflows are
     * not broken. The prefix omits "refusing" so a greppable
     * differentiator survives. */
    WYL_LOG_WARN (WYL_LOG_SECTION_BOOT,
        "wyrelogd: conf: %s mode 0%o is group/world writable; "
        "tighten to 0640 before enabling --production",
        path, (unsigned int) (st.st_mode & 07777));
  }

  g_autofree gchar *buf = g_malloc0 ((gsize) st.st_size + 1);
  gsize total = 0;
  while (total < (gsize) st.st_size) {
    ssize_t n = read (fd, buf + total, (gsize) st.st_size - total);
    if (n < 0) {
      if (errno == EINTR)
        continue;
      int saved = errno;
      close (fd);
      g_set_error (error, G_FILE_ERROR, g_file_error_from_errno (saved),
          "wyrelogd: conf: refusing %s: read failed: %s",
          path, g_strerror (saved));
      return FALSE;
    }
    if (n == 0)
      break;
    total += (gsize) n;
  }
  close (fd);

  *out_data = g_steal_pointer (&buf);
  *out_len = total;
  return TRUE;
#else
  /* Windows: no fstat-based mode check; we still cap the payload size
   * and rely on filesystem ACLs to gate write access. The error-string
   * shape stays identical so callers can pattern-match on the same
   * "wyrelogd: conf:" prefix. */
  (void) production;
  g_autofree gchar *data = NULL;
  gsize len = 0;
  GError *load_error = NULL;
  if (!g_file_get_contents (path, &data, &len, &load_error)) {
    g_propagate_prefixed_error (error, load_error,
        "wyrelogd: conf: refusing %s: ", path);
    return FALSE;
  }
  if (len > WYL_DAEMON_CONF_MAX_BYTES) {
    g_set_error (error, G_FILE_ERROR, G_FILE_ERROR_FAILED,
        "wyrelogd: conf: refusing %s: size %" G_GSIZE_FORMAT
        " exceeds %d-byte cap", path, len, WYL_DAEMON_CONF_MAX_BYTES);
    return FALSE;
  }
  *out_data = g_steal_pointer (&data);
  *out_len = len;
  return TRUE;
#endif
}

static const gchar *
default_policy_path (WylDaemonProfile profile)
{
  return profile == WYL_DAEMON_PROFILE_SERVICE ?
         "/var/lib/wyrelog/service/policy.sqlite" :
         "/var/lib/wyrelog/system/policy.sqlite";
}

static const gchar *
default_keyprovider_path (WylDaemonProfile profile)
{
  return profile == WYL_DAEMON_PROFILE_SERVICE ?
         "systemd-creds:wyrelog-service-policy-key" :
         "systemd-creds:wyrelog-system-policy-key";
}

static const gchar *
default_audit_path (WylDaemonProfile profile)
{
  return profile == WYL_DAEMON_PROFILE_SERVICE ?
         "/var/log/wyrelog/service/audit.duckdb" :
         "/var/log/wyrelog/system/audit.duckdb";
}

#ifdef WYL_HAS_FACT_STORE
static const gchar *
default_fact_root (WylDaemonProfile profile)
{
  return profile == WYL_DAEMON_PROFILE_SERVICE ?
         "/var/lib/wyrelog/service/facts" : "/var/lib/wyrelog/system/facts";
}
#endif

static gboolean
require_paths_disjoint (const gchar *label_a, const gchar *a,
    const gchar *label_b, const gchar *b, GError **error)
{
  if (a == NULL || a[0] == '\0' || b == NULL || b[0] == '\0')
    return TRUE;
  if (path_equal_or_contains (a, b) || path_equal_or_contains (b, a)) {
    g_set_error (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
        "%s must be distinct from %s", label_a, label_b);
    return FALSE;
  }
  return TRUE;
}

static const gchar *
default_spool_dir (WylDaemonProfile profile)
{
  return profile == WYL_DAEMON_PROFILE_SERVICE ?
         "/var/lib/wyrelog/service/event-spool" : NULL;
}

static gboolean
parse_string_option (const gchar *option_name, const gchar *value,
    gpointer user_data, GError **error)
{
  static const struct
  {
    const gchar *name;
    WylDaemonStringField field;
  } option_fields[] = {
    {"--config", WYL_DAEMON_STRING_CONFIG_PATH},
    {"--profile", WYL_DAEMON_STRING_PROFILE_ARG},
    {"--template-dir", WYL_DAEMON_STRING_TEMPLATE_DIR},
    {"--policy-db", WYL_DAEMON_STRING_POLICY_STORE_PATH},
    {"--policy-keyprovider", WYL_DAEMON_STRING_POLICY_KEYPROVIDER_PATH},
    {"--audit-db", WYL_DAEMON_STRING_AUDIT_STORE_PATH},
    {"--fact-root", WYL_DAEMON_STRING_FACT_ROOT},
    {"--fact-store-mode", WYL_DAEMON_STRING_FACT_STORE_MODE},
    {"--operation-root", WYL_DAEMON_STRING_OPERATION_ROOT},
    {"--credential-publication-root",
     WYL_DAEMON_STRING_CREDENTIAL_PUBLICATION_ROOT},
    {"--system-url", WYL_DAEMON_STRING_SYSTEM_URL},
    {"--event-spool-dir", WYL_DAEMON_STRING_EVENT_SPOOL_DIR},
    {"--event-queue-limit", WYL_DAEMON_STRING_EVENT_QUEUE_LIMIT_ARG},
    {"--fact-replay-global-concurrency",
     WYL_DAEMON_STRING_FACT_REPLAY_GLOBAL_CONCURRENCY_ARG},
    {"--fact-replay-tenant-concurrency",
     WYL_DAEMON_STRING_FACT_REPLAY_TENANT_CONCURRENCY_ARG},
    {"--fact-replay-global-queue-limit",
     WYL_DAEMON_STRING_FACT_REPLAY_GLOBAL_QUEUE_LIMIT_ARG},
    {"--fact-replay-tenant-queue-limit",
     WYL_DAEMON_STRING_FACT_REPLAY_TENANT_QUEUE_LIMIT_ARG},
    {"--fact-replay-row-limit",
     WYL_DAEMON_STRING_FACT_REPLAY_ROW_LIMIT_ARG},
    {"--fact-replay-time-limit-ms",
     WYL_DAEMON_STRING_FACT_REPLAY_TIME_LIMIT_MS_ARG},
    {"--listen-port", WYL_DAEMON_STRING_LISTEN_PORT_ARG},
    {"--remote-human-mode", WYL_DAEMON_STRING_REMOTE_HUMAN_MODE},
    {"--remote-human-listen", WYL_DAEMON_STRING_REMOTE_HUMAN_LISTEN},
    {"--remote-data-listen", WYL_DAEMON_STRING_REMOTE_DATA_LISTEN},
    {"--remote-data-tls", WYL_DAEMON_STRING_REMOTE_DATA_TLS},
    {"--remote-data-client-ca", WYL_DAEMON_STRING_REMOTE_DATA_CLIENT_CA},
    {"--remote-data-trusted-proxies", WYL_DAEMON_STRING_REMOTE_DATA_TRUSTED_PROXIES},
    {"--remote-human-cert", WYL_DAEMON_STRING_REMOTE_HUMAN_CERT},
    {"--remote-human-key", WYL_DAEMON_STRING_REMOTE_HUMAN_KEY},
    {"--remote-human-proxy-ca", WYL_DAEMON_STRING_REMOTE_HUMAN_PROXY_CA},
    {"--remote-human-proxy-cert", WYL_DAEMON_STRING_REMOTE_HUMAN_PROXY_CERT},
    {"--bootstrap-admin-subject",
     WYL_DAEMON_STRING_BOOTSTRAP_ADMIN_SUBJECT},
  };

  (void) error;
  for (gsize i = 0; i < G_N_ELEMENTS (option_fields); i++) {
    if (g_str_equal (option_name, option_fields[i].name)) {
      options_replace_owned_string (user_data, option_fields[i].field, value);
      return TRUE;
    }
  }
  g_assert_not_reached ();
}

gboolean
wyl_daemon_parse_options (gint *argc, gchar ***argv, WylDaemonOptions *opts,
    GError **error)
{
  GOptionEntry entries[] = {
    {"config", 0, 0, G_OPTION_ARG_CALLBACK, parse_string_option,
     "Daemon config file", "PATH"},
    {"profile", 0, 0, G_OPTION_ARG_CALLBACK, parse_string_option,
     "Daemon profile: system or service", "PROFILE"},
    {"template-dir", 0, 0, G_OPTION_ARG_CALLBACK, parse_string_option,
     "Access policy template directory", "DIR"},
    {"policy-db", 0, 0, G_OPTION_ARG_CALLBACK, parse_string_option,
     "Policy authority database path", "PATH"},
    {"policy-keyprovider", 0, 0, G_OPTION_ARG_CALLBACK, parse_string_option,
     "Policy KeyProvider spec: systemd-creds:NAME or file:PATH", "SPEC"},
    {"audit-db", 0, 0, G_OPTION_ARG_CALLBACK, parse_string_option,
     "Runtime audit sink database path", "PATH"},
    {"fact-root", 0, 0, G_OPTION_ARG_CALLBACK, parse_string_option,
     "Datalog fact store root directory", "DIR"},
    {"fact-store-mode", 0, 0, G_OPTION_ARG_CALLBACK, parse_string_option,
     "Datalog fact store layout mode: per-tenant-graph", "MODE"},
    {"operation-root", 0, 0, G_OPTION_ARG_CALLBACK, parse_string_option,
     "Service-credential operation journal root directory", "DIR"},
    {"credential-publication-root", 0, 0, G_OPTION_ARG_CALLBACK,
     parse_string_option,
     "Owner-only credential publication root directory", "DIR"},
    {"system-url", 0, 0, G_OPTION_ARG_CALLBACK, parse_string_option,
     "System-profile daemon URL for service-profile event forwarding",
     "URL"},
    {"event-spool-dir", 0, 0, G_OPTION_ARG_CALLBACK, parse_string_option,
     "Service-profile disk spool directory", "DIR"},
    {"event-queue-limit", 0, 0, G_OPTION_ARG_CALLBACK, parse_string_option,
     "Maximum pending service-profile spool files", "N"},
    {"fact-replay-global-concurrency", 0, 0, G_OPTION_ARG_CALLBACK,
     parse_string_option, "Maximum concurrent graph replays", "N"},
    {"fact-replay-tenant-concurrency", 0, 0, G_OPTION_ARG_CALLBACK,
     parse_string_option, "Maximum concurrent graph replays per tenant",
     "N"},
    {"fact-replay-global-queue-limit", 0, 0, G_OPTION_ARG_CALLBACK,
     parse_string_option, "Maximum pending graph replays", "N"},
    {"fact-replay-tenant-queue-limit", 0, 0, G_OPTION_ARG_CALLBACK,
     parse_string_option, "Maximum pending graph replays per tenant",
     "N"},
    {"fact-replay-row-limit", 0, 0, G_OPTION_ARG_CALLBACK,
     parse_string_option, "Maximum source rows per graph replay", "N"},
    {"fact-replay-time-limit-ms", 0, 0, G_OPTION_ARG_CALLBACK,
     parse_string_option, "Graph replay publication deadline", "MS"},
#ifdef WYL_HAS_DAEMON_HTTP
    {"listen-port", 0, 0, G_OPTION_ARG_CALLBACK, parse_string_option,
     "HTTP listen port", "PORT"},
    {"remote-human-mode", 0, 0, G_OPTION_ARG_CALLBACK, parse_string_option,
     "Remote human ingress: tls, proxy-unix, proxy-mtls or dev-http", "MODE"},
    {"remote-human-listen", 0, 0, G_OPTION_ARG_CALLBACK, parse_string_option,
     "Remote numeric IP:PORT or absolute proxy socket path", "ENDPOINT"},
    {"remote-data-listen", 0, 0, G_OPTION_ARG_CALLBACK, parse_string_option,
     "Separate remote data endpoint (IP:PORT or absolute proxy socket path)", "ENDPOINT"},
    {"remote-data-tls", 0, 0, G_OPTION_ARG_CALLBACK, parse_string_option,
     "Remote data TLS: on (default) or off (plaintext TCP)", "MODE"},
    {"remote-data-client-ca", 0, 0, G_OPTION_ARG_CALLBACK, parse_string_option,
     "Client CA for mutually authenticated direct TLS on a data-only endpoint", "FILE"},
    {"remote-data-trusted-proxies", 0, 0, G_OPTION_ARG_CALLBACK, parse_string_option,
     "TCP proxies trusted to set one data source IP", "IP,IP"},
    {"remote-data-writes", 0, 0, G_OPTION_ARG_NONE, &opts->remote_data_writes,
     "Enable credential-scoped fact mutations on the remote data endpoint", NULL},
    {"remote-human-cert", 0, 0, G_OPTION_ARG_CALLBACK, parse_string_option,
     "Remote HTTPS server certificate chain", "FILE"},
    {"remote-human-key", 0, 0, G_OPTION_ARG_CALLBACK, parse_string_option,
     "Remote HTTPS server private key", "FILE"},
    {"remote-human-proxy-ca", 0, 0, G_OPTION_ARG_CALLBACK, parse_string_option,
     "CA bundle for the upstream proxy client certificate", "FILE"},
    {"remote-human-proxy-cert", 0, 0, G_OPTION_ARG_CALLBACK, parse_string_option,
     "Authorized upstream proxy client leaf certificate", "FILE"},
#endif
    {"check", 0, 0, G_OPTION_ARG_NONE, &opts->check_only,
     "Load policy templates and exit", NULL},
    {"production", 0, 0, G_OPTION_ARG_NONE, &opts->production_mode,
     "Enable production fail-closed startup gates", NULL},
#ifdef WYL_ENABLE_FAULT_INJECTION
    {"fault-inject-sc-publication-once", 0, 0, G_OPTION_ARG_NONE,
     &opts->fault_inject_sc_publication_once,
     "Fault injection (test only): fail the next service-credential "
     "local publication once",
     NULL},
#endif
    {"version", 0, 0, G_OPTION_ARG_NONE, &opts->show_version,
     "Print version and exit", NULL},
    {"template-version", 0, 0, G_OPTION_ARG_NONE,
     &opts->show_template_version,
     "Print access template version and exit", NULL},
    {"template-info", 0, 0, G_OPTION_ARG_NONE, &opts->show_template_info,
     "Print access template artifact identity and exit", NULL},
    {"profile-info", 0, 0, G_OPTION_ARG_NONE, &opts->show_profile_info,
     "Print resolved daemon profile configuration and exit", NULL},
    {"bootstrap-admin-subject", 0, 0, G_OPTION_ARG_CALLBACK,
     parse_string_option,
     "Grant the wr.system_admin role to SUBJECT on a fresh policy store",
     "SUBJECT"},
    {"bootstrap-admin-allow-skip-mfa", 0, 0, G_OPTION_ARG_NONE,
     &opts->bootstrap_admin_allow_skip_mfa,
     "Grant the wr.login.skip_mfa direct permission to the bootstrap "
     "admin so it can mint a first bearer token",
     NULL},
    {NULL}
  };

  g_autoptr (GOptionContext) context =
      g_option_context_new ("- wyrelog daemon");
  GOptionGroup *group = g_option_group_new ("daemon", NULL, NULL, opts, NULL);
  g_option_group_add_entries (group, entries);
  g_option_context_set_main_group (context, group);

  return g_option_context_parse (context, argc, argv, error);
}

#ifdef WYL_HAS_DAEMON_HTTP
static GSocketAddress *
remote_parse_address (const gchar *listen, GError **error)
{
  g_autoptr (GSocketConnectable) target = g_network_address_parse (listen, 0,
          error);
  if (target == NULL)
    return NULL;
  const gchar *host = g_network_address_get_hostname (G_NETWORK_ADDRESS (target));
  guint16 port = g_network_address_get_port (G_NETWORK_ADDRESS (target));
  g_autoptr (GInetAddress) ip = g_inet_address_new_from_string (host);
  if (ip != NULL && port != 0 && !g_inet_address_get_is_any (ip)
      && !g_inet_address_get_is_loopback (ip)
      && !g_inet_address_get_is_multicast (ip)
      && !(g_inet_address_get_family (ip) == G_SOCKET_FAMILY_IPV6
      && memcmp (g_inet_address_to_bytes (ip),
      "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12) == 0))
    return g_inet_socket_address_new (ip, port);
  g_set_error_literal (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
      "remote listen address must be a specific non-loopback numeric IP and port");
  return NULL;
}

#ifdef G_OS_UNIX
static gboolean
remote_proxy_path_is_valid (const gchar *path)
{
  if (path == NULL)
    return TRUE;
  g_autofree gchar *canonical = g_canonicalize_filename (path, NULL);
  return g_path_is_absolute (path) && g_str_equal (path, canonical)
         && !g_str_equal (path, "/");
}
#endif

#ifdef G_OS_UNIX
static gchar *
read_remote_tls_pem (const gchar *path, gboolean private_key, gsize *out_size,
    GError **error)
{
  int fd = open (path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
  if (fd < 0) {
    int saved = errno;
    g_set_error (error, G_FILE_ERROR, g_file_error_from_errno (saved),
        "could not open remote TLS file %s: %s", path, g_strerror (saved));
    return NULL;
  }

  struct stat st = { 0 };
  mode_t disallowed = private_key ? 07137 : 0022;
  if (fstat (fd, &st) != 0 || !S_ISREG (st.st_mode)
      || (st.st_uid != 0 && st.st_uid != geteuid ())
      || (st.st_mode & disallowed) != 0
      || st.st_size <= 0 || st.st_size > WYL_DAEMON_CONF_MAX_BYTES) {
    close (fd);
    g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
        "remote TLS file %s has unsafe type, ownership, permissions, or size", path);
    return NULL;
  }

  gsize size = (gsize) st.st_size;
  g_autofree gchar *pem = g_malloc0 (size + 1);
  gsize total = 0;
  while (total < size) {
    ssize_t count = read (fd, pem + total, size - total);
    if (count < 0 && errno == EINTR)
      continue;
    if (count <= 0)
      break;
    total += (gsize) count;
  }
  close (fd);
  if (total != size || memchr (pem, 0, size) != NULL) {
    if (private_key)
      sodium_memzero (pem, size);
    g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
        "remote TLS file %s could not be read as PEM", path);
    return NULL;
  }
  *out_size = size;
  return g_steal_pointer (&pem);
}

static GTlsCertificate *
load_remote_data_certificate (const gchar *certificate_path, const gchar *key_path,
    GError **error)
{
  gsize certificate_size = 0;
  g_autofree gchar *certificate = read_remote_tls_pem (certificate_path, FALSE,
          &certificate_size, error);
  if (certificate == NULL)
    return NULL;
  if (g_strstr_len (certificate, certificate_size, "PRIVATE KEY-----") != NULL) {
    sodium_memzero (certificate, certificate_size);
    g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
        "remote TLS certificate file must not contain a private key");
    return NULL;
  }
  gsize key_size = 0;
  g_autofree gchar *key = read_remote_tls_pem (key_path, TRUE, &key_size, error);
  if (key == NULL)
    return NULL;

  g_autoptr (GString) pem = g_string_new_len (certificate, certificate_size);
  g_string_append_c (pem, '\n');
  g_string_append_len (pem, key, key_size);
  sodium_memzero (key, key_size);
  GTlsCertificate *result = g_tls_certificate_new_from_pem (pem->str, pem->len, error);
  sodium_memzero (pem->str, pem->len);
  return result;
}
#endif

static gboolean
accept_startup_certificate (GTlsConnection *connection, GTlsCertificate *peer,
    GTlsCertificateFlags flags, GTlsCertificate *configured)
{
  (void) connection;
  /* This handshake runs on a private loopback socket against the exact
   * configured certificate. Normal clients keep their CA and name checks. */
  return (flags & ~(G_TLS_CERTIFICATE_UNKNOWN_CA | G_TLS_CERTIFICATE_BAD_IDENTITY)) == 0
         && g_tls_certificate_is_same (peer, configured);
}

static gpointer
check_startup_client_handshake (gpointer data)
{
  return GINT_TO_POINTER (g_tls_connection_handshake (data, NULL, NULL));
}

static gboolean
validate_remote_tls_key_pair (GTlsCertificate *certificate, GError **error)
{
  /* Loading PEM files checks their encoding. Some GIO backends defer proof
   * that the private key matches the certificate until the handshake. */
  g_autoptr (GInetAddress) ip = g_inet_address_new_loopback (G_SOCKET_FAMILY_IPV4);
  g_autoptr (GSocketAddress) ephemeral = g_inet_socket_address_new (ip, 0);
  g_autoptr (GSocketAddress) address = NULL;
  g_autoptr (GSocketListener) listener = g_socket_listener_new ();
  if (!g_socket_listener_add_address (listener, ephemeral, G_SOCKET_TYPE_STREAM,
      G_SOCKET_PROTOCOL_TCP, NULL, &address, error))
    return FALSE;

  g_autoptr (GSocketClient) connector = g_socket_client_new ();
  g_socket_client_set_enable_proxy (connector, FALSE);
  g_socket_client_set_timeout (connector, 3);
  g_autoptr (GSocketConnection) client_stream =
      g_socket_client_connect (connector, G_SOCKET_CONNECTABLE (address), NULL, error);
  if (client_stream == NULL)
    return FALSE;
  g_autoptr (GSocketConnection) server_stream =
      g_socket_listener_accept (listener, NULL, NULL, error);
  g_socket_listener_close (listener);
  if (server_stream == NULL)
    return FALSE;
  g_socket_set_timeout (g_socket_connection_get_socket (server_stream), 3);
  g_autoptr (GIOStream) server =
      g_tls_server_connection_new (G_IO_STREAM (server_stream), certificate, error);
  if (server == NULL)
    return FALSE;
  g_autoptr (GIOStream) client =
      g_tls_client_connection_new (G_IO_STREAM (client_stream), NULL, error);
  if (client == NULL)
    return FALSE;
  g_tls_connection_set_database (G_TLS_CONNECTION (client), NULL);
  g_signal_connect (client, "accept-certificate",
      G_CALLBACK (accept_startup_certificate), certificate);

  GThread *worker = g_thread_new ("wyrelog-tls-key-check",
          check_startup_client_handshake, client);
  gboolean server_ok = g_tls_connection_handshake (G_TLS_CONNECTION (server),
          NULL, NULL);
  gboolean client_ok = GPOINTER_TO_INT (g_thread_join (worker));
  if (server_ok && client_ok)
    return TRUE;
  g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
      "remote HTTPS server certificate and key failed a local TLS handshake");
  return FALSE;
}
#endif

static gboolean
resolve_remote_data_trusted_proxies (WylDaemonOptions *opts, GError **error)
{
  g_clear_pointer (&opts->remote_data_proxy_addresses, g_hash_table_unref);
  if (opts->remote_data_trusted_proxies == NULL)
    return TRUE;
  if (opts->remote_data_listen == NULL
      || (!opts->remote_data_plaintext && g_strcmp0 (opts->remote_human_mode, "proxy-unix") == 0)) {
    g_set_error_literal (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
        "remote data trusted proxies require a TCP data endpoint");
    return FALSE;
  }

  g_auto (GStrv) entries = g_strsplit (opts->remote_data_trusted_proxies, ",", 65);
  g_autoptr (GHashTable) addresses = g_hash_table_new_full (g_str_hash,
          g_str_equal, g_free, NULL);
  for (gsize i = 0; entries[i] != NULL; i++) {
    g_autoptr (GInetAddress) address = g_inet_address_new_from_string (g_strstrip (entries[i]));
    if (i == 64 || address == NULL || g_inet_address_get_is_any (address)
        || g_inet_address_get_is_multicast (address)) {
      g_set_error_literal (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
          "remote data trusted proxies require a list of up to 64 numeric IP addresses");
      return FALSE;
    }
    g_hash_table_add (addresses, wyl_daemon_remote_data_canonical_ip (address));
  }
  if (g_hash_table_size (addresses) == 0) {
    g_set_error_literal (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
        "remote data trusted proxies list cannot be empty");
    return FALSE;
  }
  opts->remote_data_proxy_addresses = g_steal_pointer (&addresses);
  return TRUE;
}

static gboolean
resolve_remote_human (WylDaemonOptions *opts, GError **error)
{
  g_clear_object (&opts->remote_data_address);
  const gchar *mode = opts->remote_human_mode;
  gboolean tls = g_strcmp0 (mode, "tls") == 0;
  gboolean proxy_unix = g_strcmp0 (mode, "proxy-unix") == 0;
  gboolean proxy_mtls = g_strcmp0 (mode, "proxy-mtls") == 0;
  gboolean dev = g_strcmp0 (mode, "dev-http") == 0;
  gboolean data = opts->remote_data_listen != NULL;
  if (opts->remote_data_writes && !data) {
    g_set_error_literal (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
        "remote data writes require a remote data endpoint");
    return FALSE;
  }
  const gchar *data_tls = opts->remote_data_tls;
  opts->remote_data_plaintext = g_strcmp0 (data_tls, "off") == 0;
  if (data_tls != NULL && !opts->remote_data_plaintext && !g_str_equal (data_tls, "on")) {
    g_set_error_literal (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
        "remote_data_tls must be on or off");
    return FALSE;
  }
  if (opts->remote_data_plaintext && !data) {
    g_set_error_literal (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
        "remote_data_tls=off requires a remote data endpoint");
    return FALSE;
  }
  if (!resolve_remote_data_trusted_proxies (opts, error))
    return FALSE;
  gboolean protected_data = data && !opts->remote_data_plaintext;
  gboolean data_mtls = opts->remote_data_client_ca != NULL;
  if (data_mtls && (!tls || !protected_data || opts->remote_human_listen != NULL)) {
    g_set_error_literal (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
        "remote data client CA requires direct TLS on a data-only endpoint");
    return FALSE;
  }
  if (protected_data && !(tls || proxy_unix || proxy_mtls)) {
    g_set_error_literal (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
        "remote data ingress requires tls, proxy-unix or proxy-mtls");
    return FALSE;
  }
#if !defined(WYL_HAS_DAEMON_HTTP) || !defined(WYL_HAS_AUDIT) || !defined(WYL_HAS_FACT_STORE)
  if (data) {
    g_set_error_literal (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
        "remote data ingress requires HTTP, audit and fact-store support");
    return FALSE;
  }
#endif
  if (dev && opts->production_mode) {
    g_set_error_literal (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
        "remote human dev-http is incompatible with production");
    return FALSE;
  }
  gboolean has_options = opts->remote_human_listen != NULL
      || opts->remote_human_cert != NULL || opts->remote_human_key != NULL
      || opts->remote_human_proxy_ca != NULL || opts->remote_human_proxy_cert != NULL;
#ifdef WYL_HAS_DAEMON_HTTP
  if (opts->remote_data_plaintext) {
    g_autoptr (GSocketAddress) address = remote_parse_address (opts->remote_data_listen, error);
    if (address == NULL)
      return FALSE;
    g_set_object (&opts->remote_data_address, address);
  }
#endif
  if (mode == NULL && !has_options)
    return TRUE;
  if ((!tls && !proxy_unix && !proxy_mtls && !dev)
      || (opts->remote_human_listen == NULL && !protected_data)
      || (opts->remote_human_cert != NULL) != (tls || proxy_mtls)
      || (opts->remote_human_key != NULL) != (tls || proxy_mtls)
      || (opts->remote_human_proxy_ca != NULL) != proxy_mtls
      || (opts->remote_human_proxy_cert != NULL) != proxy_mtls) {
    g_set_error_literal (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
        "remote human ingress options do not match the selected mode");
    return FALSE;
  }
#ifdef WYL_HAS_DAEMON_HTTP
  if (proxy_unix) {
#ifdef G_OS_UNIX
    if (!remote_proxy_path_is_valid (opts->remote_human_listen)
        || (protected_data && !remote_proxy_path_is_valid (opts->remote_data_listen))) {
      g_set_error_literal (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
          "proxy-unix requires a canonical absolute socket path");
      return FALSE;
    }
    if (protected_data && g_strcmp0 (opts->remote_human_listen, opts->remote_data_listen) == 0) {
      g_set_error_literal (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
          "remote human and data endpoints must be distinct");
      return FALSE;
    }
    opts->remote_human_mode_resolved = WYL_REMOTE_HUMAN_PROXY_UNIX;
    return TRUE;
#endif
  } else {
#if !SOUP_CHECK_VERSION(3, 2, 0)
    if (proxy_mtls || data_mtls) {
      g_set_error_literal (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
          "remote mutual TLS requires libsoup 3.2 or later");
      return FALSE;
    }
#endif
    g_autoptr (GSocketAddress) human_address = opts->remote_human_listen != NULL
        ? remote_parse_address (opts->remote_human_listen, error) : NULL;
    if (opts->remote_human_listen != NULL && human_address == NULL)
      return FALSE;
    if (protected_data) {
      g_autoptr (GSocketAddress) address = remote_parse_address (opts->remote_data_listen, error);
      if (address == NULL)
        return FALSE;
      g_set_object (&opts->remote_data_address, address);
    }
    GSocketAddress *data_address = opts->remote_data_address;
    if (human_address != NULL && data_address != NULL
        && g_inet_socket_address_get_port (G_INET_SOCKET_ADDRESS (human_address))
        == g_inet_socket_address_get_port (G_INET_SOCKET_ADDRESS (data_address))
        && g_inet_address_equal (
          g_inet_socket_address_get_address (G_INET_SOCKET_ADDRESS (human_address)),
          g_inet_socket_address_get_address (G_INET_SOCKET_ADDRESS (data_address)))) {
      g_set_error_literal (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
          "remote human and data endpoints must be distinct");
      return FALSE;
    }
    g_autoptr (GTlsCertificate) certificate = NULL;
    g_autoptr (GTlsDatabase) database = NULL;
    g_autoptr (GTlsCertificate) proxy_identity = NULL;
    if (tls || proxy_mtls) {
#ifdef G_OS_UNIX
      if (protected_data)
        certificate = load_remote_data_certificate (opts->remote_human_cert,
                opts->remote_human_key, error);
      else
#endif
      certificate = g_tls_certificate_new_from_files (opts->remote_human_cert,
              opts->remote_human_key, error);
      if (certificate == NULL || !validate_remote_tls_key_pair (certificate, error))
        return FALSE;
    }
    if (proxy_mtls || data_mtls) {
      const gchar *ca_file = proxy_mtls ? opts->remote_human_proxy_ca : opts->remote_data_client_ca;
      g_autofree gchar *ca_path = g_canonicalize_filename (ca_file, NULL);
      database = g_tls_file_database_new (ca_path, error);
      if (database == NULL)
        return FALSE;
    }
    if (proxy_mtls) {
      proxy_identity =
          g_tls_certificate_new_from_file (opts->remote_human_proxy_cert, error);
      if (proxy_identity == NULL)
        return FALSE;
    }
    g_set_object (&opts->remote_human_address, human_address);
    g_set_object (&opts->remote_human_tls, certificate);
    g_set_object (&opts->remote_human_tls_database, database);
    g_set_object (&opts->remote_human_proxy_identity, proxy_identity);
    opts->remote_human_mode_resolved = dev ? WYL_REMOTE_HUMAN_DEV_HTTP
        : proxy_mtls ? WYL_REMOTE_HUMAN_PROXY_MTLS : WYL_REMOTE_HUMAN_TLS;
    return TRUE;
  }
#endif
  g_set_error_literal (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
      "remote human ingress mode is unavailable on this build");
  return FALSE;
}

gboolean
wyl_daemon_options_resolve (WylDaemonOptions *opts, GError **error)
{
  g_return_val_if_fail (opts != NULL, FALSE);

  if (opts->config_path != NULL && opts->config_path[0] != '\0') {
    g_autofree gchar *data = NULL;
    gsize len = 0;
    /* TOCTOU-safe: gate on the inode we will read from. The perm
     * check executes BEFORE any keyfile parsing -- so a hostile or
     * accidentally-loose conf cannot inject secrets-adjacent settings
     * under --production. */
    if (!conf_file_open_safely (opts->config_path, opts->production_mode,
        &data, &len, error))
      return FALSE;
    g_autoptr (GKeyFile) key_file = g_key_file_new ();
    if (!g_key_file_load_from_data (key_file, data, len, G_KEY_FILE_NONE,
        error))
      return FALSE;
    load_config_defaults (opts, key_file);
    if (g_key_file_has_key (key_file, "daemon", "remote_data_writes", NULL)) {
      g_autoptr (GError) writes_error = NULL;
      gboolean writes = g_key_file_get_boolean (key_file, "daemon",
              "remote_data_writes", &writes_error);
      if (writes_error != NULL) {
        g_propagate_error (error, g_steal_pointer (&writes_error));
        return FALSE;
      }
      opts->remote_data_writes |= writes;
    }
  }

  if (opts->profile_arg == NULL)
    options_replace_owned_string (opts, WYL_DAEMON_STRING_PROFILE_ARG,
        "system");
  if (!parse_profile (opts->profile_arg, &opts->profile)) {
    g_set_error (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
        "profile must be system or service");
    return FALSE;
  }

  if (opts->event_queue_limit_arg == NULL)
    opts->event_queue_limit = WYL_DAEMON_DEFAULT_EVENT_QUEUE_LIMIT;
  else if (!parse_uint_arg (opts->event_queue_limit_arg, 1, G_MAXUINT,
      &opts->event_queue_limit)) {
    g_set_error (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
        "event queue limit must be a positive integer");
    return FALSE;
  }

  wyl_fact_replay_scheduler_config_defaults (&opts->fact_replay_scheduler);
  struct
  {
    const gchar *value;
    guint *target;
    const gchar *name;
  } replay_uints[] = {
    { opts->fact_replay_global_concurrency_arg,
      &opts->fact_replay_scheduler.global_concurrency,
      "fact replay global concurrency" },
    { opts->fact_replay_tenant_concurrency_arg,
      &opts->fact_replay_scheduler.tenant_concurrency,
      "fact replay tenant concurrency" },
    { opts->fact_replay_global_queue_limit_arg,
      &opts->fact_replay_scheduler.global_queue_limit,
      "fact replay global queue limit" },
    { opts->fact_replay_tenant_queue_limit_arg,
      &opts->fact_replay_scheduler.tenant_queue_limit,
      "fact replay tenant queue limit" },
  };
  for (guint i = 0; i < G_N_ELEMENTS (replay_uints); i++) {
    if (replay_uints[i].value != NULL
        && !parse_uint_arg (replay_uints[i].value, 1, G_MAXUINT,
        replay_uints[i].target)) {
      g_set_error (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
          "%s must be a positive integer", replay_uints[i].name);
      return FALSE;
    }
  }
  if (opts->fact_replay_row_limit_arg != NULL
      && !parse_uint64_arg (opts->fact_replay_row_limit_arg, 1, G_MAXUINT64,
      &opts->fact_replay_scheduler.row_limit)) {
    g_set_error (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
        "fact replay row limit must be a positive integer");
    return FALSE;
  }
  if (opts->fact_replay_time_limit_ms_arg != NULL) {
    guint64 milliseconds = 0;
    if (!parse_uint64_arg (opts->fact_replay_time_limit_ms_arg, 1,
        (guint64) G_MAXINT64 / 1000u, &milliseconds)) {
      g_set_error (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
          "fact replay time limit must be a positive millisecond value");
      return FALSE;
    }
    opts->fact_replay_scheduler.time_limit_us = (gint64) milliseconds * 1000;
  }
  if (wyl_fact_replay_scheduler_config_validate
        (&opts->fact_replay_scheduler) != WYRELOG_E_OK) {
    g_set_error (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
        "fact replay limits must reserve at least one worker and queue slot "
        "outside each tenant");
    return FALSE;
  }

  if (opts->listen_port_arg != NULL) {
    guint listen_port = 0;
    if (!parse_uint_arg (opts->listen_port_arg, 0, 65535, &listen_port)) {
      g_set_error (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
          "listen port must be between 0 and 65535");
      return FALSE;
    }
    opts->listen_port = (gint) listen_port;
  } else if (opts->listen_port < 0) {
    opts->listen_port =
        opts->profile == WYL_DAEMON_PROFILE_SERVICE ? 7780 : 7779;
  }

  if (!resolve_remote_human (opts, error))
    return FALSE;

  if (opts->production_mode || opts->show_profile_info) {
    if (opts->policy_store_path == NULL)
      opts->policy_store_path = default_policy_path (opts->profile);
    if (opts->policy_keyprovider_path == NULL)
      opts->policy_keyprovider_path = default_keyprovider_path (opts->profile);
    if (opts->audit_store_path == NULL)
      opts->audit_store_path = default_audit_path (opts->profile);
#ifdef WYL_HAS_FACT_STORE
    if (opts->fact_root == NULL)
      opts->fact_root = default_fact_root (opts->profile);
#endif
  }

  if (opts->fact_store_mode == NULL &&
      (opts->fact_root != NULL && opts->fact_root[0] != '\0'))
    opts->fact_store_mode = "per-tenant-graph";
  if (opts->fact_store_mode != NULL &&
      g_strcmp0 (opts->fact_store_mode, "per-tenant-graph") != 0) {
    g_set_error (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
        "fact store mode must be per-tenant-graph");
    return FALSE;
  }

  if (opts->fact_root != NULL && opts->fact_root[0] != '\0') {
    if (path_equal_or_contains (opts->fact_root, opts->policy_store_path) ||
        path_equal_or_contains (opts->policy_store_path, opts->fact_root)) {
      g_set_error (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
          "fact root must be distinct from the policy database path");
      return FALSE;
    }
    if (path_equal_or_contains (opts->fact_root, opts->audit_store_path) ||
        path_equal_or_contains (opts->audit_store_path, opts->fact_root)) {
      g_set_error (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
          "fact root must be distinct from the audit database path");
      return FALSE;
    }
  }

  /* The credential operation and publication roots are opt-in: they are
   * never auto-defaulted (unlike fact_root), so a deployment that leaves
   * them unset keeps working and the escrow handoff surface simply reports
   * unavailable. When explicitly set each must be disjoint from every other
   * daemon path and from each other so a delivered secret or durable
   * journal can never share a directory with another store. */
  if (!require_paths_disjoint ("operation root", opts->operation_root,
      "credential publication root", opts->credential_publication_root,
      error))
    return FALSE;
  const gchar *cross_roots[][2] = {
    {"policy database path", opts->policy_store_path},
    {"audit database path", opts->audit_store_path},
    {"fact root", opts->fact_root},
  };
  for (gsize i = 0; i < G_N_ELEMENTS (cross_roots); i++) {
    if (!require_paths_disjoint ("operation root", opts->operation_root,
        cross_roots[i][0], cross_roots[i][1], error))
      return FALSE;
    if (!require_paths_disjoint ("credential publication root",
        opts->credential_publication_root, cross_roots[i][0],
        cross_roots[i][1], error))
      return FALSE;
  }

  if (opts->profile == WYL_DAEMON_PROFILE_SERVICE) {
    if ((opts->production_mode || opts->show_profile_info) &&
        opts->event_spool_dir == NULL)
      opts->event_spool_dir = default_spool_dir (opts->profile);
    if (path_equal_or_contains (opts->fact_root, opts->event_spool_dir) ||
        path_equal_or_contains (opts->event_spool_dir, opts->fact_root)) {
      g_set_error (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
          "fact root must be distinct from the service event spool");
      return FALSE;
    }
    if (!require_paths_disjoint ("operation root", opts->operation_root,
        "service event spool", opts->event_spool_dir, error))
      return FALSE;
    if (!require_paths_disjoint ("credential publication root",
        opts->credential_publication_root, "service event spool",
        opts->event_spool_dir, error))
      return FALSE;
  } else if (opts->system_url != NULL && opts->system_url[0] != '\0') {
    g_set_error (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
        "system-url is only valid for the service profile");
    return FALSE;
  }

  gboolean bootstrap_subject_set = opts->bootstrap_admin_subject != NULL &&
      opts->bootstrap_admin_subject[0] != '\0';
  if (bootstrap_subject_set && opts->check_only) {
    g_set_error (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
        "--bootstrap-admin-subject must not be combined with --check; "
        "bootstrap requires the persistent policy store.");
    return FALSE;
  }
  if (opts->bootstrap_admin_allow_skip_mfa && !bootstrap_subject_set) {
    g_set_error (error, G_OPTION_ERROR, G_OPTION_ERROR_BAD_VALUE,
        "--bootstrap-admin-allow-skip-mfa requires "
        "--bootstrap-admin-subject.");
    return FALSE;
  }

  return TRUE;
}
