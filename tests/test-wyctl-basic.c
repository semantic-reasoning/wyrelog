/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Expose POSIX.1-2008 chmod-mode-t and the write(2)/symlink(2) syscalls
 * the resolver / token-file fan-out tests use under strict c_std=c17, and
 * realpath, which glibc declares only with _XOPEN_SOURCE (or the default
 * feature set). Must precede every system header. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
#include "test-exit-status.h"

#include <glib.h>
#include <glib/gstdio.h>
#include <gio/gio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef WYL_TEST_WYCTL_PATH
#error "WYL_TEST_WYCTL_PATH is required"
#endif

static void
run_child (gchar **argv, gchar **stdout_buf, gchar **stderr_buf,
    gint *wait_status)
{
  g_autoptr (GError) error = NULL;

  g_assert_true (g_spawn_sync (NULL, argv, NULL, G_SPAWN_DEFAULT, NULL, NULL,
      stdout_buf, stderr_buf, wait_status, &error));
  g_assert_no_error (error);
}

static void
run_child_with_env (gchar **argv, gchar **envp, gchar **stdout_buf,
    gchar **stderr_buf, gint *wait_status)
{
  g_autoptr (GError) error = NULL;

  g_assert_true (g_spawn_sync (NULL, argv, envp, G_SPAWN_DEFAULT, NULL, NULL,
      stdout_buf, stderr_buf, wait_status, &error));
  g_assert_no_error (error);
}

/* Report what the child actually printed when an expected diagnostic is
 * missing.  The bare assertion says only that a substring was absent, which
 * is the least useful half of the evidence (#1186). */
static void
assert_child_stderr_has (const gchar *stderr_buf, const gchar *needle)
{
  if (stderr_buf != NULL && g_strstr_len (stderr_buf, -1, needle) != NULL)
    return;
  g_printerr ("expected \"%s\" on the child's stderr, which was: %s\n",
      needle, stderr_buf != NULL ? stderr_buf : "(null)");
  g_assert_not_reached ();
}

/* A keyfile fixture only means anything if wyctl can find the
 * org.wyrelog.wyctl schema.  wyctl looks it up in the default schema source,
 * recursing into parent sources (wyctl_open_settings), so this mirrors that
 * lookup exactly: it accepts any environment wyctl accepts and rejects any
 * wyctl rejects.  The chain covers GSETTINGS_SCHEMA_DIR, which meson points
 * at this build's compiled schema, and the data dirs, where an installed
 * wyrelog ships one.
 *
 * With no schema reachable there, wyctl reports "missing daemon URL" rather
 * than reading the fixture, and only status-gsettings-supplies-daemon-url
 * notices: it fails on its own downstream assertion, which reads as a
 * resolver bug and is what #1186 recorded as an unexplained failure.  Every
 * other fixture case passes while proving nothing -- the kill-switch case
 * because "missing daemon URL" is precisely what it asserts, the
 * CLI-override case because its URL comes from the command line either way,
 * and the four subcommand cases because they exit at option parsing before
 * any resolution.  Abort here instead, naming the cause: a skip would be
 * counted as a pass, and in a correct environment this cannot fire. */
static void
assert_wyctl_gsettings_schema_available (void)
{
  GSettingsSchemaSource *source = g_settings_schema_source_get_default ();
  g_autoptr (GSettingsSchema) schema = source != NULL
      ? g_settings_schema_source_lookup (source, "org.wyrelog.wyctl", TRUE)
      : NULL;
  if (schema != NULL)
    return;
  const gchar *dir = g_getenv ("GSETTINGS_SCHEMA_DIR");
  g_printerr ("wyctl cannot reach the org.wyrelog.wyctl GSettings schema in "
      "this environment, so the keyfile fixture below would prove nothing "
      "(GSETTINGS_SCHEMA_DIR=%s).  Run this test through meson, which points "
      "the schema source at the compiled schema.\n",
      dir != NULL ? dir : "(unset)");
  g_assert_not_reached ();
}

/* Build a temporary XDG_CONFIG_HOME directory that holds a GSettings
 * keyfile with the supplied org.wyrelog.wyctl values, and return the
 * directory path (owned by caller). Caller must remove the directory
 * tree when done. Both key and value arrays are NULL-terminated and
 * must have matching length; values are stringified GVariant
 * literals so the GSettings keyfile backend reads them as the
 * declared schema type. */
static gchar *
make_keyfile_xdg_dir (const gchar *const *keys, const gchar *const *values)
{
  assert_wyctl_gsettings_schema_available ();
  g_autoptr (GError) error = NULL;
  gchar *xdg = g_dir_make_tmp ("wyctl-xdg-XXXXXX", &error);
  g_assert_no_error (error);

  g_autofree gchar *settings_dir = g_build_filename (xdg, "glib-2.0",
          "settings", NULL);
  g_assert_cmpint (g_mkdir_with_parents (settings_dir, 0700), ==, 0);

  g_autofree gchar *keyfile_path = g_build_filename (settings_dir, "keyfile",
          NULL);
  g_autoptr (GKeyFile) keyfile = g_key_file_new ();
  for (gsize i = 0; keys != NULL && keys[i] != NULL; i++) {
    g_assert_nonnull (values[i]);
    g_key_file_set_string (keyfile, "org/wyrelog/wyctl", keys[i], values[i]);
  }
  g_assert_true (g_key_file_save_to_file (keyfile, keyfile_path, &error));
  g_assert_no_error (error);

  return xdg;
}

static gchar *
gvariant_literal_for_string (const gchar *value)
{
  g_autoptr (GVariant) variant = g_variant_new_string (value);
  return g_variant_print (variant, FALSE);
}

static void
remove_dir_recursive (const gchar *path)
{
  g_autoptr (GError) error = NULL;
  g_autoptr (GFile) file = g_file_new_for_path (path);
  /* Walk and unlink children. Tests stage only files we wrote, so the
   * iteration is small. */
  g_autoptr (GFileEnumerator) en = g_file_enumerate_children (file,
          G_FILE_ATTRIBUTE_STANDARD_NAME ","
          G_FILE_ATTRIBUTE_STANDARD_TYPE, G_FILE_QUERY_INFO_NOFOLLOW_SYMLINKS,
          NULL, &error);
  if (en != NULL) {
    while (TRUE) {
      g_autoptr (GFileInfo) info = g_file_enumerator_next_file (en, NULL,
              &error);
      if (info == NULL)
        break;
      g_autofree gchar *child = g_build_filename (path,
              g_file_info_get_name (info), NULL);
      if (g_file_info_get_file_type (info) == G_FILE_TYPE_DIRECTORY)
        remove_dir_recursive (child);
      else
        g_unlink (child);
    }
  }
  g_clear_error (&error);
  g_rmdir (path);
}

/* Build an envp derived from the current process environment, with
 * GSettings pointed at the keyfile backend in xdg_dir. Caller frees
 * with g_strfreev. */
static gchar **
build_gsettings_envp (const gchar *xdg_dir, gboolean disable_gsettings)
{
  gchar **envp = g_get_environ ();
  envp = g_environ_setenv (envp, "XDG_CONFIG_HOME", xdg_dir, TRUE);
  envp = g_environ_setenv (envp, "GSETTINGS_BACKEND", "keyfile", TRUE);
  if (disable_gsettings)
    envp = g_environ_setenv (envp, "WYCTL_DISABLE_GSETTINGS", "1", TRUE);
  else
    envp = g_environ_unsetenv (envp, "WYCTL_DISABLE_GSETTINGS");
  return envp;
}

static gboolean
wait_status_is_success (gint wait_status)
{
  g_autoptr (GError) error = NULL;

  if (g_spawn_check_wait_status (wait_status, &error))
    return TRUE;

  g_clear_error (&error);
  return FALSE;
}

static void
test_version (void)
{
  gchar *argv[] = { WYL_TEST_WYCTL_PATH, "--version", NULL };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (argv, &stdout_buf, &stderr_buf, &wait_status);

  g_assert_true (wait_status_is_success (wait_status));
  g_assert_nonnull (stdout_buf);
  g_assert_cmpstr (stdout_buf, !=, "");
  g_assert_null (strchr (stdout_buf, ' '));
  g_assert_cmpstr (stderr_buf, ==, "");
}

static void
test_top_level_help (void)
{
  gchar *help_argv[] = { WYL_TEST_WYCTL_PATH, "--help", NULL };
  gchar *empty_argv[] = { WYL_TEST_WYCTL_PATH, NULL };
  const gchar *const commands[] = {
    "status", "policy", "graph", "fact", "datalog", "audit", "key",
    "mfa", "auth", "service-principal", "service-credential",
    "service-permission-closure", "--daemon-url", "--timeout-ms",
    "--version", NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (help_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_true (wait_status_is_success (wait_status));
  g_assert_cmpstr (stderr_buf, ==, "");
  for (gsize i = 0; commands[i] != NULL; i++)
    g_assert_nonnull (g_strstr_len (stdout_buf, -1, commands[i]));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (empty_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_nonnull (stderr_buf);
  for (gsize i = 0; commands[i] != NULL; i++)
    g_assert_nonnull (g_strstr_len (stderr_buf, -1, commands[i]));
}

static void
test_status_connection_failure (void)
{
  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH,
    "status",
    "--daemon-url",
    "http://127.0.0.1:1",
    "--timeout-ms",
    "100",
    NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (argv, &stdout_buf, &stderr_buf, &wait_status);

  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (stderr_buf);
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: daemon unavailable:"));
  g_assert_null (g_strstr_len (stderr_buf, -1, "backtrace"));
  g_assert_null (g_strstr_len (stderr_buf, -1, "assertion"));
  g_assert_null (g_strstr_len (stderr_buf, -1, "tracker"));
}

/* Run each case in a fresh process: GIO caches schemas and resolvers. */
static void
test_proxy_schema_environment (gconstpointer data)
{
  const gchar *mode = data;
  gboolean dummy = g_str_equal (mode, "dummy");
  gboolean normal = g_str_equal (mode, "normal");
  gboolean local = g_str_equal (mode, "version") ||
      g_str_equal (mode, "invalid-token");
  g_tls_backend_get_default ();
  GIOExtensionPoint *point = g_io_extension_point_lookup
        (G_PROXY_RESOLVER_EXTENSION_POINT_NAME);
  if (!dummy && !local && (point == NULL ||
      g_io_extension_point_get_extension_by_name (point, "gnome") == NULL)) {
    g_test_skip ("GNOME proxy resolver is not installed");
    return;
  }

  if (normal) {
    static const gchar *schemas[] = {
      "org.gnome.system.proxy", "org.gnome.system.proxy.http",
      "org.gnome.system.proxy.https", "org.gnome.system.proxy.ftp",
      "org.gnome.system.proxy.socks",
    };
    GSettingsSchemaSource *source = g_settings_schema_source_get_default ();
    for (gsize i = 0; i < G_N_ELEMENTS (schemas); i++) {
      g_autoptr (GSettingsSchema) schema = source != NULL ?
          g_settings_schema_source_lookup (source, schemas[i], TRUE) : NULL;
      if (schema == NULL) {
        g_test_skip ("Complete GNOME proxy schemas are not installed");
        return;
      }
    }
  }

  g_autoptr (GError) error = NULL;
  g_autofree gchar *dir = g_dir_make_tmp ("wyctl-proxy-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *token = g_build_filename (dir, "token", NULL);
  g_assert_true (g_file_set_contents (token, "test-token\n", -1, &error));
  g_assert_no_error (error);
  g_assert_cmpint (g_chmod (token, 0600), ==, 0);
  g_auto (GStrv) envp = g_get_environ ();
  if (!normal) {
    envp = g_environ_setenv (envp, "XDG_DATA_DIRS", dir, TRUE);
    envp = g_environ_setenv (envp, "XDG_DATA_HOME", dir, TRUE);
    envp = g_environ_setenv (envp, "GSETTINGS_SCHEMA_DIR", dir, TRUE);
  }
  envp = g_environ_setenv (envp, "XDG_CURRENT_DESKTOP", "GNOME", TRUE);
  envp = g_environ_setenv (envp, "GSETTINGS_BACKEND", "memory", TRUE);
  envp = g_environ_setenv (envp, "WYCTL_DISABLE_GSETTINGS", "1", TRUE);
  envp = g_environ_setenv (envp, "GIO_USE_PROXY_RESOLVER",
          dummy ? "dummy" : "gnome", TRUE);
  if (g_str_equal (mode, "automatic"))
    envp = g_environ_unsetenv (envp, "GIO_USE_PROXY_RESOLVER");

  if (g_str_equal (mode, "partial")) {
    g_autofree gchar *xml = g_build_filename (dir, "proxy.gschema.xml", NULL);
    g_assert_true (g_file_set_contents (xml,
        "<schemalist><schema id='org.gnome.system.proxy' "
        "path='/system/proxy/'/></schemalist>", -1, &error));
    g_assert_no_error (error);
    gchar *compile[] = { "glib-compile-schemas", dir, NULL };
    gint status = 0;
    g_assert_true (g_spawn_sync (NULL, compile, NULL, G_SPAWN_SEARCH_PATH,
        NULL, NULL, NULL, NULL, &status, &error));
    g_assert_no_error (error);
    g_assert_true (g_spawn_check_wait_status (status, &error));
    g_assert_no_error (error);
  }

  gchar *status_argv[] = { WYL_TEST_WYCTL_PATH, "status", "--daemon-url",
                           "http://127.0.0.1:1", "--timeout-ms", "100", NULL };
  gchar *policy_argv[] = { WYL_TEST_WYCTL_PATH, "--daemon-url",
                           "http://127.0.0.1:1", "policy", "check", "--user", "alice",
                           "--permission", "read", "--resource", "doc/1", "--access-token-file",
                           token, NULL };
  gchar *mfa_argv[] = { WYL_TEST_WYCTL_PATH, "--daemon-url",
                        "http://127.0.0.1:1", "mfa", "enroll", "--subject", "alice",
                        "--access-token-file", token, NULL };
  gchar *version_argv[] = { WYL_TEST_WYCTL_PATH, "--version", NULL };
  /* These commands use exit 1 for a remote answer, so a proxy setup failure
   * exits 2 there (#1274). */
  gchar *fact_status_argv[] = { WYL_TEST_WYCTL_PATH, "--daemon-url",
                                "http://127.0.0.1:1", "fact", "status", "--tenant", "t",
                                "--access-token-file", token, NULL };
  gchar *fact_verify_argv[] = { WYL_TEST_WYCTL_PATH, "--daemon-url",
                                "http://127.0.0.1:1", "fact", "verify", "--tenant", "t",
                                "--graph", "g", "--access-token-file", token,
                                "--guard-timestamp", "123", "--guard-loc-class", "trusted",
                                "--guard-risk", "29", NULL };
  gchar *graph_list_argv[] = { WYL_TEST_WYCTL_PATH, "--daemon-url",
                               "http://127.0.0.1:1", "graph", "list", "--tenant", "t",
                               "--access-token-file", token, "--guard-timestamp", "123",
                               "--guard-loc-class", "trusted", "--guard-risk", "29", NULL };
  gchar *graph_seal_argv[] = { WYL_TEST_WYCTL_PATH, "--daemon-url",
                               "http://127.0.0.1:1", "graph", "seal", "--tenant", "t",
                               "--graph", "g", "--confirm", "--access-token-file", token,
                               "--guard-timestamp", "123", "--guard-loc-class", "trusted",
                               "--guard-risk", "29", NULL };
  gchar *tenant_list_argv[] = { WYL_TEST_WYCTL_PATH, "--daemon-url",
                                "http://127.0.0.1:1", "tenant", "list",
                                "--access-token-file", token, "--guard-timestamp", "123",
                                "--guard-loc-class", "trusted", "--guard-risk", "29", NULL };
  gchar **local_exit_argv = NULL;
  gchar **argv = status_argv;
  if (g_str_equal (mode, "policy") || g_str_equal (mode, "invalid-token"))
    argv = policy_argv;
  else if (g_str_equal (mode, "mfa"))
    argv = mfa_argv;
  else if (g_str_equal (mode, "version"))
    argv = version_argv;
  else if (g_str_equal (mode, "fact-status"))
    local_exit_argv = fact_status_argv;
  else if (g_str_equal (mode, "fact-verify"))
    local_exit_argv = fact_verify_argv;
  else if (g_str_equal (mode, "graph-list"))
    local_exit_argv = graph_list_argv;
  else if (g_str_equal (mode, "graph-seal"))
    local_exit_argv = graph_seal_argv;
  else if (g_str_equal (mode, "tenant-list"))
    local_exit_argv = tenant_list_argv;
  if (local_exit_argv != NULL)
    argv = local_exit_argv;
  if (g_str_equal (mode, "invalid-token"))
    g_assert_cmpint (g_unlink (token), ==, 0);

  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;
  run_child_with_env (argv, envp, &stdout_buf, &stderr_buf, &wait_status);
  remove_dir_recursive (dir);
  g_test_message ("child stderr: %s", stderr_buf);
  g_assert_true (WIFEXITED (wait_status));
  if (g_str_equal (mode, "version")) {
    g_assert_cmpint (WEXITSTATUS (wait_status), ==, 0);
    g_assert_cmpstr (stderr_buf, ==, "");
  } else if (g_str_equal (mode, "invalid-token")) {
    g_assert_cmpint (WEXITSTATUS (wait_status), ==, 2);
    g_assert_nonnull (strstr (stderr_buf, "access token file"));
    g_assert_null (strstr (stderr_buf, "proxy settings unavailable"));
  } else {
    g_assert_cmpint (WEXITSTATUS (wait_status), ==,
        local_exit_argv != NULL ? 2 : 1);
    g_assert_cmpstr (stdout_buf, ==, "");
    if (dummy || normal) {
      g_assert_nonnull (strstr (stderr_buf, "wyctl: daemon unavailable:"));
      g_assert_null (strstr (stderr_buf, "proxy settings unavailable"));
    } else {
      g_assert_nonnull (strstr (stderr_buf, "wyctl: proxy settings unavailable"));
      g_assert_nonnull (strstr (stderr_buf, g_str_equal (mode, "partial") ?
          "org.gnome.system.proxy.http" : "org.gnome.system.proxy"));
      g_assert_nonnull (strstr (stderr_buf, "XDG_DATA_DIRS"));
      g_assert_nonnull (strstr (stderr_buf, "GIO_USE_PROXY_RESOLVER=dummy"));
    }
  }
  g_assert_null (strstr (stderr_buf, "GLib-GIO-ERROR"));
}

static void
test_settings_diagnostic (gconstpointer data)
{
  const gchar *mode = data;
  gboolean missing = g_str_equal (mode, "missing");
  gboolean missing_key = g_str_equal (mode, "missing-key");
  gboolean wrong_type = g_str_equal (mode, "wrong-type");
  gboolean uint_missing = g_str_equal (mode, "uint-missing");
  gboolean uint_wrong = g_str_equal (mode, "uint-wrong");
  gboolean auth = g_str_equal (mode, "auth-timeout");
  gboolean diagnostic = missing || missing_key || wrong_type ||
      uint_missing || uint_wrong;
  g_autoptr (GError) error = NULL;
  g_autofree gchar *dir = g_dir_make_tmp ("wyctl-settings-XXXXXX", &error);
  g_assert_no_error (error);
  g_auto (GStrv) envp = g_get_environ ();
  envp = g_environ_setenv (envp, "XDG_DATA_DIRS", dir, TRUE);
  envp = g_environ_setenv (envp, "XDG_DATA_HOME", dir, TRUE);
  envp = g_environ_setenv (envp, "GSETTINGS_SCHEMA_DIR", dir, TRUE);
  envp = g_environ_setenv (envp, "GSETTINGS_BACKEND", "memory", TRUE);
  envp = g_environ_setenv (envp, "GIO_USE_PROXY_RESOLVER", "dummy", TRUE);
  envp = g_environ_setenv (envp, "G_DEBUG", "fatal-warnings", TRUE);
  envp = g_environ_unsetenv (envp, "WYCTL_DISABLE_GSETTINGS");
  if (g_str_equal (mode, "disabled"))
    envp = g_environ_setenv (envp, "WYCTL_DISABLE_GSETTINGS", "1", TRUE);

  if (missing_key || wrong_type || uint_missing || uint_wrong || auth ||
      g_str_equal (mode, "empty")) {
    const gchar *url_key = missing_key ? "" : wrong_type ?
        "<key name='daemon-url' type='i'><default>7</default></key>" :
        "<key name='daemon-url' type='s'><default>''</default></key>";
    const gchar *timeout_key = uint_missing || missing_key ? "" :
        uint_wrong ? "<key name='default-timeout-ms' type='s'>"
        "<default>'not-a-timeout-canary'</default></key>" : auth ?
        "<key name='default-timeout-ms' type='u'><default>0</default></key>" :
        "<key name='default-timeout-ms' type='u'><default>2000</default></key>";
    g_autofree gchar *xml = g_strdup_printf
          ("<schemalist><schema id='org.wyrelog.wyctl' "
            "path='/org/wyrelog/wyctl/'>%s%s</schema></schemalist>",
            url_key, timeout_key);
    g_autofree gchar *path = g_build_filename (dir, "test.gschema.xml", NULL);
    g_assert_true (g_file_set_contents (path, xml, -1, &error));
    g_assert_no_error (error);
    gchar *compile[] = { "glib-compile-schemas", "--strict", dir, NULL };
    gint status = 0;
    g_assert_true (g_spawn_sync (NULL, compile, NULL, G_SPAWN_SEARCH_PATH,
        NULL, NULL, NULL, NULL, &status, &error));
    g_assert_no_error (error);
    g_assert_true (g_spawn_check_wait_status (status, &error));
    g_assert_no_error (error);
  }

  gchar *status_argv[] = { WYL_TEST_WYCTL_PATH, "status", NULL };
  gchar *uint_argv[] = { WYL_TEST_WYCTL_PATH, "status", "--daemon-url",
                         "http://127.0.0.1:1", NULL };
  gchar *explicit_argv[] = { WYL_TEST_WYCTL_PATH, "status", "--daemon-url",
                             "http://127.0.0.1:1", "--timeout-ms", "100", NULL };
  gchar *version_argv[] = { WYL_TEST_WYCTL_PATH, "--version", NULL };
  gchar *help_argv[] = { WYL_TEST_WYCTL_PATH, "status", "--help", NULL };
  g_autofree gchar *credential = g_build_filename (dir, "credential", NULL);
  g_autofree gchar *output = g_build_filename (dir, "token", NULL);
  gchar *auth_argv[] = { WYL_TEST_WYCTL_PATH, "--daemon-url",
                         "http://127.0.0.1:1", "auth", "service-token", "--credential-file",
                         credential, "--token-output", output, NULL };
  gchar **argv = status_argv;
  if (uint_missing || uint_wrong)
    argv = uint_argv;
  else if (g_str_equal (mode, "explicit"))
    argv = explicit_argv;
  else if (g_str_equal (mode, "version"))
    argv = version_argv;
  else if (g_str_equal (mode, "help"))
    argv = help_argv;
  else if (auth) {
    g_assert_true (g_file_set_contents (credential,
        "{\"version\":1,\"credential_id\":\"wlc_0ujtsYcgvSTl8PAuAdqWYSMnLOv\","
        "\"credential_secret\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}\n",
        -1, &error));
    g_assert_no_error (error);
    g_assert_cmpint (g_chmod (credential, 0600), ==, 0);
    argv = auth_argv;
  }

  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;
  run_child_with_env (argv, envp, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (g_file_test (output, G_FILE_TEST_EXISTS));
  remove_dir_recursive (dir);
  g_test_message ("child stderr: %s", stderr_buf);
  g_assert_true (WIFEXITED (wait_status));
  if (argv == version_argv || argv == help_argv) {
    g_assert_cmpint (WEXITSTATUS (wait_status), ==, 0);
    g_assert_cmpstr (stderr_buf, ==, "");
  } else {
    g_assert_cmpstr (stdout_buf, ==, "");
    g_assert_cmpint (WEXITSTATUS (wait_status), ==,
        argv == explicit_argv || argv == uint_argv ? 1 : 2);
    g_assert_nonnull (strstr (stderr_buf, auth ? "wyctl: invalid timeout" :
        argv == status_argv ? "wyctl: missing daemon URL" :
        "wyctl: daemon unavailable:"));
  }
  const gchar *prefix = "wyctl: GSettings fallback unavailable:";
  const gchar *first = strstr (stderr_buf, prefix);
  if (diagnostic) {
    g_assert_nonnull (first);
    g_assert_null (strstr (first + strlen (prefix), prefix));
    g_assert_nonnull (strstr (stderr_buf, "org.wyrelog.wyctl"));
    g_assert_nonnull (strstr (stderr_buf, "glib-compile-schemas"));
    g_assert_nonnull (strstr (stderr_buf, "GSETTINGS_SCHEMA_DIR"));
    if (missing)
      g_assert_nonnull (strstr (stderr_buf, "schema not found"));
    else {
      g_assert_nonnull (strstr (stderr_buf,
          uint_missing || uint_wrong ? "default-timeout-ms" : "daemon-url"));
      g_assert_nonnull (strstr (stderr_buf,
          missing_key || uint_missing ? "missing key" : "expected type"));
    }
  } else
    g_assert_null (first);
  g_assert_null (strstr (stderr_buf, "not-a-timeout-canary"));
  g_assert_null (strstr (stderr_buf, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
}

static void
assert_status_invalid_timeout (const gchar *timeout_ms)
{
  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    "http://127.0.0.1:1",
    "--timeout-ms",
    (gchar *) timeout_ms,
    "status",
    NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (argv, &stdout_buf, &stderr_buf, &wait_status);

  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (stderr_buf);
  g_assert_nonnull (g_strstr_len (stderr_buf, -1, "wyctl: invalid timeout"));
}

static void
test_status_rejects_invalid_timeout (void)
{
  assert_status_invalid_timeout ("0");
  assert_status_invalid_timeout ("-1");
  assert_status_invalid_timeout ("abc");
  assert_status_invalid_timeout ("3600001");
}

/*
 * #1327: the limit was 60000 ms, so an operation longer than a minute could
 * not be awaited.  It is one hour now.  Both values pass validation and
 * reach the daemon, which refuses the connection: the failure is the probe,
 * not the timeout.
 */
static void
assert_status_accepts_timeout (const gchar *timeout_ms)
{
  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    "http://127.0.0.1:1",
    "--timeout-ms",
    (gchar *) timeout_ms,
    "status",
    NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (argv, &stdout_buf, &stderr_buf, &wait_status);

  g_assert_false (wait_status_is_success (wait_status));
  g_assert_nonnull (stderr_buf);
  g_assert_null (g_strstr_len (stderr_buf, -1, "invalid timeout"));
  g_assert_nonnull (g_strstr_len (stderr_buf, -1, "wyctl: "));
}

static void
test_status_accepts_hour_timeout (void)
{
  assert_status_accepts_timeout ("60001");
  assert_status_accepts_timeout ("3600000");
}

/*
 * Join a test server thread that may still be parked in
 * g_socket_listener_accept.  A server below returns on its own only once the
 * wyctl under test has connected.  The policy-check server, alone among
 * them, keeps accepting until a connection actually delivers a request; the
 * others answer whatever they get, so a bare connection is enough to let
 * them return with request still NULL.  The client need not connect at all:
 * one that fails locally, or that exhausts its request budget before the
 * connect completes, exits without ever touching the listener.  The accept
 * has no deadline of its own, so an unconditional join would block forever
 * and the whole binary would die on the meson timeout rather than fail a
 * case.  Cancelling first is what bounds it - the cancellable is the
 * documented, thread-safe way to break a blocking accept, whereas closing
 * the listener from another thread races with the accept itself.
 */
static void
stop_test_server (GThread *thread, GCancellable *cancel)
{
  g_cancellable_cancel (cancel);
  g_thread_join (thread);
}

typedef struct
{
  GSocketListener *listener;
  GCancellable *cancel;
} SlowHealthzServer;

typedef struct
{
  GSocketListener *listener;
  GCancellable *cancel;
  guint status;
  const gchar *body;
  gchar *request;
} StatusProbeServer;

static gpointer
slow_healthz_server_thread (gpointer data)
{
  SlowHealthzServer *server = data;
  g_autoptr (GError) error = NULL;
  g_autoptr (GSocketConnection) conn =
      g_socket_listener_accept (server->listener, NULL, server->cancel, &error);
  if (conn == NULL)
    return NULL;

  gchar buffer[512];
  GInputStream *input = g_io_stream_get_input_stream (G_IO_STREAM (conn));
  GOutputStream *output = g_io_stream_get_output_stream (G_IO_STREAM (conn));

  (void) g_input_stream_read (input, buffer, sizeof buffer, NULL, NULL);
  /* Longer than the client's budget below, so the case proves a wait for a
   * response that never came in time. wyctl reports a refused connect and a
   * cancelled request with the same "daemon unavailable" line, so only the
   * budget separates that proof from a child cancelled before it
   * connected. */
  g_usleep (1500 * 1000);
  (void) g_output_stream_write (output,
      "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", 40, NULL, NULL);
  (void) g_io_stream_close (G_IO_STREAM (conn), NULL, NULL);

  return NULL;
}

static gpointer
status_probe_server_thread (gpointer data)
{
  StatusProbeServer *server = data;
  g_autoptr (GError) error = NULL;
  g_autoptr (GSocketConnection) conn =
      g_socket_listener_accept (server->listener, NULL, server->cancel, &error);
  if (conn == NULL)
    return NULL;

  gchar buffer[1024];
  GInputStream *input = g_io_stream_get_input_stream (G_IO_STREAM (conn));
  GOutputStream *output = g_io_stream_get_output_stream (G_IO_STREAM (conn));
  gssize n = g_input_stream_read (input, buffer, sizeof buffer - 1, NULL, NULL);
  if (n > 0) {
    buffer[n] = '\0';
    server->request = g_strdup (buffer);
  }

  const gchar *body = server->body != NULL ? server->body : "{}";
  g_autofree gchar *response =
      g_strdup_printf ("HTTP/1.1 %u OK\r\nContent-Type: application/json\r\n"
          "Content-Length: %" G_GSIZE_FORMAT "\r\n\r\n%s",
          server->status, strlen (body), body);
  (void) g_output_stream_write (output, response, strlen (response), NULL,
      NULL);
  (void) g_io_stream_close (G_IO_STREAM (conn), NULL, NULL);
  return NULL;
}

static gchar *
listen_url_for_test_server (GSocketListener **out_listener)
{
  g_autoptr (GError) error = NULL;
  g_autoptr (GSocketListener) listener = g_socket_listener_new ();
  g_autoptr (GInetAddress) address =
      g_inet_address_new_loopback (G_SOCKET_FAMILY_IPV4);
  g_autoptr (GSocketAddress) socket_address =
      g_inet_socket_address_new (address, 0);
  g_autoptr (GSocketAddress) effective_address = NULL;

  g_assert_true (g_socket_listener_add_address (listener, socket_address,
      G_SOCKET_TYPE_STREAM, G_SOCKET_PROTOCOL_TCP, NULL, &effective_address,
      &error));
  g_assert_no_error (error);

  guint16 port =
      g_inet_socket_address_get_port (G_INET_SOCKET_ADDRESS
            (effective_address));
  *out_listener = g_steal_pointer (&listener);
  return g_strdup_printf ("http://127.0.0.1:%u", port);
}

static void
test_status_times_out (void)
{
  g_autoptr (GError) error = NULL;
  g_autoptr (GSocketListener) listener = g_socket_listener_new ();
  g_autoptr (GInetAddress) address =
      g_inet_address_new_loopback (G_SOCKET_FAMILY_IPV4);
  g_autoptr (GSocketAddress) socket_address =
      g_inet_socket_address_new (address, 0);
  g_autoptr (GSocketAddress) effective_address = NULL;

  g_assert_true (g_socket_listener_add_address (listener, socket_address,
      G_SOCKET_TYPE_STREAM, G_SOCKET_PROTOCOL_TCP, NULL, &effective_address,
      &error));
  g_assert_no_error (error);

  guint16 port =
      g_inet_socket_address_get_port (G_INET_SOCKET_ADDRESS
            (effective_address));
  g_autofree gchar *daemon_url = g_strdup_printf ("http://127.0.0.1:%u", port);
  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    daemon_url,
    "--timeout-ms",
    "1000",
    "status",
    NULL,
  };
  g_autoptr (GCancellable) accept_cancel = g_cancellable_new ();
  SlowHealthzServer server = {.listener = listener, .cancel = accept_cancel };
  GThread *server_thread = g_thread_new ("slow-healthz",
          slow_healthz_server_thread, &server);
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (argv, &stdout_buf, &stderr_buf, &wait_status);
  stop_test_server (server_thread, accept_cancel);

  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (stderr_buf);
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: daemon unavailable:"));
  g_assert_null (g_strstr_len (stderr_buf, -1, "backtrace"));
  g_assert_null (g_strstr_len (stderr_buf, -1, "assertion"));
  g_assert_null (g_strstr_len (stderr_buf, -1, "tracker"));
}

static void
run_status_readiness_case (guint status, const gchar *body,
    const gchar *expected_output, gboolean expect_success,
    const gchar *expected_error)
{
  g_autoptr (GSocketListener) listener = NULL;
  g_autofree gchar *daemon_url = listen_url_for_test_server (&listener);
  g_autoptr (GCancellable) accept_cancel = g_cancellable_new ();
  StatusProbeServer server = {
    .listener = listener,
    .cancel = accept_cancel,
    .status = status,
    .body = body,
  };
  GThread *server_thread = g_thread_new ("status-readiness",
          status_probe_server_thread, &server);
  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    daemon_url,
    "--timeout-ms",
    "1000",
    "status",
    "--readiness",
    NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (argv, &stdout_buf, &stderr_buf, &wait_status);
  stop_test_server (server_thread, accept_cancel);

  g_assert_cmpint (wait_status_is_success (wait_status), ==, expect_success);
  g_assert_cmpstr (stdout_buf, ==, expected_output);
  if (expected_error == NULL)
    g_assert_cmpstr (stderr_buf, ==, "");
  else
    g_assert_nonnull (g_strstr_len (stderr_buf, -1, expected_error));
  g_assert_nonnull (server.request);
  g_assert_nonnull (g_strstr_len (server.request, -1,
      "GET /readyz?format=json"));

  g_free (server.request);
}

static void
test_status_readiness (void)
{
  run_status_readiness_case (403, "{\"error\":\"status_denied\"}", "",
      FALSE, "status_denied");
  run_status_readiness_case (200, "{\"status\":\"ready\"}", "status=ready\n",
      TRUE, NULL);
  run_status_readiness_case (503,
      "{\"status\":\"not_ready\",\"reason\":\"delta_not_ready\"}",
      "status=not_ready reason=delta_not_ready\n", FALSE, NULL);
  run_status_readiness_case (200, "{\"status\":\"ok\"}", "",
      FALSE, "wyctl: daemon readiness failed");
  run_status_readiness_case (200, "not-json {\"status\":\"ready\"}", "",
      FALSE, "wyctl: daemon readiness failed");
  run_status_readiness_case (503,
      "{\"status\":\"not_ready\",\"reason\":\"unknown\"}", "",
      FALSE, "wyctl: daemon unavailable:");
}

static void
test_status_requires_daemon_url (void)
{
  gchar *argv[] = { WYL_TEST_WYCTL_PATH, "status", NULL };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (argv, &stdout_buf, &stderr_buf, &wait_status);

  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (stderr_buf);
  g_assert_nonnull (g_strstr_len (stderr_buf, -1, "wyctl: missing daemon URL"));
}

static void
test_status_rejects_invalid_daemon_url (void)
{
  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    "not-a-url",
    "status",
    NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (argv, &stdout_buf, &stderr_buf, &wait_status);

  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (stderr_buf);
  g_assert_nonnull (g_strstr_len (stderr_buf, -1, "wyctl: invalid daemon URL"));
}

static void
test_status_help_command_first (void)
{
  gchar *argv[] = { WYL_TEST_WYCTL_PATH, "status", "--help", NULL };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (argv, &stdout_buf, &stderr_buf, &wait_status);

  g_assert_true (wait_status_is_success (wait_status));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--daemon-url"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--readiness"));
  g_assert_cmpstr (stderr_buf, ==, "");
}

static void
test_policy_help (void)
{
  gchar *check_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "policy",
    "check",
    "--help",
    NULL,
  };
  gchar *explain_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "policy",
    "explain",
    "--help",
    NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (check_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_true (wait_status_is_success (wait_status));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--permission"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1,
      "1: policy check returned deny"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1,
      "4: the daemon denied the request by policy"));
  g_assert_cmpstr (stderr_buf, ==, "");

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (explain_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_true (wait_status_is_success (wait_status));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--resource"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1,
      "explain may report a valid deny"));
  g_assert_cmpstr (stderr_buf, ==, "");
}

static void
test_audit_help (void)
{
  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH,
    "audit",
    "query",
    "--help",
    NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_true (wait_status_is_success (wait_status));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--access-token-file"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--guard-timestamp"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--guard-loc-class"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--guard-risk"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "4: the daemon denied"));
  g_assert_cmpstr (stderr_buf, ==, "");
}

static void
test_service_token_help (void)
{
  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH,
    "auth",
    "service-token",
    "--help",
    NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (argv, &stdout_buf, &stderr_buf, &wait_status);

  g_assert_true (wait_status_is_success (wait_status));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--credential-file"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1,
      "6: authentication failed or is required"));
  g_assert_cmpstr (stderr_buf, ==, "");
}

static void
test_audit_validation (void)
{
  g_autofree gchar *token_path = NULL;
  g_autoptr (GError) error = NULL;
  gint fd = g_file_open_tmp ("wyctl-audit-token-XXXXXX", &token_path, &error);
  g_assert_no_error (error);
  g_assert_cmpint (fd, >=, 0);
  g_assert_true (g_close (fd, NULL));
  g_assert_true (g_file_set_contents (token_path, "token-1\n", -1, &error));
  g_assert_no_error (error);
  g_assert_cmpint (g_chmod (token_path, 0600), ==, 0);

  gchar *missing_daemon_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "audit",
    "query",
    "--access-token-file",
    token_path,
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "69",
    NULL,
  };
  gchar *invalid_daemon_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    "file:///tmp/wyrelog",
    "audit",
    "query",
    "--access-token-file",
    token_path,
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "69",
    NULL,
  };
  gchar *missing_timestamp_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    "http://127.0.0.1:1",
    "audit",
    "query",
    "--access-token-file",
    token_path,
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "69",
    NULL,
  };
  gchar *invalid_loc_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    "http://127.0.0.1:1",
    "audit",
    "query",
    "--access-token-file",
    token_path,
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "unknown",
    "--guard-risk",
    "69",
    NULL,
  };
  gchar *invalid_risk_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    "http://127.0.0.1:1",
    "audit",
    "query",
    "--access-token-file",
    token_path,
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "101",
    NULL,
  };
  gchar *invalid_limit_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    "http://127.0.0.1:1",
    "audit",
    "query",
    "--access-token-file",
    token_path,
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "69",
    "--limit",
    "0",
    NULL,
  };
  gchar *missing_token_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    "http://127.0.0.1:1",
    "audit",
    "query",
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "69",
    NULL,
  };
  gchar *extra_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    "http://127.0.0.1:1",
    "audit",
    "query",
    "--access-token-file",
    token_path,
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "69",
    "extra",
    NULL,
  };
  gchar *valid_scaffold_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    "http://127.0.0.1:1",
    "audit",
    "query",
    "--access-token-file",
    token_path,
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "69",
    "--filter",
    "decision=deny",
    "--limit",
    "10",
    NULL,
  };
  gchar *unknown_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "audit",
    "unknown",
    NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (missing_daemon_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1, "wyctl: missing daemon URL"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (invalid_daemon_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1, "wyctl: invalid daemon URL"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (missing_timestamp_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: invalid --guard-timestamp"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (invalid_loc_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: invalid --guard-loc-class"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (invalid_risk_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: invalid --guard-risk"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (invalid_limit_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1, "wyctl: invalid --limit"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (missing_token_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: missing --access-token-file"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (extra_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: unexpected audit query argument"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (valid_scaffold_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1, "wyctl: audit query failed"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (unknown_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: unknown audit command"));

  g_unlink (token_path);
}

static void
test_policy_validation (void)
{
  g_autofree gchar *token_path = NULL;
  g_autoptr (GError) error = NULL;
  gint fd = g_file_open_tmp ("wyctl-token-XXXXXX", &token_path, &error);
  g_assert_no_error (error);
  g_assert_cmpint (fd, >=, 0);
  g_assert_true (g_close (fd, NULL));
  g_assert_true (g_file_set_contents (token_path, "token-1\n", -1, &error));
  g_assert_no_error (error);
  g_assert_cmpint (g_chmod (token_path, 0600), ==, 0);

  g_autofree gchar *empty_token_path = NULL;
  fd = g_file_open_tmp ("wyctl-empty-token-XXXXXX", &empty_token_path, &error);
  g_assert_no_error (error);
  g_assert_cmpint (fd, >=, 0);
  g_assert_true (g_close (fd, NULL));

  g_autofree gchar *invalid_token_path = NULL;
  fd = g_file_open_tmp ("wyctl-invalid-token-XXXXXX", &invalid_token_path,
          &error);
  g_assert_no_error (error);
  g_assert_cmpint (fd, >=, 0);
  g_assert_true (g_close (fd, NULL));
  g_assert_true (g_file_set_contents (invalid_token_path, "token-1\nbad\n",
      -1, &error));
  g_assert_no_error (error);
  g_assert_cmpint (g_chmod (invalid_token_path, 0600), ==, 0);

  g_autofree gchar *nul_token_path = NULL;
  fd = g_file_open_tmp ("wyctl-nul-token-XXXXXX", &nul_token_path, &error);
  g_assert_no_error (error);
  g_assert_cmpint (fd, >=, 0);
  g_assert_true (g_close (fd, NULL));
  {
    const gchar token_with_nul[] = { 't', 'o', 'k', 'e', 'n', '\0', 'b' };
    g_assert_true (g_file_set_contents (nul_token_path, token_with_nul,
        sizeof token_with_nul, &error));
    g_assert_no_error (error);
    g_assert_cmpint (g_chmod (nul_token_path, 0600), ==, 0);
  }

  g_autofree gchar *leading_token_path = NULL;
  fd = g_file_open_tmp ("wyctl-leading-token-XXXXXX", &leading_token_path,
          &error);
  g_assert_no_error (error);
  g_assert_cmpint (fd, >=, 0);
  g_assert_true (g_close (fd, NULL));
  g_assert_true (g_file_set_contents (leading_token_path, "\ntoken-1\n", -1,
      &error));
  g_assert_no_error (error);
  g_assert_cmpint (g_chmod (leading_token_path, 0600), ==, 0);

  g_autofree gchar *trailing_blank_token_path = NULL;
  fd = g_file_open_tmp ("wyctl-trailing-token-XXXXXX",
          &trailing_blank_token_path, &error);
  g_assert_no_error (error);
  g_assert_cmpint (fd, >=, 0);
  g_assert_true (g_close (fd, NULL));
  g_assert_true (g_file_set_contents (trailing_blank_token_path,
      "token-1\n\n", -1, &error));
  g_assert_no_error (error);
  g_assert_cmpint (g_chmod (trailing_blank_token_path, 0600), ==, 0);

  g_autofree gchar *space_token_path = NULL;
  fd = g_file_open_tmp ("wyctl-space-token-XXXXXX", &space_token_path, &error);
  g_assert_no_error (error);
  g_assert_cmpint (fd, >=, 0);
  g_assert_true (g_close (fd, NULL));
  g_assert_true (g_file_set_contents (space_token_path, " token-1\n", -1,
      &error));
  g_assert_no_error (error);
  g_assert_cmpint (g_chmod (space_token_path, 0600), ==, 0);

  gchar *missing_resource_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "policy",
    "check",
    "--user",
    "alice",
    "--permission",
    "wr.audit.read",
    "--access-token-file",
    token_path,
    NULL,
  };
  gchar *missing_token_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "policy",
    "check",
    "--user",
    "alice",
    "--permission",
    "wr.audit.read",
    "--resource",
    "doc/42",
    NULL,
  };
  gchar *unreadable_token_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "policy",
    "check",
    "--user",
    "alice",
    "--permission",
    "wr.audit.read",
    "--resource",
    "doc/42",
    "--access-token-file",
    "/nonexistent/wyctl-token",
    NULL,
  };
  gchar *empty_token_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "policy",
    "check",
    "--user",
    "alice",
    "--permission",
    "wr.audit.read",
    "--resource",
    "doc/42",
    "--access-token-file",
    empty_token_path,
    NULL,
  };
  gchar *invalid_token_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "policy",
    "check",
    "--user",
    "alice",
    "--permission",
    "wr.audit.read",
    "--resource",
    "doc/42",
    "--access-token-file",
    invalid_token_path,
    NULL,
  };
  gchar *nul_token_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "policy",
    "check",
    "--user",
    "alice",
    "--permission",
    "wr.audit.read",
    "--resource",
    "doc/42",
    "--access-token-file",
    nul_token_path,
    NULL,
  };
  gchar *leading_token_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "policy",
    "check",
    "--user",
    "alice",
    "--permission",
    "wr.audit.read",
    "--resource",
    "doc/42",
    "--access-token-file",
    leading_token_path,
    NULL,
  };
  gchar *trailing_blank_token_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "policy",
    "check",
    "--user",
    "alice",
    "--permission",
    "wr.audit.read",
    "--resource",
    "doc/42",
    "--access-token-file",
    trailing_blank_token_path,
    NULL,
  };
  gchar *space_token_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "policy",
    "check",
    "--user",
    "alice",
    "--permission",
    "wr.audit.read",
    "--resource",
    "doc/42",
    "--access-token-file",
    space_token_path,
    NULL,
  };
  gchar *valid_scaffold_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "policy",
    "check",
    "--user",
    "alice",
    "--permission",
    "wr.audit.read",
    "--resource",
    "doc/42",
    "--access-token-file",
    token_path,
    NULL,
  };
  gchar *unknown_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "policy",
    "unknown",
    NULL,
  };
  gchar *extra_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "policy",
    "check",
    "--user",
    "alice",
    "--permission",
    "wr.audit.read",
    "--resource",
    "doc/42",
    "--access-token-file",
    token_path,
    "extra",
    NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (missing_resource_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1, "wyctl: missing --resource"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (missing_token_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: missing --access-token-file"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (unreadable_token_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  /* Updated diagnostic from the typed token-file safety helper. */
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: access token file not found"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (empty_token_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: empty access token file"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (invalid_token_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: invalid access token file"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (leading_token_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: invalid access token file"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (trailing_blank_token_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: invalid access token file"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (space_token_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: invalid access token file"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (nul_token_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: invalid access token file"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (valid_scaffold_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1, "wyctl: missing daemon URL"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (unknown_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: unknown policy command"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (extra_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: unexpected policy check argument"));

  g_unlink (token_path);
  g_unlink (empty_token_path);
  g_unlink (invalid_token_path);
  g_unlink (nul_token_path);
  g_unlink (leading_token_path);
  g_unlink (trailing_blank_token_path);
  g_unlink (space_token_path);
}

typedef struct
{
  GSocketListener *listener;
  GCancellable *cancel;
  const gchar *response_body;
  guint response_status;
  guint delay_us;
  gboolean stall_body;
  const gchar *create_path_before_response;
  gchar *request;
} PolicyCheckServer;

static gpointer
policy_check_server_thread (gpointer data)
{
  PolicyCheckServer *server = data;
  /*
   * The response below is written whether or not a request was captured, so
   * a connection that delivers nothing still lets the child succeed with
   * server->request left NULL -- which is how this raced in CI while every
   * earlier assertion in run_policy_decision_case passed. Keep accepting
   * until one connection actually delivers a request, and accumulate until
   * the header terminator arrives rather than trusting a single read to
   * return the whole thing.
   */
  gchar buffer[4096];
  gsize filled = 0;
  g_autoptr (GSocketConnection) conn = NULL;
  GInputStream *input = NULL;
  GOutputStream *output = NULL;
  while (filled == 0) {
    g_autoptr (GError) error = NULL;
    g_clear_object (&conn);
    conn = g_socket_listener_accept (server->listener, NULL, server->cancel,
            &error);
    if (conn == NULL)
      return NULL;
    input = g_io_stream_get_input_stream (G_IO_STREAM (conn));
    output = g_io_stream_get_output_stream (G_IO_STREAM (conn));
    while (filled < sizeof buffer - 1) {
      gssize n = g_input_stream_read (input, buffer + filled,
              sizeof buffer - 1 - filled, NULL, NULL);
      if (n <= 0)
        break;
      filled += (gsize) n;
      buffer[filled] = '\0';
      if (strstr (buffer, "\r\n\r\n") != NULL)
        break;
    }
  }
  buffer[filled] = '\0';
  server->request = g_strdup (buffer);
  if (server->create_path_before_response != NULL)
    g_assert_true (g_file_set_contents (server->create_path_before_response,
        "existing token", -1, NULL));
  if (server->delay_us > 0 && !server->stall_body)
    g_usleep (server->delay_us);

  guint status = server->response_status != 0 ? server->response_status : 200;
  const gchar *reason = status == 400 ? "Bad Request" :
      status == 401 ? "Unauthorized" : status == 403 ? "Forbidden" :
      status == 302 ? "Found" :
      status == 503 ? "Service Unavailable" : "OK";
  g_autofree gchar *response =
      g_strdup_printf ("HTTP/1.1 %u %s\r\nContent-Type: application/json\r\n"
          "Content-Length: %" G_GSIZE_FORMAT "\r\n\r\n%s",
          status, reason,
          strlen (server->response_body), server->response_body);
  if (server->stall_body) {
    gsize header_len = (gsize) (strstr (response, "\r\n\r\n") + 4 - response);
    (void) g_output_stream_write_all (output, response, header_len, NULL,
        NULL, NULL);
    (void) g_output_stream_flush (output, NULL, NULL);
    g_usleep (server->delay_us);
  } else {
    (void) g_output_stream_write_all (output, response, strlen (response),
        NULL, NULL, NULL);
  }
  (void) g_io_stream_close (G_IO_STREAM (conn), NULL, NULL);
  return NULL;
}

static gchar *
listen_url_for_policy_server (GSocketListener **out_listener)
{
  g_autoptr (GError) error = NULL;
  g_autoptr (GSocketListener) listener = g_socket_listener_new ();
  g_autoptr (GInetAddress) address =
      g_inet_address_new_loopback (G_SOCKET_FAMILY_IPV4);
  g_autoptr (GSocketAddress) socket_address =
      g_inet_socket_address_new (address, 0);
  g_autoptr (GSocketAddress) effective_address = NULL;

  g_assert_true (g_socket_listener_add_address (listener, socket_address,
      G_SOCKET_TYPE_STREAM, G_SOCKET_PROTOCOL_TCP, NULL, &effective_address,
      &error));
  g_assert_no_error (error);

  guint16 port =
      g_inet_socket_address_get_port (G_INET_SOCKET_ADDRESS
            (effective_address));
  *out_listener = g_steal_pointer (&listener);
  return g_strdup_printf ("http://127.0.0.1:%u", port);
}

static void
run_policy_decision_response_case (const gchar *command, const gchar *response_body,
    guint response_status, const gchar *expected_output,
    gint expected_exit_status, const gchar *expected_stderr, guint delay_us,
    const gchar *timeout_ms, gboolean stall_body)
{
  g_autofree gchar *token_path = NULL;
  g_autoptr (GError) error = NULL;
  gint fd = g_file_open_tmp ("wyctl-policy-token-XXXXXX", &token_path, &error);
  g_assert_no_error (error);
  g_assert_cmpint (fd, >=, 0);
  g_assert_true (g_close (fd, NULL));
  g_assert_true (g_file_set_contents (token_path, "token-1\n", -1, &error));
  g_assert_no_error (error);
  g_assert_cmpint (g_chmod (token_path, 0600), ==, 0);

  g_autoptr (GSocketListener) listener = NULL;
  g_autofree gchar *daemon_url = listen_url_for_policy_server (&listener);
  g_autoptr (GCancellable) accept_cancel = g_cancellable_new ();
  PolicyCheckServer server = {
    .listener = listener,
    .cancel = accept_cancel,
    .response_body = response_body,
    .response_status = response_status,
    .delay_us = delay_us,
    .stall_body = stall_body,
  };
  GThread *server_thread = g_thread_new ("policy-check",
          policy_check_server_thread, &server);
  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    daemon_url,
    "--timeout-ms",
    (gchar *) timeout_ms,
    "policy",
    (gchar *) command,
    "--user",
    "alice",
    "--permission",
    "wr.audit.read",
    "--resource",
    "doc/42",
    "--access-token-file",
    token_path,
    NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (argv, &stdout_buf, &stderr_buf, &wait_status);
  stop_test_server (server_thread, accept_cancel);

  g_assert_true (WIFEXITED (wait_status));
  g_assert_cmpint (WEXITSTATUS (wait_status), ==, expected_exit_status);
  g_assert_cmpstr (stdout_buf, ==, expected_output);
  g_assert_cmpstr (stderr_buf, ==, expected_stderr);
  g_assert_nonnull (server.request);
  g_assert_nonnull (g_strstr_len (server.request, -1, "POST /decide?"));
  g_assert_nonnull (g_strstr_len (server.request, -1, "user=alice"));
  g_assert_nonnull (g_strstr_len (server.request, -1, "perm=wr.audit.read"));
  g_assert_nonnull (g_strstr_len (server.request, -1,
      "session_token=doc%2F42"));
  g_assert_nonnull (g_strstr_len (server.request, -1, "tenant=__wr_default"));
  g_assert_nonnull (g_strstr_len (server.request, -1,
      "Authorization: Bearer token-1"));

  g_free (server.request);
  g_unlink (token_path);
}

static void
run_policy_decision_case (const gchar *command, const gchar *response_body,
    guint status, const gchar *out, gint exit_status, const gchar *err,
    guint delay_us, const gchar *timeout_ms)
{
  run_policy_decision_response_case (command, response_body, status, out,
      exit_status, err, delay_us, timeout_ms, FALSE);
}

static void
test_policy_check (void)
{
  run_policy_decision_response_case ("check",
      "{\"decision\":1,\"deny_reason\":null,\"deny_origin\":null}",
      200, "", 5, "wyctl: policy check failed: decision_request_failed\n",
      1500 * 1000, "1000", TRUE);
  run_policy_decision_case
    ("check", "{\"decision\":1,\"deny_reason\":null,\"deny_origin\":null}",
      200, "allow\n", 0, "", 0, "1000");
  run_policy_decision_case ("check",
      "{\"decision\":0,\"deny_reason\":\"missing_grant\","
      "\"deny_origin\":\"policy\"}", 200, "deny\n", 1, "", 0,
      "1000");
  /* This case asserts that the server recorded the request, so the child
   * needs a budget to connect and send on a contended runner: the client's
   * deadline starts before it connects and cancels the whole request, so a
   * 50 ms budget expired mid-connect under load and left nothing to record.
   * Give it the same 1000 ms the success cases assume and make the server
   * the slow side: it records the request first and only then delays past
   * that deadline. */
  run_policy_decision_case ("check",
      "{\"decision\":1,\"deny_reason\":null,\"deny_origin\":null}",
      200, "", 5, "wyctl: policy check failed: decision_request_failed\n",
      1500 * 1000, "1000");
  run_policy_decision_case ("explain",
      "{\"decision\":0,\"deny_reason\":\"missing_grant\","
      "\"deny_origin\":\"policy\"}", 200,
      "deny\nreason=missing_grant\norigin=policy\n", 0, "", 0, "1000");
  run_policy_decision_case ("check", " { \"error\" : \"decide_denied\" } ",
      403, "", 4, "wyctl: policy check failed: decide_denied\n", 0,
      "1000");
  run_policy_decision_case ("check",
      "{\"er\\u0072or\":\"decide_denied\"}", 403, "", 4,
      "wyctl: policy check failed: decision_request_failed\n", 0, "1000");
  run_policy_decision_case ("explain", "{\"error\":\"decide_denied\"}",
      403, "", 4, "wyctl: policy explain failed: decide_denied\n", 0,
      "1000");
  run_policy_decision_case ("check", "{}", 200, "", 3,
      "wyctl: policy check failed: decision_request_failed\n", 0, "1000");
  run_policy_decision_case ("check",
      "{\"details\":{\"error\":\"nested_denial\"},"
      "\"metadata\":[true,7.5,null,{\"source\":\"policy\"}],"
      "\"error\":\"decide_denied\"}", 403, "", 4,
      "wyctl: policy check failed: decision_request_failed\n", 0, "1000");
  run_policy_decision_case ("check",
      "{\"details\":{\"error\":\"nested_denial\"}}", 403, "", 4,
      "wyctl: policy check failed: decision_request_failed\n", 0, "1000");
  run_policy_decision_case ("check",
      "{\"error\":\"decide_denied\",\"error\":\"other_denial\"}",
      403, "", 4,
      "wyctl: policy check failed: decision_request_failed\n", 0, "1000");
  run_policy_decision_case ("check",
      "{\"error\":\"decide_denied\",\"er\\u0072or\":\"other_denial\"}",
      403, "", 4,
      "wyctl: policy check failed: decision_request_failed\n", 0, "1000");
  run_policy_decision_case ("check",
      "{\"metadata\":\"\\uD800\",\"error\":\"decide_denied\"}",
      403, "", 4,
      "wyctl: policy check failed: decision_request_failed\n", 0, "1000");
  run_policy_decision_case ("check",
      "{\"error\"\v:\"decide_denied\"}", 403, "", 4,
      "wyctl: policy check failed: decision_request_failed\n", 0, "1000");
  run_policy_decision_case ("check",
      "{\"metadata\":\"value\"\f,\"error\":\"decide_denied\"}",
      403, "", 4,
      "wyctl: policy check failed: decision_request_failed\n", 0, "1000");
}

static gchar *write_token_with_mode (const gchar * contents, mode_t mode);

/* Run `wyctl policy COMMAND --permission PERM' with EXTRA arguments
 * against a server answering BODY; return the request it recorded. */
static gchar *
run_policy_decision_with_args (const gchar *command, const gchar *perm,
    const gchar *const *extra, const gchar *body, gint *out_exit,
    gchar **out_stdout, gchar **out_stderr)
{
  g_autofree gchar *token_path = write_token_with_mode ("token-1", 0600);
  g_autoptr (GSocketListener) listener = NULL;
  g_autofree gchar *daemon_url = listen_url_for_policy_server (&listener);
  g_autoptr (GCancellable) cancel = g_cancellable_new ();
  PolicyCheckServer server = {
    .listener = listener, .cancel = cancel, .response_body = body,
    .response_status = 200,
  };
  GThread *thread = g_thread_new ("policy-guard", policy_check_server_thread,
          &server);
  g_autoptr (GPtrArray) argv = g_ptr_array_new ();
  const gchar *fixed[] = {
    WYL_TEST_WYCTL_PATH, "--daemon-url", daemon_url, "--timeout-ms", "2000",
    "policy", command, "--user", "alice", "--permission", perm,
    "--resource", "__wr_default", "--access-token-file", token_path,
  };
  for (gsize i = 0; i < G_N_ELEMENTS (fixed); i++)
    g_ptr_array_add (argv, (gpointer) fixed[i]);
  for (const gchar *const *arg = extra; arg != NULL && *arg != NULL; arg++)
    g_ptr_array_add (argv, (gpointer) *arg);
  g_ptr_array_add (argv, NULL);
  run_child ((gchar **) argv->pdata, out_stdout, out_stderr, out_exit);
  stop_test_server (thread, cancel);
  g_unlink (token_path);
  return server.request;
}

#define CATALOGUE_NOT_ARMED_BODY \
  "{\"decision\":0,\"deny_reason\":\"not_armed\"," \
  "\"deny_origin\":\"perm_state\"}"

/*
 * #1320: a guard-catalogue permission such as wr.audit.read is decided by
 * the request guard and has no armed state, but policy explain sent no
 * guard, so it always printed reason=not_armed even while the route
 * allowed.  The guard options now reach /decide as a route sends them.
 */
static void
test_policy_decision_sends_guard (void)
{
  static const gchar *const guard[] = {
    "--guard-timestamp", "123", "--guard-loc-class", "trusted",
    "--guard-risk", "29", NULL,
  };
  static const gchar *const commands[] = { "check", "explain" };
  for (gsize i = 0; i < G_N_ELEMENTS (commands); i++) {
    gint wait_status = 0;
    g_autofree gchar *out = NULL;
    g_autofree gchar *err = NULL;
    g_autofree gchar *request = run_policy_decision_with_args (commands[i],
            "wr.audit.read", guard, "{\"decision\":1,\"deny_reason\":null,"
            "\"deny_origin\":null}", &wait_status, &out, &err);
    g_assert_true (WIFEXITED (wait_status));
    g_assert_cmpint (WEXITSTATUS (wait_status), ==, 0);
    g_assert_cmpstr (out, ==, "allow\n");
    g_assert_cmpstr (err, ==, "");
    g_assert_nonnull (request);
    g_assert_nonnull (strstr (request, "guard_timestamp=123"));
    g_assert_nonnull (strstr (request, "guard_loc_class=trusted"));
    g_assert_nonnull (strstr (request, "guard_risk=29"));
  }
}

/* Without the guard options no guard is sent, as before. */
static void
test_policy_decision_without_guard_sends_none (void)
{
  gint wait_status = 0;
  g_autofree gchar *out = NULL;
  g_autofree gchar *err = NULL;
  g_autofree gchar *request = run_policy_decision_with_args ("check",
          "wr.datalog.query", NULL, "{\"decision\":1,\"deny_reason\":null,"
          "\"deny_origin\":null}", &wait_status, &out, &err);
  g_assert_cmpint (WEXITSTATUS (wait_status), ==, 0);
  g_assert_nonnull (request);
  g_assert_null (strstr (request, "guard_"));
}

/*
 * #1320: for a catalogue permission a not_armed answer can only mean the
 * guard was absent or unmet, since armed/3 arms these from the guard
 * alone.  explain names that cause, and says how to supply a guard when
 * none was given.
 */
static void
test_policy_explain_catalogue_names_guard (void)
{
  static const gchar *const guard[] = {
    "--guard-timestamp", "123", "--guard-loc-class", "public",
    "--guard-risk", "99", NULL,
  };
  const gchar *const *cases[] = { NULL, guard };
  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++) {
    gint wait_status = 0;
    g_autofree gchar *out = NULL;
    g_autofree gchar *err = NULL;
    g_autofree gchar *request = run_policy_decision_with_args ("explain",
            "wr.audit.read", cases[i], CATALOGUE_NOT_ARMED_BODY, &wait_status,
            &out, &err);
    g_assert_true (WIFEXITED (wait_status));
    g_assert_cmpint (WEXITSTATUS (wait_status), ==, 0);
    g_assert_nonnull (request);
    g_assert_cmpstr (out, ==, "deny\nreason=guard_unsatisfied\n"
        "origin=request_guard\n");
    if (cases[i] == NULL)
      g_assert_cmpstr (err, ==, "wyctl: wr.audit.read is decided by the "
          "request guard; pass --guard-timestamp, --guard-loc-class and "
          "--guard-risk to evaluate it as a route does\n");
    else
      g_assert_cmpstr (err, ==, "");
  }

  /* A permission outside the catalogue keeps the daemon's words. */
  gint wait_status = 0;
  g_autofree gchar *out = NULL;
  g_autofree gchar *err = NULL;
  g_autofree gchar *request = run_policy_decision_with_args ("explain",
          "wr.datalog.query", NULL, CATALOGUE_NOT_ARMED_BODY, &wait_status,
          &out, &err);
  g_assert_cmpint (WEXITSTATUS (wait_status), ==, 0);
  g_assert_cmpstr (out, ==, "deny\nreason=not_armed\norigin=perm_state\n");
  g_assert_cmpstr (err, ==, "");
}

/* A partial or invalid guard is refused before any request. */
static void
test_policy_decision_guard_requires_all_three (void)
{
  static const gchar *const partial[] = {
    "--guard-timestamp", "123", NULL,
  };
  static const gchar *const bad_risk[] = {
    "--guard-timestamp", "123", "--guard-loc-class", "trusted",
    "--guard-risk", "101", NULL,
  };
  static const struct
  {
    const gchar *const *args;
    const gchar *err;
  } cases[] = {
    {partial, "wyctl: --guard-timestamp, --guard-loc-class and --guard-risk "
     "must be given together\n"},
    {bad_risk, "wyctl: invalid --guard-risk\n"},
  };
  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++) {
    g_autofree gchar *token_path = write_token_with_mode ("token-1", 0600);
    g_autoptr (GPtrArray) argv = g_ptr_array_new ();
    const gchar *fixed[] = {
      WYL_TEST_WYCTL_PATH, "--daemon-url", "http://127.0.0.1:1", "policy",
      "explain", "--user", "alice", "--permission", "wr.audit.read",
      "--resource", "__wr_default", "--access-token-file", token_path,
    };
    for (gsize j = 0; j < G_N_ELEMENTS (fixed); j++)
      g_ptr_array_add (argv, (gpointer) fixed[j]);
    for (const gchar *const *arg = cases[i].args; *arg != NULL; arg++)
      g_ptr_array_add (argv, (gpointer) *arg);
    g_ptr_array_add (argv, NULL);
    gint wait_status = 0;
    g_autofree gchar *out = NULL;
    g_autofree gchar *err = NULL;
    run_child ((gchar **) argv->pdata, &out, &err, &wait_status);
    g_unlink (token_path);
    g_assert_cmpint (WEXITSTATUS (wait_status), ==, 2);
    g_assert_cmpstr (out, ==, "");
    g_assert_cmpstr (err, ==, cases[i].err);
  }
}

static void
test_policy_check_connection_failure (void)
{
  g_autofree gchar *token_path = NULL;
  g_autoptr (GError) error = NULL;
  gint fd = g_file_open_tmp ("wyctl-policy-token-XXXXXX", &token_path,
          &error);
  g_assert_no_error (error);
  g_assert_cmpint (fd, >=, 0);
  g_assert_true (g_close (fd, NULL));
  g_assert_true (g_file_set_contents (token_path, "token-1\n", -1, &error));
  g_assert_no_error (error);
  g_assert_cmpint (g_chmod (token_path, 0600), ==, 0);

  g_autoptr (GSocketListener) listener = NULL;
  g_autofree gchar *daemon_url = listen_url_for_policy_server (&listener);
  g_socket_listener_close (listener);

  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    daemon_url,
    "--timeout-ms",
    "1000",
    "policy",
    "check",
    "--user",
    "alice",
    "--permission",
    "wr.audit.read",
    "--resource",
    "doc/42",
    "--access-token-file",
    token_path,
    NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (argv, &stdout_buf, &stderr_buf, &wait_status);

  g_assert_true (WIFEXITED (wait_status));
  g_assert_cmpint (WEXITSTATUS (wait_status), ==, 5);
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_cmpstr (stderr_buf, ==,
      "wyctl: policy check failed: decision_request_failed\n");
  g_unlink (token_path);
}

static void
run_audit_query_case (const gchar *response_body, guint response_status,
    const gchar *expected_output, gint expected_exit_status,
    const gchar *expected_stderr, guint delay_us, const gchar *timeout_ms,
    const gchar *limit)
{
  g_autofree gchar *token_path = NULL;
  g_autoptr (GError) error = NULL;
  gint fd = g_file_open_tmp ("wyctl-audit-token-XXXXXX", &token_path, &error);
  g_assert_no_error (error);
  g_assert_cmpint (fd, >=, 0);
  g_assert_true (g_close (fd, NULL));
  g_assert_true (g_file_set_contents (token_path, "token-1\n", -1, &error));
  g_assert_no_error (error);
  g_assert_cmpint (g_chmod (token_path, 0600), ==, 0);

  g_autoptr (GSocketListener) listener = NULL;
  g_autofree gchar *daemon_url = listen_url_for_policy_server (&listener);
  g_autoptr (GCancellable) accept_cancel = g_cancellable_new ();
  PolicyCheckServer server = {
    .listener = listener,
    .cancel = accept_cancel,
    .response_body = response_body,
    .response_status = response_status,
    .delay_us = delay_us,
  };
  GThread *server_thread = g_thread_new ("audit-query",
          policy_check_server_thread, &server);
  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    daemon_url,
    "--timeout-ms",
    (gchar *) timeout_ms,
    "audit",
    "query",
    "--access-token-file",
    token_path,
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "69",
    "--filter",
    "decision=deny",
    "--limit",
    (gchar *) limit,
    NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (argv, &stdout_buf, &stderr_buf, &wait_status);
  stop_test_server (server_thread, accept_cancel);

  g_assert_true (WIFEXITED (wait_status));
  g_assert_cmpint (WEXITSTATUS (wait_status), ==, expected_exit_status);
  g_assert_cmpstr (stdout_buf, ==, expected_output);
  g_assert_cmpstr (stderr_buf, ==, expected_stderr);
  g_assert_nonnull (server.request);
  g_assert_nonnull (g_strstr_len (server.request, -1, "GET /audit/events?"));
  g_assert_nonnull (g_strstr_len (server.request, -1, "tenant=__wr_default"));
  g_assert_nonnull (g_strstr_len (server.request, -1, "guard_timestamp=123"));
  g_assert_nonnull (g_strstr_len (server.request, -1,
      "guard_loc_class=public"));
  g_assert_nonnull (g_strstr_len (server.request, -1, "guard_risk=69"));
  g_assert_nonnull (g_strstr_len (server.request, -1,
      "filter=decision%3Ddeny"));
  g_assert_null (g_strstr_len (server.request, -1, "session_token="));
  g_assert_nonnull (g_strstr_len (server.request, -1,
      "Authorization: Bearer token-1"));

  g_free (server.request);
  g_unlink (token_path);
}

static void
test_audit_query (void)
{
  run_audit_query_case
    ("[{\"id\":\"018f3f9b-7f4d-7a2e-8a51-467a0bc7d001\","
      "\"created_at_us\":1234567,"
      "\"subject_id\":\"ali\\nce\","
      "\"action\":\"read\","
      "\"resource_id\":\"doc/42\","
      "\"deny_reason\":null,"
      "\"deny_origin\":null,"
      "\"request_id\":null,"
      "\"decision\":1},"
      "{\"id\":\"018f3f9b-7f4d-7a2e-8a51-467a0bc7d002\","
      "\"created_at_us\":1234568,"
      "\"subject_id\":\"bob\","
      "\"action\":\"write\","
      "\"resource_id\":\"doc/43\","
      "\"deny_reason\":\"missing_grant\","
      "\"deny_origin\":\"policy\","
      "\"request_id\":\"req-audit\","
      "\"decision\":0}]", 200,
      "[{\"id\":\"018f3f9b-7f4d-7a2e-8a51-467a0bc7d001\","
      "\"created_at_us\":1234567,"
      "\"subject_id\":\"ali\\nce\","
      "\"action\":\"read\","
      "\"resource_id\":\"doc/42\","
      "\"deny_reason\":null,"
      "\"deny_origin\":null,"
      "\"request_id\":null," "\"decision\":1}]\n", 0, "", 0,
      "1000", "1");
  run_audit_query_case ("[]", 200, "[]\n", 0, "", 0, "1000", "100");
  /* Same budget rule as the policy-check timeout case: the server records
   * the request, then delays past the client's 1000 ms deadline. */
  run_audit_query_case ("[]", 200, "", 5,
      "wyctl: audit query failed: audit_query_failed\n", 1500 * 1000,
      "1000", "100");
  run_audit_query_case ("{\"error\":\"audit_denied\"}", 403, "", 4,
      "wyctl: audit query failed: audit_denied\n", 0, "1000", "100");
  run_audit_query_case ("{}", 302, "", 5,
      "wyctl: audit query failed: audit_query_failed\n", 0, "1000", "100");
}

typedef struct
{
  GSocketListener *listener;
  GCancellable *cancel;
  guint status;
  const gchar *body;
  /* Wait this long after reading the request before answering.  With
   * headers_first the status line and headers go out at once and only the
   * body waits, so the client is cancelled mid-response (#1324). */
  guint delay_ms;
  gboolean headers_first;
  /* One more response header line, without its CRLF, or NULL. */
  const gchar *extra_header;
  gchar *request;
} PolicyMutationServer;

/* One daemon answer to a policy mutation and what wyctl must make of it.
 * status 0 means nothing listens at the daemon URL. */
typedef struct
{
  guint status;
  const gchar *body;
  const gchar *token;
  gint expected_exit;
  const gchar *expected_code;
  /* The daemon may have applied the change: wyctl adds its outcome hint. */
  gboolean expect_hint;
  /* Answer this late; the command then runs with --timeout-ms 500. */
  guint delay_ms;
  gboolean headers_first;
} PolicyMutationErrorCase;

/*
 * #1323: the policy mutation commands printed one fixed string per client
 * error class, so every 403 read policy_mutation_denied whether the daemon
 * refused the caller (policy_denied), the tenant (tenant_denied) or the
 * mutation itself.  wyctl now prints the daemon's code and keeps the fixed
 * string only as the fallback for a body without one.  The codes chosen for
 * 400 and 401 differ from those fallbacks, so a helper that ignored the
 * daemon on those statuses would fail here.  Exit codes are unchanged.
 */
static const PolicyMutationErrorCase policy_mutation_error_cases[] = {
  {403, "{\"error\":\"policy_denied\"}", NULL, 4, "policy_denied",
   FALSE, 0, FALSE},
  {403, "{\"error\":\"tenant_denied\"}", NULL, 4, "tenant_denied",
   FALSE, 0, FALSE},
  {403, "{\"error\":\"policy_mutation_denied\"}", NULL, 4,
   "policy_mutation_denied", FALSE, 0, FALSE},
  {403, "{}", NULL, 4, "policy_mutation_denied", FALSE, 0, FALSE},
  {403, "{\"error\":\"Policy-Denied\"}", NULL, 4, "policy_mutation_denied",
   FALSE, 0, FALSE},
  {409, "{\"error\":\"tenant_sealed\"}", NULL, 4, "tenant_sealed",
   FALSE, 0, FALSE},
  {400, "{\"error\":\"invalid_policy_auth\"}", NULL, 3, "invalid_policy_auth",
   FALSE, 0, FALSE},
  {400, "{}", NULL, 3, "invalid_policy_mutation", FALSE, 0, FALSE},
  {401, "{\"error\":\"tenant_invalid\"}", NULL, 6, "tenant_invalid",
   FALSE, 0, FALSE},
  {401, "{}", NULL, 6, "policy_auth_required", FALSE, 0, FALSE},
  {500, "{\"error\":\"policy_write_cleanup_failed\"}", NULL, 5,
   "policy_write_cleanup_failed", TRUE, 0, FALSE},
  {500, "{}", NULL, 5, "policy_mutation_failed", TRUE, 0, FALSE},
  /* A code containing the bearer token is withheld by the client. */
  {403, "{\"error\":\"x_scrubsecret\"}", "scrubsecret", 4,
   "policy_mutation_denied", FALSE, 0, FALSE},
  {0, NULL, NULL, 5, "policy_mutation_failed", TRUE, 0, FALSE},
};

/*
 * #1324: these commands sent without the client's timeout, so a daemon that
 * accepted the request and never answered held wyctl indefinitely.  The
 * daemon answers 403 well after the 500 ms budget: before the fix wyctl
 * waited for it and exited 4 with policy_denied, so the exit status alone
 * proves the request was abandoned in time, and the server's captured
 * request proves it got there rather than being refused.  When the 403
 * headers arrive before the stall the refusal is known, so no hint.
 */
static const PolicyMutationErrorCase policy_mutation_timeout_cases[] = {
  {403, "{\"error\":\"policy_denied\"}", NULL, 5, "policy_mutation_failed",
   TRUE, 2000, FALSE},
  {403, "{\"error\":\"policy_denied\"}", NULL, 5, "policy_mutation_failed",
   FALSE, 2000, TRUE},
};

static void
assert_policy_mutation_error (const gchar *command,
    const PolicyMutationErrorCase *error_case, gint wait_status,
    const gchar *stdout_buf, const gchar *stderr_buf)
{
  g_autofree gchar *hint = g_strcmp0 (command, "permission-transition") == 0
      ? g_strdup ("wyctl: the transition outcome is unknown; the subject's "
          "`wyctl policy explain` shows whether the permission is armed, and "
          "repeating an applied transition fails with "
          "invalid_policy_mutation\n")
      : g_strdup_printf ("wyctl: the policy %s outcome is unknown; repeating "
          "the same command is safe\n", command);
  g_autofree gchar *expected_stderr =
      g_strdup_printf ("wyctl: policy %s failed: %s\n%s", command,
          error_case->expected_code, error_case->expect_hint ? hint : "");
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpint (WEXITSTATUS (wait_status), ==, error_case->expected_exit);
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_cmpstr (stderr_buf, ==, expected_stderr);
}

/* Sleep in short steps so that stop_test_server's cancel ends a long
 * delay at once instead of holding the join for its full length. */
static void
policy_mutation_server_wait (const PolicyMutationServer *server)
{
  /* Wait against the clock, not a count of sleeps: each g_usleep may
   * overshoot, which on macOS doubled a 61 s delay past the 120 s budget
   * of the long-request cases (#1327). */
  gint64 deadline = g_get_monotonic_time () + (gint64) server->delay_ms
      * 1000;
  while (g_get_monotonic_time () < deadline) {
    if (g_cancellable_is_cancelled (server->cancel))
      return;
    g_usleep (10 * 1000);
  }
}

static gpointer
policy_mutation_server_thread (gpointer data)
{
  PolicyMutationServer *server = data;
  gchar buffer[8192];
  gsize have = 0;
  g_autoptr (GSocketConnection) conn = NULL;
  GOutputStream *output = NULL;
  /* A connection that delivers nothing must not be answered as if it had
   * carried the request: keep accepting until one does. */
  while (have == 0) {
    g_autoptr (GError) error = NULL;
    g_clear_object (&conn);
    conn = g_socket_listener_accept (server->listener, NULL, server->cancel,
            &error);
    if (conn == NULL)
      return NULL;
    GInputStream *input = g_io_stream_get_input_stream (G_IO_STREAM (conn));
    output = g_io_stream_get_output_stream (G_IO_STREAM (conn));
    /* Read until the headers and the Content-Length body have both
     * arrived: a client may send the body in a separate segment. */
    while (have < sizeof buffer - 1) {
      gssize n = g_input_stream_read (input, buffer + have,
              sizeof buffer - 1 - have, NULL, NULL);
      if (n <= 0)
        break;
      have += (gsize) n;
      buffer[have] = '\0';
      const gchar *end = strstr (buffer, "\r\n\r\n");
      if (end == NULL)
        continue;
      const gchar *length = g_strstr_len (buffer, end - buffer,
              "Content-Length:");
      if (length == NULL)
        length = g_strstr_len (buffer, end - buffer, "content-length:");
      gsize want = length != NULL
          ? (gsize) g_ascii_strtoull (length + strlen ("Content-Length:"),
              NULL, 10) : 0;
      if (have >= (gsize) (end + 4 - buffer) + want)
        break;
    }
  }
  server->request = g_strndup (buffer, have);

  const gchar *body = server->body != NULL ? server->body : "{}";
  g_autofree gchar *response =
      g_strdup_printf ("HTTP/1.1 %u OK\r\nContent-Type: application/json\r\n"
          "%s%sContent-Length: %" G_GSIZE_FORMAT "\r\n\r\n%s",
          server->status,
          server->extra_header != NULL ? server->extra_header : "",
          server->extra_header != NULL ? "\r\n" : "", strlen (body), body);
  gsize split = 0;
  if (server->headers_first) {
    split = (gsize) (strstr (response, "\r\n\r\n") + 4 - response);
    (void) g_output_stream_write_all (output, response, split, NULL, NULL,
        NULL);
    (void) g_output_stream_flush (output, NULL, NULL);
  }
  policy_mutation_server_wait (server);
  (void) g_output_stream_write_all (output, response + split,
      strlen (response) - split, NULL, NULL, NULL);
  (void) g_io_stream_close (G_IO_STREAM (conn), NULL, NULL);
  return NULL;
}

static void
test_policy_permission_help (void)
{
  gchar *grant_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "policy",
    "permission-grant",
    "--help",
    NULL,
  };
  gchar *revoke_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "policy",
    "permission-revoke",
    "--help",
    NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (grant_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_true (wait_status_is_success (wait_status));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--subject"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--perm"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--scope"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--access-token-file"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--guard-timestamp"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--guard-loc-class"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--guard-risk"));
  g_assert_null (g_strstr_len (stdout_buf, -1, "--tenant"));
  g_assert_null (g_strstr_len (stdout_buf, -1, "--access-token "));
  g_assert_cmpstr (stderr_buf, ==, "");

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (revoke_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_true (wait_status_is_success (wait_status));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--subject"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--perm"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--scope"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--access-token-file"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--guard-timestamp"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--guard-loc-class"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--guard-risk"));
  g_assert_null (g_strstr_len (stdout_buf, -1, "--tenant"));
  g_assert_null (g_strstr_len (stdout_buf, -1, "--access-token "));
  g_assert_cmpstr (stderr_buf, ==, "");
}

static void
run_policy_permission_success_case (const gchar *command, const gchar *path)
{
  gboolean transition = g_strcmp0 (command, "permission-transition") == 0;
  g_autofree gchar *token_path = NULL;
  g_autoptr (GError) error = NULL;
  gint fd = g_file_open_tmp ("wyctl-policy-perm-token-XXXXXX", &token_path,
          &error);
  g_assert_no_error (error);
  g_assert_cmpint (fd, >=, 0);
  g_assert_true (g_close (fd, NULL));
  g_assert_true (g_file_set_contents (token_path, "token-1\n", -1, &error));
  g_assert_no_error (error);
  g_assert_cmpint (g_chmod (token_path, 0600), ==, 0);

  g_autoptr (GSocketListener) listener = NULL;
  g_autofree gchar *daemon_url = listen_url_for_policy_server (&listener);
  g_autoptr (GCancellable) accept_cancel = g_cancellable_new ();
  PolicyMutationServer server = {
    .listener = listener,
    .cancel = accept_cancel,
    .status = 200,
    .body = "{}",
  };
  GThread *server_thread = g_thread_new ("policy-mutation",
          policy_mutation_server_thread, &server);
  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    daemon_url,
    "--timeout-ms",
    "1000",
    "policy",
    (gchar *) command,
    "--subject",
    "alice",
    "--perm",
    "wr.audit.read",
    "--scope",
    "tenant/a",
    "--access-token-file",
    token_path,
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "69",
    transition ? "--event" : NULL,
    transition ? "grant" : NULL,
    NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (argv, &stdout_buf, &stderr_buf, &wait_status);
  stop_test_server (server_thread, accept_cancel);

  g_assert_true (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "ok\n");
  g_assert_cmpstr (stderr_buf, ==, "");
  g_assert_nonnull (server.request);
  g_autofree gchar *expected_request_line = g_strdup_printf ("POST %s?", path);
  g_assert_nonnull (g_strstr_len (server.request, -1, expected_request_line));
  g_assert_nonnull (g_strstr_len (server.request, -1, "subject=alice"));
  g_assert_nonnull (g_strstr_len (server.request, -1, "perm=wr.audit.read"));
  g_assert_nonnull (g_strstr_len (server.request, -1, "scope=tenant%2Fa"));
  g_assert_nonnull (g_strstr_len (server.request, -1, "tenant=__wr_default"));
  g_assert_nonnull (g_strstr_len (server.request, -1, "guard_timestamp=123"));
  g_assert_nonnull (g_strstr_len (server.request, -1,
      "guard_loc_class=public"));
  g_assert_nonnull (g_strstr_len (server.request, -1, "guard_risk=69"));
  if (transition)
    g_assert_nonnull (g_strstr_len (server.request, -1, "event=grant"));
  else
    g_assert_null (g_strstr_len (server.request, -1, "event="));
  g_assert_null (g_strstr_len (server.request, -1, "session_token="));
  g_assert_nonnull (g_strstr_len (server.request, -1,
      "Authorization: Bearer token-1"));

  g_free (server.request);
  g_unlink (token_path);
}

static void
test_policy_permission_grant_success (void)
{
  run_policy_permission_success_case ("permission-grant",
      "/policy/permissions/grant");
}

static void
test_policy_permission_revoke_success (void)
{
  run_policy_permission_success_case ("permission-revoke",
      "/policy/permissions/revoke");
}

static void
run_policy_permission_status_case (const gchar *command,
    const PolicyMutationErrorCase *error_case)
{
  gboolean transition = g_strcmp0 (command, "permission-transition") == 0;
  g_autofree gchar *token_path = NULL;
  g_autoptr (GError) error = NULL;
  gint fd = g_file_open_tmp ("wyctl-policy-perm-token-XXXXXX", &token_path,
          &error);
  g_assert_no_error (error);
  g_assert_cmpint (fd, >=, 0);
  g_assert_true (g_close (fd, NULL));
  g_autofree gchar *token_text = g_strdup_printf ("%s\n",
          error_case->token != NULL ? error_case->token : "token-1");
  g_assert_true (g_file_set_contents (token_path, token_text, -1, &error));
  g_assert_no_error (error);
  g_assert_cmpint (g_chmod (token_path, 0600), ==, 0);

  g_autoptr (GSocketListener) listener = NULL;
  g_autofree gchar *daemon_url = listen_url_for_policy_server (&listener);
  g_autoptr (GCancellable) accept_cancel = g_cancellable_new ();
  PolicyMutationServer server = {
    .listener = listener,
    .cancel = accept_cancel,
    .status = error_case->status,
    .body = error_case->body,
    .delay_ms = error_case->delay_ms,
    .headers_first = error_case->headers_first,
  };
  GThread *server_thread = NULL;
  if (error_case->status != 0)
    server_thread = g_thread_new ("policy-mutation",
            policy_mutation_server_thread, &server);
  else
    g_socket_listener_close (listener);
  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    daemon_url,
    "--timeout-ms",
    error_case->delay_ms > 0 ? "500" : "1000",
    "policy",
    (gchar *) command,
    "--subject",
    "alice",
    "--perm",
    "wr.audit.read",
    "--scope",
    "tenant/a",
    "--access-token-file",
    token_path,
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "69",
    transition ? "--event" : NULL,
    transition ? "grant" : NULL,
    NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (argv, &stdout_buf, &stderr_buf, &wait_status);
  if (server_thread != NULL)
    stop_test_server (server_thread, accept_cancel);

  assert_policy_mutation_error (command, error_case, wait_status, stdout_buf,
      stderr_buf);
  if (error_case->status != 0)
    g_assert_nonnull (server.request);

  g_free (server.request);
  g_unlink (token_path);
}

static void
test_policy_permission_grant_status_errors (void)
{
  for (gsize i = 0; i < G_N_ELEMENTS (policy_mutation_error_cases); i++)
    run_policy_permission_status_case ("permission-grant",
        &policy_mutation_error_cases[i]);
}

static void
test_policy_permission_revoke_status_errors (void)
{
  for (gsize i = 0; i < G_N_ELEMENTS (policy_mutation_error_cases); i++)
    run_policy_permission_status_case ("permission-revoke",
        &policy_mutation_error_cases[i]);
}

static void
test_policy_permission_transition_success (void)
{
  run_policy_permission_success_case ("permission-transition",
      "/policy/permissions/transition");
}

static void
test_policy_permission_transition_status_errors (void)
{
  for (gsize i = 0; i < G_N_ELEMENTS (policy_mutation_error_cases); i++)
    run_policy_permission_status_case ("permission-transition",
        &policy_mutation_error_cases[i]);
}

/*
 * #1237: a grant alone leaves the permission dormant, so the grant help says
 * how to arm it, and only the transition command takes an --event.
 */
static void
test_policy_permission_transition_help (void)
{
  gchar *transition_argv[] = {
    WYL_TEST_WYCTL_PATH, "policy", "permission-transition", "--help", NULL,
  };
  gchar *grant_argv[] = {
    WYL_TEST_WYCTL_PATH, "policy", "permission-grant", "--help", NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (transition_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_true (wait_status_is_success (wait_status));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--subject"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--perm"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--scope"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--event=EVENT"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--guard-risk"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (grant_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_true (wait_status_is_success (wait_status));
  /* The description names the transition command; the grant takes no
   * --event option of its own. */
  g_assert_null (g_strstr_len (stdout_buf, -1, "--event=EVENT"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1,
      "wyctl policy permission-transition"));
}

static void
test_policy_permission_transition_validation (void)
{
  g_autofree gchar *token_path = NULL;
  g_autoptr (GError) error = NULL;
  gint fd = g_file_open_tmp ("wyctl-policy-perm-token-XXXXXX", &token_path,
          &error);
  g_assert_no_error (error);
  g_assert_cmpint (fd, >=, 0);
  g_assert_true (g_close (fd, NULL));
  g_assert_true (g_file_set_contents (token_path, "token-1\n", -1, &error));
  g_assert_no_error (error);
  g_assert_cmpint (g_chmod (token_path, 0600), ==, 0);

  gchar *missing_event_argv[] = {
    WYL_TEST_WYCTL_PATH, "--daemon-url", "http://127.0.0.1:1", "policy",
    "permission-transition", "--subject", "alice", "--perm", "wr.audit.read",
    "--scope", "tenant/a", "--access-token-file", token_path,
    "--guard-timestamp", "123", "--guard-loc-class", "public",
    "--guard-risk", "69", NULL,
  };
  gchar *grant_with_event_argv[] = {
    WYL_TEST_WYCTL_PATH, "--daemon-url", "http://127.0.0.1:1", "policy",
    "permission-grant", "--subject", "alice", "--perm", "wr.audit.read",
    "--scope", "tenant/a", "--access-token-file", token_path,
    "--guard-timestamp", "123", "--guard-loc-class", "public",
    "--guard-risk", "69", "--event", "grant", NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (missing_event_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpint (WEXITSTATUS (wait_status), ==, 2);
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1, "wyctl: missing --event"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (grant_with_event_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpint (WEXITSTATUS (wait_status), ==, 2);
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1, "--event"));
  g_unlink (token_path);
}

static void
test_policy_permission_validation (void)
{
  g_autofree gchar *token_path = NULL;
  g_autoptr (GError) error = NULL;
  gint fd = g_file_open_tmp ("wyctl-policy-perm-token-XXXXXX", &token_path,
          &error);
  g_assert_no_error (error);
  g_assert_cmpint (fd, >=, 0);
  g_assert_true (g_close (fd, NULL));
  g_assert_true (g_file_set_contents (token_path, "token-1\n", -1, &error));
  g_assert_no_error (error);
  g_assert_cmpint (g_chmod (token_path, 0600), ==, 0);

  gchar *missing_subject_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    "http://127.0.0.1:1",
    "policy",
    "permission-grant",
    "--perm",
    "wr.audit.read",
    "--scope",
    "tenant/a",
    "--access-token-file",
    token_path,
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "69",
    NULL,
  };
  gchar *missing_perm_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    "http://127.0.0.1:1",
    "policy",
    "permission-grant",
    "--subject",
    "alice",
    "--scope",
    "tenant/a",
    "--access-token-file",
    token_path,
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "69",
    NULL,
  };
  gchar *missing_scope_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    "http://127.0.0.1:1",
    "policy",
    "permission-grant",
    "--subject",
    "alice",
    "--perm",
    "wr.audit.read",
    "--access-token-file",
    token_path,
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "69",
    NULL,
  };
  gchar *missing_token_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    "http://127.0.0.1:1",
    "policy",
    "permission-grant",
    "--subject",
    "alice",
    "--perm",
    "wr.audit.read",
    "--scope",
    "tenant/a",
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "69",
    NULL,
  };
  gchar *missing_timestamp_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    "http://127.0.0.1:1",
    "policy",
    "permission-grant",
    "--subject",
    "alice",
    "--perm",
    "wr.audit.read",
    "--scope",
    "tenant/a",
    "--access-token-file",
    token_path,
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "69",
    NULL,
  };
  gchar *invalid_loc_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    "http://127.0.0.1:1",
    "policy",
    "permission-grant",
    "--subject",
    "alice",
    "--perm",
    "wr.audit.read",
    "--scope",
    "tenant/a",
    "--access-token-file",
    token_path,
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "unknown",
    "--guard-risk",
    "69",
    NULL,
  };
  gchar *invalid_risk_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    "http://127.0.0.1:1",
    "policy",
    "permission-grant",
    "--subject",
    "alice",
    "--perm",
    "wr.audit.read",
    "--scope",
    "tenant/a",
    "--access-token-file",
    token_path,
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "101",
    NULL,
  };
  gchar *missing_daemon_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "policy",
    "permission-grant",
    "--subject",
    "alice",
    "--perm",
    "wr.audit.read",
    "--scope",
    "tenant/a",
    "--access-token-file",
    token_path,
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "69",
    NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (missing_subject_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1, "wyctl: missing --subject"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (missing_perm_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1, "wyctl: missing --perm"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (missing_scope_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1, "wyctl: missing --scope"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (missing_token_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: missing --access-token-file"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (missing_timestamp_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: invalid --guard-timestamp"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (invalid_loc_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: invalid --guard-loc-class"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (invalid_risk_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: invalid --guard-risk"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (missing_daemon_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1, "wyctl: missing daemon URL"));

  g_unlink (token_path);
}

static void
test_policy_role_help (void)
{
  gchar *grant_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "policy",
    "role-grant",
    "--help",
    NULL,
  };
  gchar *revoke_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "policy",
    "role-revoke",
    "--help",
    NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (grant_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_true (wait_status_is_success (wait_status));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--subject"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--role"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--scope"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--access-token-file"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--guard-timestamp"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--guard-loc-class"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--guard-risk"));
  g_assert_null (g_strstr_len (stdout_buf, -1, "--tenant"));
  g_assert_null (g_strstr_len (stdout_buf, -1, "--access-token "));
  g_assert_null (g_strstr_len (stdout_buf, -1, "--perm"));
  g_assert_cmpstr (stderr_buf, ==, "");

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (revoke_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_true (wait_status_is_success (wait_status));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--subject"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--role"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--scope"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--access-token-file"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--guard-timestamp"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--guard-loc-class"));
  g_assert_nonnull (g_strstr_len (stdout_buf, -1, "--guard-risk"));
  g_assert_null (g_strstr_len (stdout_buf, -1, "--tenant"));
  g_assert_null (g_strstr_len (stdout_buf, -1, "--access-token "));
  g_assert_null (g_strstr_len (stdout_buf, -1, "--perm"));
  g_assert_cmpstr (stderr_buf, ==, "");
}

static void
run_policy_role_success_case (const gchar *command, const gchar *path)
{
  g_autofree gchar *token_path = NULL;
  g_autoptr (GError) error = NULL;
  gint fd = g_file_open_tmp ("wyctl-policy-role-token-XXXXXX", &token_path,
          &error);
  g_assert_no_error (error);
  g_assert_cmpint (fd, >=, 0);
  g_assert_true (g_close (fd, NULL));
  g_assert_true (g_file_set_contents (token_path, "token-1\n", -1, &error));
  g_assert_no_error (error);
  g_assert_cmpint (g_chmod (token_path, 0600), ==, 0);

  g_autoptr (GSocketListener) listener = NULL;
  g_autofree gchar *daemon_url = listen_url_for_policy_server (&listener);
  g_autoptr (GCancellable) accept_cancel = g_cancellable_new ();
  PolicyMutationServer server = {
    .listener = listener,
    .cancel = accept_cancel,
    .status = 200,
    .body = "{}",
  };
  GThread *server_thread = g_thread_new ("policy-mutation",
          policy_mutation_server_thread, &server);
  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    daemon_url,
    "--timeout-ms",
    "1000",
    "policy",
    (gchar *) command,
    "--subject",
    "alice",
    "--role",
    "wr.audit.reader",
    "--scope",
    "tenant/a",
    "--access-token-file",
    token_path,
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "69",
    NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (argv, &stdout_buf, &stderr_buf, &wait_status);
  stop_test_server (server_thread, accept_cancel);

  g_assert_true (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "ok\n");
  g_assert_cmpstr (stderr_buf, ==, "");
  g_assert_nonnull (server.request);
  g_autofree gchar *expected_request_line = g_strdup_printf ("POST %s?", path);
  g_assert_nonnull (g_strstr_len (server.request, -1, expected_request_line));
  g_assert_nonnull (g_strstr_len (server.request, -1, "subject=alice"));
  g_assert_nonnull (g_strstr_len (server.request, -1, "role=wr.audit.reader"));
  g_assert_nonnull (g_strstr_len (server.request, -1, "scope=tenant%2Fa"));
  g_assert_nonnull (g_strstr_len (server.request, -1, "tenant=__wr_default"));
  g_assert_nonnull (g_strstr_len (server.request, -1, "guard_timestamp=123"));
  g_assert_nonnull (g_strstr_len (server.request, -1,
      "guard_loc_class=public"));
  g_assert_nonnull (g_strstr_len (server.request, -1, "guard_risk=69"));
  g_assert_null (g_strstr_len (server.request, -1, "session_token="));
  g_assert_nonnull (g_strstr_len (server.request, -1,
      "Authorization: Bearer token-1"));

  g_free (server.request);
  g_unlink (token_path);
}

static void
test_policy_role_grant_success (void)
{
  run_policy_role_success_case ("role-grant", "/policy/roles/grant");
}

static void
test_policy_role_revoke_success (void)
{
  run_policy_role_success_case ("role-revoke", "/policy/roles/revoke");
}

static void
run_policy_role_status_case (const gchar *command,
    const PolicyMutationErrorCase *error_case)
{
  g_autofree gchar *token_path = NULL;
  g_autoptr (GError) error = NULL;
  gint fd = g_file_open_tmp ("wyctl-policy-role-token-XXXXXX", &token_path,
          &error);
  g_assert_no_error (error);
  g_assert_cmpint (fd, >=, 0);
  g_assert_true (g_close (fd, NULL));
  g_autofree gchar *token_text = g_strdup_printf ("%s\n",
          error_case->token != NULL ? error_case->token : "token-1");
  g_assert_true (g_file_set_contents (token_path, token_text, -1, &error));
  g_assert_no_error (error);
  g_assert_cmpint (g_chmod (token_path, 0600), ==, 0);

  g_autoptr (GSocketListener) listener = NULL;
  g_autofree gchar *daemon_url = listen_url_for_policy_server (&listener);
  g_autoptr (GCancellable) accept_cancel = g_cancellable_new ();
  PolicyMutationServer server = {
    .listener = listener,
    .cancel = accept_cancel,
    .status = error_case->status,
    .body = error_case->body,
    .delay_ms = error_case->delay_ms,
    .headers_first = error_case->headers_first,
  };
  GThread *server_thread = NULL;
  if (error_case->status != 0)
    server_thread = g_thread_new ("policy-mutation",
            policy_mutation_server_thread, &server);
  else
    g_socket_listener_close (listener);
  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    daemon_url,
    "--timeout-ms",
    error_case->delay_ms > 0 ? "500" : "1000",
    "policy",
    (gchar *) command,
    "--subject",
    "alice",
    "--role",
    "wr.audit.reader",
    "--scope",
    "tenant/a",
    "--access-token-file",
    token_path,
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "69",
    NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (argv, &stdout_buf, &stderr_buf, &wait_status);
  if (server_thread != NULL)
    stop_test_server (server_thread, accept_cancel);

  assert_policy_mutation_error (command, error_case, wait_status, stdout_buf,
      stderr_buf);
  if (error_case->status != 0)
    g_assert_nonnull (server.request);

  g_free (server.request);
  g_unlink (token_path);
}

static void
test_policy_role_grant_status_errors (void)
{
  for (gsize i = 0; i < G_N_ELEMENTS (policy_mutation_error_cases); i++)
    run_policy_role_status_case ("role-grant",
        &policy_mutation_error_cases[i]);
}

static void
test_policy_role_revoke_status_errors (void)
{
  for (gsize i = 0; i < G_N_ELEMENTS (policy_mutation_error_cases); i++)
    run_policy_role_status_case ("role-revoke",
        &policy_mutation_error_cases[i]);
}

static void
test_policy_mutation_timeouts (void)
{
  static const gchar *const permission_commands[] = {
    "permission-grant", "permission-revoke", "permission-transition",
  };
  static const gchar *const role_commands[] = { "role-grant", "role-revoke" };
  for (gsize i = 0; i < G_N_ELEMENTS (policy_mutation_timeout_cases); i++) {
    for (gsize c = 0; c < G_N_ELEMENTS (permission_commands); c++)
      run_policy_permission_status_case (permission_commands[c],
          &policy_mutation_timeout_cases[i]);
    for (gsize c = 0; c < G_N_ELEMENTS (role_commands); c++)
      run_policy_role_status_case (role_commands[c],
          &policy_mutation_timeout_cases[i]);
  }
}

static void
test_policy_role_validation (void)
{
  g_autofree gchar *token_path = NULL;
  g_autoptr (GError) error = NULL;
  gint fd = g_file_open_tmp ("wyctl-policy-role-token-XXXXXX", &token_path,
          &error);
  g_assert_no_error (error);
  g_assert_cmpint (fd, >=, 0);
  g_assert_true (g_close (fd, NULL));
  g_assert_true (g_file_set_contents (token_path, "token-1\n", -1, &error));
  g_assert_no_error (error);
  g_assert_cmpint (g_chmod (token_path, 0600), ==, 0);

  gchar *missing_subject_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    "http://127.0.0.1:1",
    "policy",
    "role-grant",
    "--role",
    "wr.audit.reader",
    "--scope",
    "tenant/a",
    "--access-token-file",
    token_path,
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "69",
    NULL,
  };
  gchar *missing_role_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    "http://127.0.0.1:1",
    "policy",
    "role-grant",
    "--subject",
    "alice",
    "--scope",
    "tenant/a",
    "--access-token-file",
    token_path,
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "69",
    NULL,
  };
  gchar *missing_scope_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    "http://127.0.0.1:1",
    "policy",
    "role-grant",
    "--subject",
    "alice",
    "--role",
    "wr.audit.reader",
    "--access-token-file",
    token_path,
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "69",
    NULL,
  };
  gchar *missing_token_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    "http://127.0.0.1:1",
    "policy",
    "role-grant",
    "--subject",
    "alice",
    "--role",
    "wr.audit.reader",
    "--scope",
    "tenant/a",
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "69",
    NULL,
  };
  gchar *missing_timestamp_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    "http://127.0.0.1:1",
    "policy",
    "role-grant",
    "--subject",
    "alice",
    "--role",
    "wr.audit.reader",
    "--scope",
    "tenant/a",
    "--access-token-file",
    token_path,
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "69",
    NULL,
  };
  gchar *invalid_loc_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    "http://127.0.0.1:1",
    "policy",
    "role-grant",
    "--subject",
    "alice",
    "--role",
    "wr.audit.reader",
    "--scope",
    "tenant/a",
    "--access-token-file",
    token_path,
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "unknown",
    "--guard-risk",
    "69",
    NULL,
  };
  gchar *invalid_risk_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    "http://127.0.0.1:1",
    "policy",
    "role-grant",
    "--subject",
    "alice",
    "--role",
    "wr.audit.reader",
    "--scope",
    "tenant/a",
    "--access-token-file",
    token_path,
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "101",
    NULL,
  };
  gchar *missing_daemon_argv[] = {
    WYL_TEST_WYCTL_PATH,
    "policy",
    "role-grant",
    "--subject",
    "alice",
    "--role",
    "wr.audit.reader",
    "--scope",
    "tenant/a",
    "--access-token-file",
    token_path,
    "--guard-timestamp",
    "123",
    "--guard-loc-class",
    "public",
    "--guard-risk",
    "69",
    NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (missing_subject_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1, "wyctl: missing --subject"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (missing_role_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1, "wyctl: missing --role"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (missing_scope_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1, "wyctl: missing --scope"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (missing_token_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: missing --access-token-file"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (missing_timestamp_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: invalid --guard-timestamp"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (invalid_loc_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: invalid --guard-loc-class"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (invalid_risk_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: invalid --guard-risk"));

  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (missing_daemon_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_cmpstr (stdout_buf, ==, "");
  g_assert_nonnull (g_strstr_len (stderr_buf, -1, "wyctl: missing daemon URL"));

  g_unlink (token_path);
}

static void
test_status_gsettings_supplies_daemon_url (void)
{
  /* When --daemon-url is omitted the resolver must read the URL from
   * GSettings and the daemon-unavailable diagnostic must reference
   * that URL (proving the resolver fed the probe). */
  g_autofree gchar *literal =
      gvariant_literal_for_string ("http://127.0.0.1:1");
  const gchar *keys[] = { "daemon-url", NULL };
  const gchar *values[] = { literal, NULL };
  g_autofree gchar *xdg = make_keyfile_xdg_dir (keys, values);
  g_auto (GStrv) envp = build_gsettings_envp (xdg, FALSE);

  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH,
    "status",
    "--timeout-ms",
    "100",
    NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;
  run_child_with_env (argv, envp, &stdout_buf, &stderr_buf, &wait_status);
  remove_dir_recursive (xdg);

  g_assert_false (wait_status_is_success (wait_status));
  assert_child_stderr_has (stderr_buf,
      "wyctl: daemon unavailable: http://127.0.0.1:1");
  g_assert_null (g_strstr_len (stderr_buf, -1, "wyctl: missing daemon URL"));
}

/* The URL the two cases below put in the keyfile.  Loopback, so no name
 * resolution is involved; port 2 refuses at once, exactly as port 1 does for
 * the case above, which this suite has always depended on.  The path is
 * carried through verbatim by the daemon-unavailable diagnostic, which is
 * what makes the needle legible rather than a one-character difference from
 * the CLI URL. */
#define WYCTL_TEST_GSETTINGS_URL "http://127.0.0.1:2/from-gsettings"

/* Run `wyctl status' once against a keyfile holding
 * WYCTL_TEST_GSETTINGS_URL, with `extra_argv' spliced in after the
 * subcommand name, and hand back the child's stderr.  The fixture is torn
 * down before the caller asserts anything. */
static gchar *
run_status_against_gsettings_url (const gchar *const *extra_argv,
    gsize extra_argv_len, gboolean disable_gsettings, gint *wait_status)
{
  g_autofree gchar *literal =
      gvariant_literal_for_string (WYCTL_TEST_GSETTINGS_URL);
  const gchar *keys[] = { "daemon-url", NULL };
  const gchar *values[] = { literal, NULL };
  g_autofree gchar *xdg = make_keyfile_xdg_dir (keys, values);
  g_auto (GStrv) envp = build_gsettings_envp (xdg, disable_gsettings);

  GPtrArray *argv = g_ptr_array_new ();
  g_ptr_array_add (argv, WYL_TEST_WYCTL_PATH);
  g_ptr_array_add (argv, "status");
  for (gsize i = 0; i < extra_argv_len; i++)
    g_ptr_array_add (argv, (gpointer) extra_argv[i]);
  g_ptr_array_add (argv, "--timeout-ms");
  g_ptr_array_add (argv, "100");
  g_ptr_array_add (argv, NULL);

  g_autofree gchar *stdout_buf = NULL;
  gchar *stderr_buf = NULL;
  run_child_with_env ((gchar **) argv->pdata, envp, &stdout_buf, &stderr_buf,
      wait_status);
  g_ptr_array_free (argv, TRUE);
  remove_dir_recursive (xdg);
  return stderr_buf;
}

static void
test_status_cli_overrides_gsettings (void)
{
  /* GSettings carries a URL we want to be ignored; the CLI value must win
   * and the diagnostic must mention the CLI URL.
   *
   * The control spawn is what makes that mean anything.  Asserting only
   * that the CLI URL appears and the GSettings one does not is satisfied
   * just as well by a keyfile nothing ever read, so the case used to pass
   * with the GSettings fallback deleted (#1189).  The control proves a
   * child of this test can read a keyfile built this way; the override
   * spawn then shows the CLI value displacing a value that was
   * demonstrably available.  Each spawn mints its own fixture directory
   * from the same keys, so what they share is the construction, not the
   * directory. */
  const gchar *override_argv[] = { "--daemon-url", "http://127.0.0.1:1" };
  gint control_status = 0;
  gint override_status = 0;

  g_autofree gchar *control_stderr =
      run_status_against_gsettings_url (NULL, 0, FALSE, &control_status);
  g_autofree gchar *override_stderr =
      run_status_against_gsettings_url (override_argv,
          G_N_ELEMENTS (override_argv), FALSE, &override_status);

  g_assert_false (wait_status_is_success (control_status));
  assert_child_stderr_has (control_stderr,
      "wyctl: daemon unavailable: " WYCTL_TEST_GSETTINGS_URL);

  g_assert_false (wait_status_is_success (override_status));
  assert_child_stderr_has (override_stderr,
      "wyctl: daemon unavailable: http://127.0.0.1:1");
  g_assert_null (g_strstr_len (override_stderr, -1, "from-gsettings"));
}

/* Build a temporary access-token file with the supplied contents and
* mode bits, returning the path. The caller g_unlinks and g_frees. */
static gchar *
write_token_with_mode (const gchar *contents, mode_t mode)
{
  g_autoptr (GError) error = NULL;
  gchar *path = NULL;
  gint fd = g_file_open_tmp ("wyctl-broad-token-XXXXXX", &path, &error);
  g_assert_no_error (error);
  g_assert_cmpint (fd, >=, 0);
  if (contents != NULL && contents[0] != '\0') {
    gsize len = strlen (contents);
    gsize wrote = 0;
    while (wrote < len) {
      ssize_t n = write (fd, contents + wrote, len - wrote);
      g_assert_cmpint (n, >=, 0);
      wrote += (gsize) n;
    }
  }
  g_assert_true (g_close (fd, NULL));
  g_assert_cmpint (g_chmod (path, mode), ==, 0);
  return path;
}

/* One spawn for the helper below: write a keyfile fixture holding
 * `daemon_url', run the subcommand against it with no --daemon-url on the
 * command line, tear the fixture down, and hand back the child's stderr.
 *
 * The global flags lead the argv.  wyctl rejects --timeout-ms after a
 * subcommand name, which is what used to kill these children at option
 * parsing before any resolution (#1189).  --access-token-file is a
 * per-subcommand option, so it is appended instead; note that it is itself
 * a GSettings-resolved key, so a fixture that ever sets it would quietly
 * change what these cases cover. */
static gchar *
run_subcommand_against_gsettings_daemon_url (gchar **subcommand_argv,
    gsize subcommand_argv_len, const gchar *token_path,
    const gchar *daemon_url, gint *wait_status)
{
  g_autofree gchar *literal = gvariant_literal_for_string (daemon_url);
  const gchar *keys[] = { "daemon-url", NULL };
  const gchar *values[] = { literal, NULL };
  g_autofree gchar *xdg = make_keyfile_xdg_dir (keys, values);
  g_auto (GStrv) envp = build_gsettings_envp (xdg, FALSE);

  GPtrArray *argv = g_ptr_array_new ();
  g_ptr_array_add (argv, WYL_TEST_WYCTL_PATH);
  g_ptr_array_add (argv, "--timeout-ms");
  g_ptr_array_add (argv, "100");
  for (gsize i = 0; i < subcommand_argv_len; i++)
    g_ptr_array_add (argv, subcommand_argv[i]);
  g_ptr_array_add (argv, "--access-token-file");
  g_ptr_array_add (argv, (gpointer) token_path);
  g_ptr_array_add (argv, NULL);

  g_autofree gchar *stdout_buf = NULL;
  gchar *stderr_buf = NULL;
  run_child_with_env ((gchar **) argv->pdata, envp, &stdout_buf, &stderr_buf,
      wait_status);
  g_ptr_array_free (argv, TRUE);
  remove_dir_recursive (xdg);
  return stderr_buf;
}

/* Drive a wyctl subcommand against a GSettings keyfile that supplies the
 * daemon URL, and prove the keyfile is what supplied it.
 *
 * Two spawns against two fixtures, because neither alone survives deleting
 * the GSettings fallback (#1189):
 *
 *   - an invalid URL in the keyfile must produce "invalid daemon URL".
 *     Nothing else in the child's environment can put an invalid URL in
 *     front of validation: there is no --daemon-url on the command line,
 *     the resolver reads the CLI value and GSettings and nothing else, and
 *     the schema default is the empty string, which yields "missing daemon
 *     URL" instead.  So this is the positive, fixture-only proof that the
 *     keyfile value was read.
 *   - a syntactically valid URL must carry the child past validation and
 *     on to its own operation-failed diagnostic, proving the resolved value
 *     cleared the URL-validation gate.
 *
 * That second spawn proves nothing beyond the gate, which is why its
 * argument is named for the diagnostic rather than for a transport.  The
 * URL it supplies is unreachable, but arriving there is not what is being
 * tested, and a shared helper could not test it: `fact put' with an empty
 * input fails locally and never opens a connection at all, and `datalog
 * query' pointed at a listener that answers succeeds, which the shared
 * exit-status assertion below forbids.  The claim that the resolved URL
 * was the request's target is made once, by
 * /wyctl/policy-check-gsettings-daemon-url-is-the-transport-target, where a
 * listener can witness it.
 *
 * Both fixtures are torn down before anything is asserted, and the token
 * file with them, so a failing run leaves nothing behind under TMPDIR. */
static void
assert_subcommand_consumes_gsettings_daemon_url (gchar **subcommand_argv,
    gsize subcommand_argv_len, const gchar *post_validation_diagnostic)
{
  g_autofree gchar *token_path = write_token_with_mode ("token-1", 0600);
  gint invalid_status = 0;
  gint resolved_status = 0;

  g_autofree gchar *invalid_stderr =
      run_subcommand_against_gsettings_daemon_url (subcommand_argv,
          subcommand_argv_len, token_path, "not a url", &invalid_status);
  g_autofree gchar *resolved_stderr =
      run_subcommand_against_gsettings_daemon_url (subcommand_argv,
          subcommand_argv_len, token_path, "http://127.0.0.1:1",
          &resolved_status);
  g_unlink (token_path);

  g_assert_false (wait_status_is_success (invalid_status));
  assert_child_stderr_has (invalid_stderr, "wyctl: invalid daemon URL");

  g_assert_false (wait_status_is_success (resolved_status));
  assert_child_stderr_has (resolved_stderr, post_validation_diagnostic);
  g_assert_null (g_strstr_len (resolved_stderr, -1,
      "wyctl: missing daemon URL"));
  g_assert_null (g_strstr_len (resolved_stderr, -1,
      "wyctl: invalid daemon URL"));
}

static void
test_policy_check_gsettings_supplies_daemon_url (void)
{
  gchar *subcommand[] = {
    "policy", "check",
    "--user", "alice",
    "--permission", "read",
    "--resource", "doc/1",
  };
  assert_subcommand_consumes_gsettings_daemon_url (subcommand,
      G_N_ELEMENTS (subcommand),
      "wyctl: policy check failed");
}

static void
test_audit_query_gsettings_supplies_daemon_url (void)
{
  gchar *subcommand[] = {
    "audit", "query",
    "--limit", "1",
    "--guard-timestamp", "0",
    "--guard-loc-class", "trusted",
    "--guard-risk", "0",
  };
  assert_subcommand_consumes_gsettings_daemon_url (subcommand,
      G_N_ELEMENTS (subcommand),
      "wyctl: audit query failed");
}

static void
test_fact_put_gsettings_supplies_daemon_url (void)
{
  gchar *subcommand[] = {
    "fact", "put",
    "--tenant", "t",
    "--graph", "g",
    "--namespace", "ns",
    "--relation", "r",
    "--schema-version", "1",
    "--batch-id", "b",
    "--idempotency-key", "k",
    "--format", "csv",
    "--input", "/dev/null",
    "--guard-timestamp", "0",
    "--guard-loc-class", "trusted",
    "--guard-risk", "0",
  };
  assert_subcommand_consumes_gsettings_daemon_url (subcommand,
      G_N_ELEMENTS (subcommand),
      "wyctl: fact put failed");
}

/* When the access-token file is unsafe, the safety check MUST fire
* before any HTTP request. Witness: the subcommand's own "<op>
* failed" diagnostic must be absent, because reaching it requires
* a successful wyl_client_new + daemon probe. The
* permissions-too-broad diagnostic must be present in its place. */
static void
test_policy_check_safety_reject_prevents_http (void)
{
  g_autofree gchar *broad_token = write_token_with_mode ("token-1", 0640);

  /* --daemon-url and --timeout-ms are global flags and must come
   * before the subcommand name, per wyctl's CLI grammar. */
  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url", "http://127.0.0.1:1",
    "--timeout-ms", "100",
    "policy", "check",
    "--user", "alice",
    "--permission", "wr.audit.read",
    "--resource", "doc/42",
    "--access-token-file", broad_token,
    NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;
  run_child (argv, &stdout_buf, &stderr_buf, &wait_status);
  g_unlink (broad_token);

  g_assert_false (wait_status_is_success (wait_status));
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: access token file permissions too broad"));
  g_assert_null (g_strstr_len (stderr_buf, -1, "wyctl: policy check failed"));
}

static void
test_audit_query_safety_reject_prevents_http (void)
{
  g_autofree gchar *broad_token = write_token_with_mode ("token-1", 0644);

  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url", "http://127.0.0.1:1",
    "--timeout-ms", "100",
    "audit", "query",
    "--limit", "1",
    "--access-token-file", broad_token,
    "--guard-timestamp", "0",
    "--guard-loc-class", "trusted",
    "--guard-risk", "0",
    NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;
  run_child (argv, &stdout_buf, &stderr_buf, &wait_status);
  g_unlink (broad_token);

  g_assert_false (wait_status_is_success (wait_status));
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: access token file permissions too broad"));
  g_assert_null (g_strstr_len (stderr_buf, -1, "wyctl: audit query failed"));
}

static void
test_datalog_query_gsettings_supplies_daemon_url (void)
{
  gchar *subcommand[] = {
    "datalog", "query",
    "--tenant", "t",
    "--graph", "g",
    "--query", "rel()",
    "--limit", "1",
    "--guard-timestamp", "0",
    "--guard-loc-class", "trusted",
    "--guard-risk", "0",
  };
  assert_subcommand_consumes_gsettings_daemon_url (subcommand,
      G_N_ELEMENTS (subcommand),
      "wyctl: datalog query failed");
}

/* The four cases above prove the keyfile supplied the URL and that the
 * resolved value cleared validation.  Neither proves the URL was where the
 * request actually went.  Prove that once, here, by putting a real
 * listener's address in the keyfile and asserting the listener saw the
 * request.  It is done for policy check alone on purpose: `fact put' with
 * an empty input never opens a connection, and `datalog query' succeeds
 * against a canned 200, so a listener in the shared helper above would need
 * a response body and an exit-status rule per subcommand.
 *
 * The response body is a placeholder chosen so the decision parse fails,
 * which is what keeps the child's exit status non-zero;
 * policy_check_server_thread dereferences response_body unconditionally, so
 * it cannot be left out.  The 1000 ms budget is inherited from the
 * recorded-request case above, whose comment records a 50 ms budget
 * expiring mid-connect under load with nothing left to record.  It is a
 * ceiling rather than a cost: delay_us is zero, so the server answers at
 * once. */
static void
test_policy_check_gsettings_daemon_url_is_the_transport_target (void)
{
  g_autoptr (GSocketListener) listener = NULL;
  g_autofree gchar *daemon_url = listen_url_for_policy_server (&listener);
  g_autoptr (GCancellable) accept_cancel = g_cancellable_new ();
  PolicyCheckServer server = {
    .listener = listener,
    .cancel = accept_cancel,
    .response_body = "{}",
    .delay_us = 0,
  };
  GThread *server_thread = g_thread_new ("policy-check-gsettings",
          policy_check_server_thread, &server);

  g_autofree gchar *literal = gvariant_literal_for_string (daemon_url);
  const gchar *keys[] = { "daemon-url", NULL };
  const gchar *values[] = { literal, NULL };
  g_autofree gchar *xdg = make_keyfile_xdg_dir (keys, values);
  g_auto (GStrv) envp = build_gsettings_envp (xdg, FALSE);
  g_autofree gchar *token_path = write_token_with_mode ("token-1", 0600);

  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--timeout-ms", "1000",
    "policy", "check",
    "--user", "alice",
    "--permission", "read",
    "--resource", "doc/1",
    "--access-token-file", token_path,
    NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;
  run_child_with_env (argv, envp, &stdout_buf, &stderr_buf, &wait_status);
  stop_test_server (server_thread, accept_cancel);
  remove_dir_recursive (xdg);
  g_unlink (token_path);
  g_autofree gchar *request = server.request;

  /* Name the child's own diagnostic before asserting on the recording.
   * No sibling ever sees a reply; this one completes a round trip and
   * parses the answer, so a red here can have a cause that has nothing to
   * do with the resolver.  A bare "request != NULL" would print none of
   * it. */
  g_assert_false (wait_status_is_success (wait_status));
  assert_child_stderr_has (stderr_buf, "wyctl: policy check failed");
  g_assert_nonnull (request);
  g_assert_nonnull (g_strstr_len (request, -1, "POST /decide?"));
}

static void
test_status_kill_switch_disables_gsettings (void)
{
  /* GSettings carries a URL but WYCTL_DISABLE_GSETTINGS=1 must keep wyctl
   * from consulting it; with no CLI URL the existing missing-daemon-URL
   * diagnostic must fire.
   *
   * Breaking the kill switch has always reddened this case.  What it could
   * not tell apart was a suppressed fixture from one the child could never
   * have read, since both end in "missing daemon URL" (#1189).  The control
   * spawn settles that: a fixture built from the same keys, read by the
   * same binary, with the switch off. */
  gint control_status = 0;
  gint suppressed_status = 0;

  g_autofree gchar *control_stderr =
      run_status_against_gsettings_url (NULL, 0, FALSE, &control_status);
  g_autofree gchar *suppressed_stderr =
      run_status_against_gsettings_url (NULL, 0, TRUE, &suppressed_status);

  g_assert_false (wait_status_is_success (control_status));
  assert_child_stderr_has (control_stderr,
      "wyctl: daemon unavailable: " WYCTL_TEST_GSETTINGS_URL);

  g_assert_false (wait_status_is_success (suppressed_status));
  assert_child_stderr_has (suppressed_stderr, "wyctl: missing daemon URL");
  g_assert_null (g_strstr_len (suppressed_stderr, -1, "daemon unavailable:"));
}

static void
test_service_token_preflight_and_malformed_input (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *credential_path = NULL;
  gint fd = g_file_open_tmp ("wyctl-service-credential-XXXXXX",
          &credential_path, &error);
  g_assert_no_error (error);
  g_assert_cmpint (fd, >=, 0);
  g_assert_true (g_close (fd, NULL));
  g_assert_true (g_file_set_contents (credential_path,
      "credential-secret-canary", -1, &error));
  g_assert_no_error (error);
  g_assert_cmpint (g_chmod (credential_path, 0600), ==, 0);
  g_autofree gchar *output_path = g_build_filename (g_get_tmp_dir (),
          "wyctl-service-token-no-output", NULL);
  g_unlink (output_path);
  gchar *non_loopback_argv[] = {
    WYL_TEST_WYCTL_PATH, "--daemon-url", "http://example.invalid",
    "auth", "service-token", "--credential-file", credential_path,
    "--token-output", output_path, NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;
  run_child (non_loopback_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_nonnull (g_strstr_len (stderr_buf, -1, "wyctl: invalid daemon URL"));
  g_assert_null (g_strstr_len (stderr_buf, -1, "credential-secret-canary"));
  g_assert_false (g_file_test (output_path, G_FILE_TEST_EXISTS));

  gchar *malformed_argv[] = {
    WYL_TEST_WYCTL_PATH, "--daemon-url", "http://127.0.0.1:1",
    "auth", "service-token", "--credential-file", credential_path,
    "--token-output", output_path, NULL,
  };
  g_clear_pointer (&stdout_buf, g_free);
  g_clear_pointer (&stderr_buf, g_free);
  run_child (malformed_argv, &stdout_buf, &stderr_buf, &wait_status);
  g_assert_false (wait_status_is_success (wait_status));
  g_assert_nonnull (g_strstr_len (stderr_buf, -1,
      "wyctl: invalid service credential file"));
  g_assert_null (g_strstr_len (stderr_buf, -1, "credential-secret-canary"));
  g_assert_false (g_file_test (output_path, G_FILE_TEST_EXISTS));
  g_unlink (credential_path);
}

static void
run_service_token_response_case (guint response_status,
    const gchar *response_body, gint expected_exit_status,
    const gchar *expected_error)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *dir = g_dir_make_tmp ("wyctl-service-token-remote-XXXXXX",
          &error);
  g_assert_no_error (error);
  g_autofree gchar *credential_path = g_build_filename (dir,
          "credential.json", NULL);
  g_autofree gchar *output_path = g_build_filename (dir, "access.token",
          NULL);
  const gchar *credential_secret =
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  g_autofree gchar *credential_doc = g_strdup_printf (
    "{\"version\":1,\"credential_id\":\"wlc_0ujtsYcgvSTl8PAuAdqWYSMnLOv\","
    "\"credential_secret\":\"%s\"}\n", credential_secret);
  g_assert_true (g_file_set_contents (credential_path, credential_doc, -1,
      &error));
  g_assert_no_error (error);
  g_assert_cmpint (g_chmod (credential_path, 0600), ==, 0);

  g_autoptr (GSocketListener) listener = NULL;
  g_autofree gchar *daemon_url = listen_url_for_policy_server (&listener);
  g_autoptr (GCancellable) accept_cancel = g_cancellable_new ();
  PolicyCheckServer server = {
    .listener = listener,
    .cancel = accept_cancel,
    .response_body = response_body,
    .response_status = response_status,
  };
  GThread *server_thread = g_thread_new ("service-token-error",
          policy_check_server_thread, &server);
  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH,
    "--daemon-url",
    daemon_url,
    "--timeout-ms",
    "1000",
    "auth",
    "service-token",
    "--credential-file",
    credential_path,
    "--token-output",
    output_path,
    NULL,
  };
  g_autofree gchar *stdout_buf = NULL;
  g_autofree gchar *stderr_buf = NULL;
  gint wait_status = 0;

  run_child (argv, &stdout_buf, &stderr_buf, &wait_status);
  stop_test_server (server_thread, accept_cancel);

  g_assert_true (WIFEXITED (wait_status));
  g_assert_cmpint (WEXITSTATUS (wait_status), ==, expected_exit_status);
  g_assert_cmpstr (stdout_buf, ==, "");
  g_autofree gchar *expected_stderr = g_strdup_printf (
    "wyctl: auth service-token failed: %s\n", expected_error);
  g_assert_cmpstr (stderr_buf, ==, expected_stderr);
  g_assert_false (g_file_test (output_path, G_FILE_TEST_EXISTS));
  g_assert_nonnull (server.request);
  g_assert_nonnull (g_strstr_len (server.request, -1,
      "POST /auth/service-token HTTP/1.1"));
  g_assert_null (g_strstr_len (stdout_buf, -1, credential_secret));
  g_assert_null (g_strstr_len (stderr_buf, -1, credential_secret));

  g_free (server.request);
  remove_dir_recursive (dir);
}

static void
test_service_token_reports_remote_error (void)
{
  run_service_token_response_case (403,
      "{\"error\":\"service_token_auth_required\"}", 6,
      "service_token_auth_required");
  run_service_token_response_case (403,
      "{\"error\":\"service_token_denied\"}", 4,
      "service_token_denied");
  run_service_token_response_case (403,
      "{\"error\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}", 6,
      "service_token_exchange_failed");
  run_service_token_response_case (403,
      "{\"error\":\"a\\u0061a\"}", 6,
      "service_token_exchange_failed");
  run_service_token_response_case (200, "{}", 3,
      "service_token_exchange_failed");
  run_service_token_response_case (302, "{\"error\":\"redirected\"}", 5,
      "redirected");
}

#ifndef G_OS_WIN32
static void
test_login_parent_symlink (void)
{
  g_autofree gchar *root = g_dir_make_tmp ("wyctl-login-alias-XXXXXX", NULL);
  g_assert_nonnull (root);
  g_autofree gchar *real = g_build_filename (root, "real", NULL);
  g_autofree gchar *alias = g_build_filename (root, "alias", NULL);
  g_assert_cmpint (g_mkdir (real, 0700), ==, 0);
  g_assert_cmpint (symlink ("real", alias), ==, 0);
  g_autofree gchar *access_path = g_build_filename (alias, "access", NULL);
  g_autofree gchar *refresh_path = g_build_filename (alias, "refresh", NULL);
  g_autoptr (GSocketListener) listener = NULL;
  g_autofree gchar *daemon_url = listen_url_for_policy_server (&listener);
  g_autoptr (GCancellable) cancel = g_cancellable_new ();
  PolicyCheckServer server = {
    .listener = listener, .cancel = cancel, .response_status = 200,
    .response_body = "{\"session_token\":\"session\",\"access_token\":\"new-access\","
        "\"refresh_token\":\"new-refresh\",\"username\":\"alice\","
        "\"tenant\":\"__wr_default\",\"principal_state\":\"authenticated\","
        "\"session_state\":\"active\"}",
  };
  GThread *thread = g_thread_new ("login-alias", policy_check_server_thread, &server);
  gchar *argv[] = { WYL_TEST_WYCTL_PATH, "--daemon-url", daemon_url,
                    "--timeout-ms", "1000", "auth", "login", "--subject", "alice", "--skip-mfa",
                    "--tenant", "__wr_default", "--token-output", access_path,
                    "--refresh-token-output", refresh_path, NULL };
  g_autofree gchar *out = NULL;
  g_autofree gchar *err = NULL;
  gint status = 0;
  run_child (argv, &out, &err, &status);
  stop_test_server (thread, cancel);
  g_assert_true (WIFEXITED (status));
  g_assert_cmpint (WEXITSTATUS (status), ==, 0);
  g_assert_cmpstr (err, ==, "");
  g_assert_nonnull (server.request);
  g_assert_nonnull (strstr (server.request, "POST /auth/login?"));
  const gchar *names[] = { "access", "refresh" };
  const gchar *tokens[] = { "new-access", "new-refresh" };
  for (gsize i = 0; i < G_N_ELEMENTS (names); i++) {
    g_autofree gchar *path = g_build_filename (real, names[i], NULL);
    g_autofree gchar *bytes = NULL;
    g_assert_true (g_file_get_contents (path, &bytes, NULL, NULL));
    g_assert_cmpstr (bytes, ==, tokens[i]);
    struct stat st;
    g_assert_cmpint (g_lstat (path, &st), ==, 0);
    g_assert_true (S_ISREG (st.st_mode));
    g_assert_cmpuint (st.st_uid, ==, geteuid ());
    g_assert_cmpuint (st.st_mode & 0777, ==, 0600);
    g_assert_null (strstr (out, tokens[i]));
    g_assert_null (strstr (err, tokens[i]));
  }
  g_free (server.request);
  g_assert_cmpint (g_unlink (alias), ==, 0);
  remove_dir_recursive (root);
}
#endif

static void
test_login_reports_remote_error (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *dir = g_dir_make_tmp ("wyctl-login-error-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *access_path = g_build_filename (dir, "access", NULL);
  g_autofree gchar *refresh_path = g_build_filename (dir, "refresh", NULL);
  g_autoptr (GSocketListener) listener = NULL;
  g_autofree gchar *daemon_url = listen_url_for_policy_server (&listener);
  g_autoptr (GCancellable) cancel = g_cancellable_new ();
  PolicyCheckServer server = {
    .listener = listener, .cancel = cancel, .response_status = 403,
    .response_body = "{\"error\":\"login_denied\"}",
  };
  GThread *thread = g_thread_new ("login-error", policy_check_server_thread,
          &server);
  gchar *argv[] = {WYL_TEST_WYCTL_PATH, "--daemon-url", daemon_url,
                   "auth", "login", "--subject", "alice", "--skip-mfa",
                   "--tenant", "__wr_default", "--token-output", access_path,
                   "--refresh-token-output", refresh_path, NULL};
  g_autofree gchar *out = NULL;
  g_autofree gchar *err = NULL;
  gint status = 0;
  run_child (argv, &out, &err, &status);
  stop_test_server (thread, cancel);
  g_assert_true (WIFEXITED (status));
  g_assert_cmpint (WEXITSTATUS (status), ==, 1);
  g_assert_cmpstr (out, ==, "");
  g_assert_cmpstr (err, ==, "wyctl: login failed: login_denied\n");
  g_free (server.request);
  g_assert_false (g_file_test (access_path, G_FILE_TEST_EXISTS));
  g_assert_false (g_file_test (refresh_path, G_FILE_TEST_EXISTS));
  remove_dir_recursive (dir);
}

static void
test_login_existing_output_prevents_request (gconstpointer data)
{
  gboolean existing_access = GPOINTER_TO_INT (data) != 0;
  g_autofree gchar *dir = g_dir_make_tmp ("wyctl-login-existing-XXXXXX",
          NULL);
  g_assert_nonnull (dir);
  g_autofree gchar *access_path = g_build_filename (dir, "access", NULL);
  g_autofree gchar *refresh_path = g_build_filename (dir, "refresh", NULL);
  const gchar *existing_path = existing_access ? access_path : refresh_path;
  const gchar *other_path = existing_access ? refresh_path : access_path;
  g_assert_true (g_file_set_contents (existing_path, "existing token", -1,
      NULL));
  g_autoptr (GSocketListener) listener = NULL;
  g_autofree gchar *daemon_url = listen_url_for_policy_server (&listener);
  g_autoptr (GCancellable) cancel = g_cancellable_new ();
  PolicyCheckServer server = {
    .listener = listener, .cancel = cancel, .response_status = 403,
    .response_body = "{\"error\":\"login_denied\"}",
  };
  GThread *thread = g_thread_new ("login-existing",
          policy_check_server_thread, &server);
  gchar *argv[] = { WYL_TEST_WYCTL_PATH, "--daemon-url", daemon_url,
                    "auth", "login", "--subject", "alice", "--skip-mfa",
                    "--tenant", "__wr_default", "--token-output", access_path,
                    "--refresh-token-output", refresh_path, NULL };
  g_autofree gchar *out = NULL;
  g_autofree gchar *err = NULL;
  gint status = 0;
  run_child (argv, &out, &err, &status);
  stop_test_server (thread, cancel);
  g_assert_true (WIFEXITED (status));
  g_assert_cmpint (WEXITSTATUS (status), ==, 2);
  g_assert_cmpstr (out, ==, "");
  g_autofree gchar *expected = g_strdup_printf (
    "wyctl: --%s already exists: %s\n",
    existing_access ? "token-output" : "refresh-token-output",
    existing_path);
  g_assert_cmpstr (err, ==, expected);
  g_assert_null (server.request);
  g_assert_false (g_file_test (other_path, G_FILE_TEST_EXISTS));
  remove_dir_recursive (dir);
}

static void
test_login_raced_output_reports_collision (gconstpointer data)
{
  gboolean collide_access = GPOINTER_TO_INT (data) != 0;
  g_autofree gchar *dir = g_dir_make_tmp ("wyctl-login-race-XXXXXX", NULL);
  g_assert_nonnull (dir);
  g_autofree gchar *access_path = g_build_filename (dir, "access", NULL);
  g_autofree gchar *refresh_path = g_build_filename (dir, "refresh", NULL);
  const gchar *collision_path = collide_access ? access_path : refresh_path;
  g_autoptr (GSocketListener) listener = NULL;
  g_autofree gchar *daemon_url = listen_url_for_policy_server (&listener);
  g_autoptr (GCancellable) cancel = g_cancellable_new ();
  PolicyCheckServer server = {
    .listener = listener, .cancel = cancel,
    .response_body = "{\"session_token\":\"session\","
        "\"access_token\":\"new-access\","
        "\"refresh_token\":\"new-refresh\","
        "\"username\":\"alice\","
        "\"tenant\":\"__wr_default\","
        "\"principal_state\":\"authenticated\","
        "\"session_state\":\"active\"}",
    .create_path_before_response = collision_path,
  };
  GThread *thread = g_thread_new ("login-race", policy_check_server_thread,
          &server);
  gchar *argv[] = { WYL_TEST_WYCTL_PATH, "--daemon-url", daemon_url,
                    "--timeout-ms", "1000", "auth", "login", "--subject",
                    "alice", "--skip-mfa", "--tenant", "__wr_default",
                    "--token-output", access_path, "--refresh-token-output",
                    refresh_path, NULL };
  g_autofree gchar *out = NULL;
  g_autofree gchar *err = NULL;
  gint status = 0;
  run_child (argv, &out, &err, &status);
  stop_test_server (thread, cancel);
  g_assert_true (WIFEXITED (status));
  g_assert_cmpint (WEXITSTATUS (status), ==, 1);
  g_assert_cmpstr (out, ==, "");
  assert_child_stderr_has (err, "output already exists:");
  assert_child_stderr_has (err, collision_path);
  assert_child_stderr_has (err, "server logout was attempted");
  g_assert_nonnull (server.request);
  g_assert_nonnull (g_strstr_len (server.request, -1,
      "POST /auth/login?"));
  g_assert_false (g_file_test (collide_access ? refresh_path : access_path,
      G_FILE_TEST_EXISTS));
  remove_dir_recursive (dir);
  g_free (server.request);
}

#define FACT_FORGET_REFUSED \
  "wyctl: fact forget refused: a value holds a control byte, " \
  "--batch-id is \"operator\" or \"reason\", --operator is " \
  "\"reason\", or the request exceeds 4096 bytes\n"
#define FACT_FORGET_UNKNOWN_HINT \
  "wyctl: the forget outcome is unknown; re-run the same command, and a " \
  "404 fact_batch_not_found then means the batch is already erased or " \
  "never existed\n"
#define FACT_REPAIR_REFUSED \
  "wyctl: fact repair refused: a value holds a control byte, " \
  "--batch-id is \"operator\" or \"reason\", --operator is " \
  "\"reason\", or the request exceeds 4096 bytes\n"
#define FACT_REPAIR_UNKNOWN_HINT \
  "wyctl: the repair outcome is unknown; re-run the same command, and a " \
  "404 fact_orphan_repair_candidate_not_found then means the rows are " \
  "already repaired or were never a candidate\n"

/* Run `wyctl fact forget` against a one-request fake daemon answering
 * STATUS with BODY.  EXTRA replaces the default target options when it is
 * not NULL.  With CONFIGURED, the daemon URL, default tenant and default
 * graph come from GSettings instead of the command line, so a command that
 * fell back to them would reach the fake daemon.  RUN->request stays NULL
 * when no request arrived. */
typedef struct
{
  gint exit_status;
  gchar *out;
  gchar *err;
  gchar *request;
} FactForgetRun;

static void
fact_forget_run_clear (FactForgetRun *run)
{
  g_clear_pointer (&run->out, g_free);
  g_clear_pointer (&run->err, g_free);
  g_clear_pointer (&run->request, g_free);
}

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (FactForgetRun, fact_forget_run_clear);

/* As run_fact_forget_case, for `wyctl fact COMMAND` (forget or repair,
 * which take the same target), and the fake daemon answers DELAY_MS late
 * and the command then runs with --timeout-ms 500 instead of 2000. */
static void
run_fact_erase_case_delayed (const gchar *command, guint status,
    const gchar *body, guint delay_ms, const gchar *const *extra,
    gboolean configured, FactForgetRun *run)
{
  g_autofree gchar *token_path = write_token_with_mode ("token-1", 0600);
  g_autoptr (GSocketListener) listener = NULL;
  g_autofree gchar *daemon_url = listen_url_for_policy_server (&listener);
  g_autoptr (GCancellable) cancel = g_cancellable_new ();
  PolicyMutationServer server = {
    .listener = listener, .cancel = cancel, .status = status, .body = body,
    .delay_ms = delay_ms,
  };
  g_autofree gchar *xdg = NULL;
  g_auto (GStrv) envp = NULL;
  if (configured) {
    g_autofree gchar *url_literal = gvariant_literal_for_string (daemon_url);
    const gchar *const keys[] = {
      "daemon-url", "default-tenant", "default-graph", NULL,
    };
    const gchar *const values[] = {url_literal, "'t'", "'g'", NULL};
    xdg = make_keyfile_xdg_dir (keys, values);
    envp = build_gsettings_envp (xdg, FALSE);
  }
  GThread *thread = g_thread_new ("fact-forget",
          policy_mutation_server_thread, &server);
  static const gchar *const target[] = {
    "--tenant", "t", "--graph", "g", "--namespace", "ns", "--relation", "r",
    "--schema-version", "1", "--batch-id", "b 1", "--operator", "ops",
    "--reason", "gdpr erase", "--confirm", NULL,
  };
  g_autoptr (GPtrArray) argv = g_ptr_array_new ();
  g_ptr_array_add (argv, WYL_TEST_WYCTL_PATH);
  if (envp == NULL) {
    g_ptr_array_add (argv, "--daemon-url");
    g_ptr_array_add (argv, daemon_url);
  }
  g_ptr_array_add (argv, "--timeout-ms");
  g_ptr_array_add (argv, delay_ms > 0 ? "500" : "2000");
  g_ptr_array_add (argv, "fact");
  g_ptr_array_add (argv, (gpointer) command);
  for (const gchar *const *arg = extra != NULL ? extra : target; *arg != NULL;
      arg++)
    g_ptr_array_add (argv, (gpointer) *arg);
  g_ptr_array_add (argv, "--access-token-file");
  g_ptr_array_add (argv, token_path);
  g_ptr_array_add (argv, "--guard-timestamp");
  g_ptr_array_add (argv, "123");
  g_ptr_array_add (argv, "--guard-loc-class");
  g_ptr_array_add (argv, "trusted");
  g_ptr_array_add (argv, "--guard-risk");
  g_ptr_array_add (argv, "29");
  g_ptr_array_add (argv, NULL);
  if (envp != NULL)
    run_child_with_env ((gchar **) argv->pdata, envp, &run->out, &run->err,
        &run->exit_status);
  else
    run_child ((gchar **) argv->pdata, &run->out, &run->err,
        &run->exit_status);
  stop_test_server (thread, cancel);
  run->request = server.request;
  g_unlink (token_path);
  if (xdg != NULL)
    remove_dir_recursive (xdg);
}

static void
run_fact_forget_case (guint status, const gchar *body,
    const gchar *const *extra, gboolean configured, FactForgetRun *run)
{
  run_fact_erase_case_delayed ("forget", status, body, 0, extra, configured,
      run);
}

static void
run_fact_repair_case (guint status, const gchar *body,
    const gchar *const *extra, gboolean configured, FactForgetRun *run)
{
  run_fact_erase_case_delayed ("repair", status, body, 0, extra, configured,
      run);
}

static void
assert_fact_forget_exit (const FactForgetRun *run, gint expected)
{
  if (WIFEXITED (run->exit_status)
      && WEXITSTATUS (run->exit_status) == expected)
    return;
  g_printerr ("expected fact forget exit %d; stdout: %s stderr: %s\n",
      expected, run->out, run->err);
  g_assert_not_reached ();
}

static void
test_fact_forget_success (void)
{
  g_auto (FactForgetRun) run = { 0 };
  run_fact_forget_case (200, "{\"ok\":true,\"committed\":true,"
      "\"rows_purged\":3,\"queryable\":true,\"reconcile\":false,"
      "\"engine_generation\":7,\"mutation_class\":\"forget\"}", NULL, FALSE,
      &run);
  assert_fact_forget_exit (&run, 0);
  g_assert_cmpstr (run.out, ==, "action=forget batch_id=b%201 rows_purged=3 "
      "mutation_class=forget reconcile=false\n");
  g_assert_cmpstr (run.err, ==, "");
  g_assert_nonnull (run.request);
  g_assert_true (g_str_has_prefix (run.request,
      "DELETE /facts/t/g/r:forget?"));
  g_assert_nonnull (g_strstr_len (run.request, -1, "namespace=ns"));
  g_assert_nonnull (g_strstr_len (run.request, -1,
      "Authorization: Bearer token-1"));
}

static void
test_fact_forget_audit_failed (void)
{
  g_auto (FactForgetRun) run = { 0 };
  run_fact_forget_case (500, "{\"ok\":false,"
      "\"error\":\"fact_forget_audit_failed\",\"purged\":true,"
      "\"rows_purged\":2,\"mutation_class\":\"forget\"}", NULL, FALSE, &run);
  assert_fact_forget_exit (&run, 5);
  g_assert_cmpstr (run.out, ==, "action=forget batch_id=b%201 rows_purged=2 "
      "purged=true audit=failed\n");
  g_assert_cmpstr (run.err, ==,
      "wyctl: fact forget failed: fact_forget_audit_failed\n"
      "wyctl: rows erased; audit record failed; do not retry\n");
}

/* The error code alone says the rows are gone, even in a body that does not
 * carry the purge fields. */
static void
test_fact_forget_audit_failed_bare (void)
{
  g_auto (FactForgetRun) run = { 0 };
  run_fact_forget_case (500, "{\"error\":\"fact_forget_audit_failed\"}",
      NULL, FALSE, &run);
  assert_fact_forget_exit (&run, 5);
  g_assert_cmpstr (run.out, ==, "");
  g_assert_cmpstr (run.err, ==,
      "wyctl: fact forget failed: fact_forget_audit_failed\n"
      "wyctl: rows erased; audit record failed; do not retry\n");
}

static void
test_fact_forget_status_errors (void)
{
  /* A server error may follow the commit, so it leaves the outcome
   * unknown; a client error or a missing batch does not. */
  static const struct
  {
    guint status;
    const gchar *code;
    gint exit_status;
    gboolean unknown;
  } cases[] = {
    {400, "invalid_fact_forget", 3, FALSE},
    {401, "fact_auth_required", 6, FALSE},
    {403, "fact_forget_denied", 4, FALSE},
    {404, "fact_batch_not_found", 5, FALSE},
    {409, "graph_sealed", 4, FALSE},
    {500, "policy_write_cleanup_failed", 5, TRUE},
    {503, "fact_store_busy", 5, TRUE},
  };
  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++) {
    g_auto (FactForgetRun) run = { 0 };
    g_autofree gchar *body = g_strdup_printf ("{\"error\":\"%s\"}",
            cases[i].code);
    g_autofree gchar *expected = g_strdup_printf (
      "wyctl: fact forget failed: %s\n%s", cases[i].code,
      cases[i].unknown ? FACT_FORGET_UNKNOWN_HINT : "");
    run_fact_forget_case (cases[i].status, body, NULL, FALSE, &run);
    assert_fact_forget_exit (&run, cases[i].exit_status);
    g_assert_cmpstr (run.out, ==, "");
    g_assert_cmpstr (run.err, ==, expected);
  }
}

/*
 * #1324: forget sent without the client's timeout.  A 403 that arrives
 * after the 500 ms budget made wyctl wait for it and exit 4; now the
 * request is abandoned, and since the erase may have committed, the
 * outcome is reported as unknown.
 */
static void
test_fact_forget_times_out (void)
{
  g_auto (FactForgetRun) run = { 0 };
  run_fact_erase_case_delayed ("forget", 403,
      "{\"error\":\"fact_forget_denied\"}", 2000, NULL, FALSE, &run);
  assert_fact_forget_exit (&run, 5);
  g_assert_nonnull (run.request);
  g_assert_cmpstr (run.out, ==, "");
  g_assert_cmpstr (run.err, ==,
      "wyctl: fact forget failed: fact_forget_failed\n"
      FACT_FORGET_UNKNOWN_HINT);
}

/* Run `wyctl fact ACTION` with a one-row CSV batch, so the request reaches
 * the fake daemon, which answers STATUS with BODY after DELAY_MS.  STATUS 0
 * means nothing listens.  A delayed answer runs with --timeout-ms 500. */
static void
run_fact_mutation_case (const gchar *action, guint status, const gchar *body,
    guint delay_ms, gint *out_exit, gchar **out_stdout, gchar **out_stderr,
    gchar **out_request)
{
  g_autofree gchar *token_path = write_token_with_mode ("token-1", 0600);
  g_autofree gchar *input_path = NULL;
  g_autoptr (GError) error = NULL;
  gint fd = g_file_open_tmp ("wyctl-fact-rows-XXXXXX.csv", &input_path,
          &error);
  g_assert_no_error (error);
  g_assert_true (g_close (fd, NULL));
  g_assert_true (g_file_set_contents (input_path, "value\n1\n", -1, &error));
  g_assert_no_error (error);

  g_autoptr (GSocketListener) listener = NULL;
  g_autofree gchar *daemon_url = listen_url_for_policy_server (&listener);
  g_autoptr (GCancellable) cancel = g_cancellable_new ();
  PolicyMutationServer server = {
    .listener = listener, .cancel = cancel, .status = status, .body = body,
    .delay_ms = delay_ms,
  };
  GThread *thread = NULL;
  if (status != 0)
    thread = g_thread_new ("fact-mutation", policy_mutation_server_thread,
            &server);
  else
    g_socket_listener_close (listener);
  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH, "--daemon-url", daemon_url,
    "--timeout-ms", delay_ms > 0 ? "500" : "2000",
    "fact", (gchar *) action, "--tenant", "t", "--graph", "g",
    "--namespace", "ns", "--relation", "r", "--schema-version", "1",
    "--batch-id", "b1", "--idempotency-key", "k1", "--format", "csv",
    "--input", input_path, "--access-token-file", token_path,
    "--guard-timestamp", "123", "--guard-loc-class", "trusted",
    "--guard-risk", "29", NULL,
  };
  run_child (argv, out_stdout, out_stderr, out_exit);
  if (thread != NULL)
    stop_test_server (thread, cancel);
  *out_request = server.request;
  g_unlink (input_path);
  g_unlink (token_path);
}

/*
 * #1324: fact put and retract sent without the client's timeout, so a late
 * 403 made wyctl wait and exit 4.  Now the request is abandoned in time,
 * and because the daemon may have applied the batch, wyctl says how to find
 * out: the same keys replay instead of applying twice.  A refused
 * connection leaves the outcome just as unknown to the client.
 */
static void
assert_fact_mutation_unknown (const gchar *action, guint status,
    const gchar *body, guint delay_ms)
{
  gint wait_status = 0;
  g_autofree gchar *out = NULL;
  g_autofree gchar *err = NULL;
  g_autofree gchar *request = NULL;
  run_fact_mutation_case (action, status, body, delay_ms, &wait_status, &out,
      &err, &request);
  g_autofree gchar *expected = g_strdup_printf (
    "wyctl: fact %s failed: fact_%s_failed\n"
    "wyctl: the %s outcome is unknown; re-running the same command with the "
    "same --batch-id and --idempotency-key is safe, and replay=true then "
    "means it was applied\n", action,
    g_strcmp0 (action, "put") == 0 ? "append" : action, action);
  g_assert_true (WIFEXITED (wait_status));
  g_assert_cmpint (WEXITSTATUS (wait_status), ==, 5);
  g_assert_cmpstr (out, ==, "");
  g_assert_cmpstr (err, ==, expected);
  if (status != 0)
    g_assert_nonnull (request);
}

static void
test_fact_mutation_times_out (void)
{
  assert_fact_mutation_unknown ("put", 403,
      "{\"error\":\"fact_append_denied\"}", 2000);
  assert_fact_mutation_unknown ("retract", 403,
      "{\"error\":\"fact_retract_denied\"}", 2000);
  assert_fact_mutation_unknown ("update", 403,
      "{\"error\":\"fact_update_denied\"}", 2000);
  assert_fact_mutation_unknown ("put", 0, NULL, 0);
  assert_fact_mutation_unknown ("retract", 0, NULL, 0);
  assert_fact_mutation_unknown ("update", 0, NULL, 0);
}

/* Run `wyctl fact update` with |target| in place of the relation and
 * schema-version options, against the fake daemon answering STATUS with
 * BODY; the input rows carry op, relation and schema version first. */
static void
run_fact_graph_update_case (guint status, const gchar *body,
    const gchar *const *target, gint *out_exit, gchar **out_stdout,
    gchar **out_stderr, gchar **out_request)
{
  g_autofree gchar *token_path = write_token_with_mode ("token-1", 0600);
  g_autofree gchar *input_path = NULL;
  g_autoptr (GError) error = NULL;
  gint fd = g_file_open_tmp ("wyctl-fact-graph-rows-XXXXXX.csv", &input_path,
          &error);
  g_assert_no_error (error);
  g_assert_true (g_close (fd, NULL));
  g_assert_true (g_file_set_contents (input_path,
      "retract,r,1,1\nassert,s,2,2\n", -1, &error));
  g_assert_no_error (error);

  g_autoptr (GSocketListener) listener = NULL;
  g_autofree gchar *daemon_url = listen_url_for_policy_server (&listener);
  g_autoptr (GCancellable) cancel = g_cancellable_new ();
  PolicyMutationServer server = {
    .listener = listener, .cancel = cancel, .status = status, .body = body,
  };
  GThread *thread = g_thread_new ("fact-graph-update",
          policy_mutation_server_thread, &server);
  g_autoptr (GPtrArray) argv = g_ptr_array_new ();
  const gchar *const head[] = {
    WYL_TEST_WYCTL_PATH, "--daemon-url", daemon_url, "--timeout-ms", "2000",
    "fact", "update", "--tenant", "t", "--graph", "g", "--namespace", "ns",
  };
  const gchar *const tail[] = {
    "--batch-id", "b1", "--idempotency-key", "k1", "--format", "csv",
    "--input", input_path, "--access-token-file", token_path,
    "--guard-timestamp", "123", "--guard-loc-class", "trusted",
    "--guard-risk", "29",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (head); i++)
    g_ptr_array_add (argv, (gpointer) head[i]);
  for (gsize i = 0; target != NULL && target[i] != NULL; i++)
    g_ptr_array_add (argv, (gpointer) target[i]);
  for (gsize i = 0; i < G_N_ELEMENTS (tail); i++)
    g_ptr_array_add (argv, (gpointer) tail[i]);
  g_ptr_array_add (argv, NULL);
  run_child ((gchar **) argv->pdata, out_stdout, out_stderr, out_exit);
  stop_test_server (thread, cancel);
  *out_request = server.request;
  g_unlink (input_path);
  g_unlink (token_path);
}

/* #1393: wyctl fact update without --relation is the graph-wide update.  It
 * posts the rows, which name their own relation and schema version, to the
 * graph's :update route with no relation or schema version in the query,
 * and prints the same receipt.  --schema-version without --relation names
 * nothing and is refused before any request. */
static void
test_fact_update_graph_posts_graph_route (void)
{
  gint wait_status = 0;
  g_autofree gchar *out = NULL;
  g_autofree gchar *err = NULL;
  g_autofree gchar *request = NULL;
  run_fact_graph_update_case (200,
      "{\"ok\":true,\"inserted\":true,\"batch_id\":\"b1\","
      "\"committed\":true,\"mutation_class\":\"committed_ready\","
      "\"queryable\":true,\"reconcile\":false}", NULL, &wait_status, &out,
      &err, &request);
  g_assert_true (WIFEXITED (wait_status));
  g_assert_cmpint (WEXITSTATUS (wait_status), ==, 0);
  g_assert_cmpstr (err, ==, "");
  g_assert_cmpstr (out, ==, "action=update batch_id=b1 operation_id=k1 "
      "replay=false mutation_class=committed_ready effect=unknown\n");
  g_assert_nonnull (request);
  g_assert_true (g_str_has_prefix (request, "POST /facts/t/g:update?"));
  g_assert_null (strstr (request, "schema_version="));
  g_assert_null (strstr (request, "relation="));
  g_assert_nonnull (strstr (request, "&namespace=ns&"));
  g_assert_nonnull (strstr (request, "retract\tr\t1\t1\nassert\ts\t2\t2\n"));

  g_clear_pointer (&out, g_free);
  g_clear_pointer (&err, g_free);
  g_clear_pointer (&request, g_free);
  static const gchar *const version_only[] = { "--schema-version", "1", NULL };
  run_fact_graph_update_case (200, "{}", version_only, &wait_status, &out,
      &err, &request);
  g_assert_true (WIFEXITED (wait_status));
  g_assert_cmpint (WEXITSTATUS (wait_status), ==, 2);
  g_assert_cmpstr (out, ==, "");
  g_assert_cmpstr (err, ==, "wyctl: a graph-wide fact update takes no "
      "--schema-version; each input row names its relation's\n");
  g_assert_null (request);
}

/* fact put without --relation is still a missing target, not a graph-wide
 * put. */
static void
test_fact_put_needs_relation (void)
{
  g_autofree gchar *token_path = write_token_with_mode ("token-1", 0600);
  g_autofree gchar *input_path = NULL;
  g_autoptr (GError) error = NULL;
  gint fd = g_file_open_tmp ("wyctl-fact-rows-XXXXXX.csv", &input_path,
          &error);
  g_assert_no_error (error);
  g_assert_true (g_close (fd, NULL));
  g_assert_true (g_file_set_contents (input_path, "value\n1\n", -1, &error));
  g_assert_no_error (error);
  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH, "--daemon-url", "http://127.0.0.1:9/",
    "fact", "put", "--tenant", "t", "--graph", "g", "--namespace", "ns",
    "--schema-version", "1", "--batch-id", "b1", "--idempotency-key", "k1",
    "--format", "csv", "--input", input_path, "--access-token-file",
    token_path, "--guard-timestamp", "123", "--guard-loc-class", "trusted",
    "--guard-risk", "29", NULL,
  };
  gint wait_status = 0;
  g_autofree gchar *out = NULL;
  g_autofree gchar *err = NULL;
  run_child (argv, &out, &err, &wait_status);
  g_assert_true (WIFEXITED (wait_status));
  g_assert_cmpint (WEXITSTATUS (wait_status), ==, 2);
  g_assert_cmpstr (out, ==, "");
  g_assert_cmpstr (err, ==, "wyctl: missing fact put target option\n");
  g_unlink (input_path);
  g_unlink (token_path);
}

/* #1344: wyctl fact update posts to :update and prints the same receipt as
 * put and retract, naming its own action. */
static void
test_fact_update_posts_update_route (void)
{
  gint wait_status = 0;
  g_autofree gchar *out = NULL;
  g_autofree gchar *err = NULL;
  g_autofree gchar *request = NULL;
  run_fact_mutation_case ("update", 200,
      "{\"ok\":true,\"inserted\":true,\"batch_id\":\"b1\","
      "\"committed\":true,\"mutation_class\":\"committed_ready\","
      "\"queryable\":true,\"reconcile\":false}", 0, &wait_status, &out,
      &err, &request);
  g_assert_true (WIFEXITED (wait_status));
  g_assert_cmpint (WEXITSTATUS (wait_status), ==, 0);
  g_assert_cmpstr (err, ==, "");
  g_assert_cmpstr (out, ==, "action=update batch_id=b1 operation_id=k1 "
      "replay=false mutation_class=committed_ready effect=unknown\n");
  g_assert_nonnull (request);
  g_assert_true (g_str_has_prefix (request, "POST /facts/t/g/r:update?"));
}

/*
 * #1331: the fact paths stored the daemon's "error" string without the
 * checks the other paths apply, so a misbehaving daemon could write escape
 * sequences to the operator's terminal through wyctl.  Such a code is now
 * dropped and wyctl prints its fixed fallback instead.
 */
static void
test_fact_unsafe_error_code_not_printed (void)
{
  static const gchar *const bodies[] = {
    "{\"error\":\"fact_\x1b]0;owned\x07" "denied\"}",
    "{\"error\":\"fact\ndenied\"}",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (bodies); i++) {
    g_auto (FactForgetRun) run = { 0 };
    run_fact_forget_case (403, bodies[i], NULL, FALSE, &run);
    assert_fact_forget_exit (&run, 4);
    g_assert_cmpstr (run.out, ==, "");
    g_assert_cmpstr (run.err, ==, "wyctl: fact forget failed: "
        "fact_forget_failed\n");

    gint wait_status = 0;
    g_autofree gchar *out = NULL;
    g_autofree gchar *err = NULL;
    g_autofree gchar *request = NULL;
    run_fact_mutation_case ("put", 403, bodies[i], 0, &wait_status, &out,
        &err, &request);
    g_assert_true (WIFEXITED (wait_status));
    g_assert_cmpint (WEXITSTATUS (wait_status), ==, 4);
    g_assert_nonnull (request);
    g_assert_cmpstr (out, ==, "");
    g_assert_cmpstr (err, ==, "wyctl: fact put failed: fact_append_failed\n");
  }
}

/* Answer the requests of one wyctl run in order, one connection each. */
typedef struct
{
  PolicyMutationServer *servers;
  guint n_servers;
} PolicyMutationSequence;

static gpointer
policy_mutation_sequence_thread (gpointer data)
{
  PolicyMutationSequence *sequence = data;
  for (guint i = 0; i < sequence->n_servers; i++)
    (void) policy_mutation_server_thread (&sequence->servers[i]);
  return NULL;
}

#define MFA_ENROLL_START_LOST_HINT \
  "wyctl: no enrollment secret was received; re-running the same command " \
  "is safe\n"
#define MFA_ENROLL_CONFIRM_LOST_HINT \
  "wyctl: the enrollment outcome is unknown; keep this authenticator entry " \
  "and re-run the same command: HTTP 409 mfa_already_enrolled then means " \
  "this entry is enrolled\n"

/* Run online `wyctl mfa enroll' with --timeout-ms 500 against SERVERS,
 * feeding INPUT on stdin, and return how long it took. */
static gint64
run_online_mfa_enroll (PolicyMutationServer *servers, guint n_servers,
    const gchar *input, gint *out_exit, gchar **out_stdout,
    gchar **out_stderr)
{
  g_autofree gchar *token_path = write_token_with_mode ("token-1", 0600);
  g_autoptr (GSocketListener) listener = NULL;
  g_autofree gchar *daemon_url = listen_url_for_policy_server (&listener);
  g_autoptr (GCancellable) cancel = g_cancellable_new ();
  for (guint i = 0; i < n_servers; i++) {
    servers[i].listener = listener;
    servers[i].cancel = cancel;
  }
  PolicyMutationSequence sequence = { servers, n_servers };
  GThread *thread = g_thread_new ("mfa-enroll",
          policy_mutation_sequence_thread, &sequence);
  const gchar *argv[] = {
    WYL_TEST_WYCTL_PATH, "--daemon-url", daemon_url, "--timeout-ms", "500",
    "mfa", "enroll", "--subject", "alice", "--access-token-file", token_path,
    NULL,
  };
  g_autoptr (GError) error = NULL;
  gint64 started = g_get_monotonic_time ();
  g_autoptr (GSubprocess) child = g_subprocess_newv (argv,
          G_SUBPROCESS_FLAGS_STDIN_PIPE | G_SUBPROCESS_FLAGS_STDOUT_PIPE
          | G_SUBPROCESS_FLAGS_STDERR_PIPE, &error);
  g_assert_no_error (error);
  g_assert_true (g_subprocess_communicate_utf8 (child, input, NULL,
      out_stdout, out_stderr, &error));
  g_assert_no_error (error);
  gint64 elapsed_ms = (g_get_monotonic_time () - started) / 1000;
  *out_exit = g_subprocess_get_status (child);
  stop_test_server (thread, cancel);
  g_unlink (token_path);
  return elapsed_ms;
}

/*
 * #1328: the online enrollment requests ignored --timeout-ms, so a daemon
 * that accepted the connection and never answered held wyctl forever.  A
 * lost start answer leaves at most a pending challenge, which the next
 * start for the same session replaces, so wyctl says a re-run is safe.
 */
static void
test_mfa_enroll_start_times_out (void)
{
  PolicyMutationServer servers[] = {
    {.status = 200, .body = "{}", .delay_ms = 10000},
  };
  gint wait_status = 0;
  g_autofree gchar *out = NULL;
  g_autofree gchar *err = NULL;
  gint64 elapsed_ms = run_online_mfa_enroll (servers, G_N_ELEMENTS (servers),
          NULL, &wait_status, &out, &err);
  g_autofree gchar *request = servers[0].request;
  g_assert_true (WIFEXITED (wait_status));
  g_assert_cmpint (WEXITSTATUS (wait_status), ==, 1);
  g_assert_cmpint (elapsed_ms, <, 5000);
  g_assert_nonnull (request);
  g_assert_true (g_str_has_prefix (request, "POST /auth/mfa/enroll/start?"));
  g_assert_cmpstr (out, ==, "");
  g_assert_true (g_str_has_prefix (err, "wyctl: online MFA request failed: "));
  g_assert_true (g_str_has_suffix (err, MFA_ENROLL_START_LOST_HINT));
}

/*
 * #1328: a lost confirm answer may follow a committed enrollment.  The
 * challenge was spent either way, and a second enrollment is refused with
 * mfa_already_enrolled, so the operator keeps this entry and re-runs to
 * find out.
 */
static void
test_mfa_enroll_confirm_times_out (void)
{
  PolicyMutationServer servers[] = {
    {.status = 200, .body = "{\"challenge\":\"c1\","
         "\"otpauth_uri\":\"otpauth://totp/alice\","
         "\"secret_base32\":\"JBSWY3DP\"}"},
    {.status = 200, .body = "{\"ok\":true}", .delay_ms = 10000},
  };
  gint wait_status = 0;
  g_autofree gchar *out = NULL;
  g_autofree gchar *err = NULL;
  gint64 elapsed_ms = run_online_mfa_enroll (servers, G_N_ELEMENTS (servers),
          "123456\n", &wait_status, &out, &err);
  g_autofree gchar *start_request = servers[0].request;
  g_autofree gchar *confirm_request = servers[1].request;
  g_assert_true (WIFEXITED (wait_status));
  g_assert_cmpint (WEXITSTATUS (wait_status), ==, 1);
  g_assert_cmpint (elapsed_ms, <, 5000);
  g_assert_nonnull (start_request);
  g_assert_nonnull (confirm_request);
  g_assert_true (g_str_has_prefix (confirm_request,
      "POST /auth/mfa/enroll/confirm?"));
  g_assert_nonnull (strstr (confirm_request,
      "{\"challenge\":\"c1\",\"code\":\"123456\"}"));
  g_assert_cmpstr (out, ==, "otpauth_uri=otpauth://totp/alice\n"
      "secret_base32=JBSWY3DP\n");
  g_assert_nonnull (strstr (err, "wyctl: online MFA request failed: "));
  g_assert_true (g_str_has_suffix (err, MFA_ENROLL_CONFIRM_LOST_HINT));
}

/* An answer, even a refusal, is not a lost outcome: no hint. */
static void
test_mfa_enroll_confirm_refused_has_no_hint (void)
{
  PolicyMutationServer servers[] = {
    {.status = 200, .body = "{\"challenge\":\"c1\","
         "\"otpauth_uri\":\"otpauth://totp/alice\","
         "\"secret_base32\":\"JBSWY3DP\"}"},
    {.status = 401, .body = "{\"error\":\"invalid_mfa_enroll_code\"}"},
  };
  gint wait_status = 0;
  g_autofree gchar *out = NULL;
  g_autofree gchar *err = NULL;
  (void) run_online_mfa_enroll (servers, G_N_ELEMENTS (servers), "123456\n",
      &wait_status, &out, &err);
  g_free (servers[0].request);
  g_free (servers[1].request);
  g_assert_true (WIFEXITED (wait_status));
  g_assert_cmpint (WEXITSTATUS (wait_status), ==, 1);
  g_assert_true (g_str_has_suffix (err, "wyctl: online MFA request failed "
      "(HTTP 401): {\"error\":\"invalid_mfa_enroll_code\"}\n"));
  g_assert_null (strstr (err, "outcome is unknown"));
}

#define LOGOUT_UNKNOWN_HINT \
  "wyctl: the logout outcome is unknown; re-run the same command with a " \
  "larger --timeout-ms\n"
#define LOGOUT_REFUSED_HINT \
  "wyctl: the access token was refused; run auth refresh with the same " \
  "files: refresh_auth_required means no session is left and both files " \
  "can be deleted, a successful refresh means it is live, so log out " \
  "again\n"

/*
 * #1324: auth logout never read --timeout-ms, so it waited however long
 * the daemon took and accepted any value for the flag.  The test daemon
 * answers 200 well after the 500 ms budget: before the fix the logout
 * waited, succeeded and removed both token files; now it gives up, keeps
 * them, and the server's captured request shows it was sent.
 */
static void
test_auth_logout_times_out (void)
{
  g_autofree gchar *access_path = write_token_with_mode ("access-1", 0600);
  g_autofree gchar *refresh_path = write_token_with_mode ("refresh-1", 0600);
  g_autoptr (GSocketListener) listener = NULL;
  g_autofree gchar *daemon_url = listen_url_for_policy_server (&listener);
  g_autoptr (GCancellable) cancel = g_cancellable_new ();
  PolicyMutationServer server = {
    .listener = listener, .cancel = cancel, .status = 200, .body = "{}",
    .delay_ms = 2000,
  };
  GThread *thread = g_thread_new ("logout", policy_mutation_server_thread,
          &server);
  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH, "--daemon-url", daemon_url, "--timeout-ms", "500",
    "auth", "logout", "--tenant", "__wr_default", "--token-file",
    access_path, "--refresh-token-file", refresh_path, NULL,
  };
  g_autofree gchar *out = NULL;
  g_autofree gchar *err = NULL;
  gint wait_status = 0;
  run_child (argv, &out, &err, &wait_status);
  stop_test_server (thread, cancel);
  g_autofree gchar *request = server.request;

  g_assert_true (WIFEXITED (wait_status));
  g_assert_cmpint (WEXITSTATUS (wait_status), ==, 1);
  g_assert_cmpstr (out, ==, "");
  g_assert_cmpstr (err, ==,
      "wyctl: logout failed: logout_failed; local token files were "
      "retained\n" LOGOUT_UNKNOWN_HINT);
  g_assert_nonnull (request);
  g_assert_true (g_file_test (access_path, G_FILE_TEST_EXISTS));
  g_assert_true (g_file_test (refresh_path, G_FILE_TEST_EXISTS));
  g_unlink (access_path);
  g_unlink (refresh_path);
}

/*
 * #1333: a logout the daemon refused tells the operator how to settle the
 * retained files.  A 401 logout_auth_required follows a timed-out logout
 * that did revoke the session, but also an access token that merely
 * expired, so the hint routes through auth refresh, whose answer decides:
 * refresh_auth_required means no session is left to log out.  An answer
 * that settles the request otherwise (here a sealed tenant) gets neither
 * hint.
 */
static void
run_auth_logout_refused_case (guint status, const gchar *body,
    const gchar *expected_err)
{
  g_autofree gchar *access_path = write_token_with_mode ("access-1", 0600);
  g_autofree gchar *refresh_path = write_token_with_mode ("refresh-1", 0600);
  g_autoptr (GSocketListener) listener = NULL;
  g_autofree gchar *daemon_url = listen_url_for_policy_server (&listener);
  g_autoptr (GCancellable) cancel = g_cancellable_new ();
  PolicyMutationServer server = {
    .listener = listener, .cancel = cancel, .status = status, .body = body,
  };
  GThread *thread = g_thread_new ("logout", policy_mutation_server_thread,
          &server);
  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH, "--daemon-url", daemon_url, "auth", "logout",
    "--tenant", "__wr_default", "--token-file", access_path,
    "--refresh-token-file", refresh_path, NULL,
  };
  g_autofree gchar *out = NULL;
  g_autofree gchar *err = NULL;
  gint wait_status = 0;
  run_child (argv, &out, &err, &wait_status);
  stop_test_server (thread, cancel);
  g_autofree gchar *request = server.request;

  g_assert_true (WIFEXITED (wait_status));
  g_assert_cmpint (WEXITSTATUS (wait_status), ==, 1);
  g_assert_cmpstr (out, ==, "");
  g_assert_cmpstr (err, ==, expected_err);
  g_assert_nonnull (request);
  g_assert_true (g_file_test (access_path, G_FILE_TEST_EXISTS));
  g_assert_true (g_file_test (refresh_path, G_FILE_TEST_EXISTS));
  g_unlink (access_path);
  g_unlink (refresh_path);
}

static void
test_auth_logout_refused_token_names_refresh (void)
{
  run_auth_logout_refused_case (401,
      "{\"error\":\"logout_auth_required\"}",
      "wyctl: logout failed: logout_auth_required; local token files were "
      "retained\n" LOGOUT_REFUSED_HINT);
}

static void
test_auth_logout_server_error_is_unknown (void)
{
  run_auth_logout_refused_case (500, "{\"error\":\"logout_failed\"}",
      "wyctl: logout failed: logout_failed; local token files were "
      "retained\n" LOGOUT_UNKNOWN_HINT);
}

static void
test_auth_logout_settled_refusal_has_no_hint (void)
{
  run_auth_logout_refused_case (409, "{\"error\":\"tenant_sealed\"}",
      "wyctl: logout failed: tenant_sealed; local token files were "
      "retained\n");
}

/*
 * #1327: libsoup drops a response that sends nothing for its own 60 s I/O
 * timeout, whatever --timeout-ms allows, so raising the limit alone would
 * still give up at a minute.  The daemon here answers after 61 s within a
 * 120 s budget.  Each case lasts over a minute, so it runs only in slow
 * mode, from its own meson test; the status probe uses wyctl's session and
 * logout the client library's.
 */
#define LONG_REQUEST_DELAY_MS 61000

static void
run_long_request_case (gchar **argv_tail, gint expected_exit,
    gchar **out_stdout, gchar **out_stderr, gchar **out_request)
{
  g_autoptr (GSocketListener) listener = NULL;
  g_autofree gchar *daemon_url = listen_url_for_policy_server (&listener);
  g_autoptr (GCancellable) cancel = g_cancellable_new ();
  PolicyMutationServer server = {
    .listener = listener, .cancel = cancel, .status = 200,
    .body = "{\"status\":\"ok\"}", .delay_ms = LONG_REQUEST_DELAY_MS,
  };
  GThread *thread = g_thread_new ("long-request",
          policy_mutation_server_thread, &server);
  g_autoptr (GPtrArray) argv = g_ptr_array_new ();
  g_ptr_array_add (argv, WYL_TEST_WYCTL_PATH);
  g_ptr_array_add (argv, "--daemon-url");
  g_ptr_array_add (argv, daemon_url);
  g_ptr_array_add (argv, "--timeout-ms");
  g_ptr_array_add (argv, "120000");
  for (gchar **arg = argv_tail; *arg != NULL; arg++)
    g_ptr_array_add (argv, *arg);
  g_ptr_array_add (argv, NULL);
  gint wait_status = 0;
  run_child ((gchar **) argv->pdata, out_stdout, out_stderr, &wait_status);
  stop_test_server (thread, cancel);
  *out_request = server.request;

  g_assert_true (WIFEXITED (wait_status));
  g_assert_cmpint (WEXITSTATUS (wait_status), ==, expected_exit);
}

static void
test_status_outlasts_soup_io_timeout (void)
{
  if (!g_test_slow ()) {
    g_test_skip ("waits over a minute; run with -m slow");
    return;
  }
  gchar *tail[] = { "status", NULL };
  g_autofree gchar *out = NULL;
  g_autofree gchar *err = NULL;
  g_autofree gchar *request = NULL;
  run_long_request_case (tail, 0, &out, &err, &request);
  g_assert_cmpstr (err, ==, "");
  g_assert_nonnull (request);
}

static void
test_auth_logout_outlasts_soup_io_timeout (void)
{
  if (!g_test_slow ()) {
    g_test_skip ("waits over a minute; run with -m slow");
    return;
  }
  g_autofree gchar *access_path = write_token_with_mode ("access-1", 0600);
  g_autofree gchar *refresh_path = write_token_with_mode ("refresh-1", 0600);
  gchar *tail[] = {
    "auth", "logout", "--tenant", "__wr_default", "--token-file",
    access_path, "--refresh-token-file", refresh_path, NULL,
  };
  g_autofree gchar *out = NULL;
  g_autofree gchar *err = NULL;
  g_autofree gchar *request = NULL;
  run_long_request_case (tail, 0, &out, &err, &request);
  g_assert_cmpstr (out, ==, "");
  g_assert_cmpstr (err, ==, "");
  g_assert_nonnull (request);
  g_assert_false (g_file_test (access_path, G_FILE_TEST_EXISTS));
  g_assert_false (g_file_test (refresh_path, G_FILE_TEST_EXISTS));
}

/* The flag is now validated like every other command's, before anything
 * is read or sent. */
static void
test_auth_logout_rejects_invalid_timeout (void)
{
  g_autofree gchar *access_path = write_token_with_mode ("access-1", 0600);
  g_autofree gchar *refresh_path = write_token_with_mode ("refresh-1", 0600);
  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH, "--daemon-url", "http://127.0.0.1:1",
    "--timeout-ms", "3600001", "auth", "logout", "--tenant", "__wr_default",
    "--token-file", access_path, "--refresh-token-file", refresh_path, NULL,
  };
  g_autofree gchar *out = NULL;
  g_autofree gchar *err = NULL;
  gint wait_status = 0;
  run_child (argv, &out, &err, &wait_status);
  g_assert_true (WIFEXITED (wait_status));
  g_assert_cmpint (WEXITSTATUS (wait_status), ==, 2);
  g_assert_cmpstr (out, ==, "");
  g_assert_cmpstr (err, ==, "wyctl: invalid timeout\n");
  g_assert_true (g_file_test (access_path, G_FILE_TEST_EXISTS));
  g_assert_true (g_file_test (refresh_path, G_FILE_TEST_EXISTS));
  g_unlink (access_path);
  g_unlink (refresh_path);
}

static void
test_fact_forget_unknown_outcome (void)
{
  g_autofree gchar *token_path = write_token_with_mode ("token-1", 0600);
  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH, "--daemon-url", "http://127.0.0.1:1",
    "--timeout-ms", "1000", "fact", "forget", "--tenant", "t", "--graph", "g",
    "--namespace", "ns", "--relation", "r", "--schema-version", "1",
    "--batch-id", "b", "--operator", "ops", "--reason", "why", "--confirm",
    "--access-token-file", token_path, "--guard-timestamp", "123",
    "--guard-loc-class", "trusted", "--guard-risk", "29", NULL,
  };
  g_autofree gchar *out = NULL;
  g_autofree gchar *err = NULL;
  gint status = 0;
  run_child (argv, &out, &err, &status);
  g_unlink (token_path);
  g_assert_true (WIFEXITED (status));
  g_assert_cmpint (WEXITSTATUS (status), ==, 5);
  g_assert_cmpstr (out, ==, "");
  assert_child_stderr_has (err, "wyctl: fact forget failed: ");
  assert_child_stderr_has (err, "the forget outcome is unknown; re-run the "
      "same command, and a 404 fact_batch_not_found then means the batch is "
      "already erased or never existed");
}

/* A success status with a body wyctl cannot read leaves the outcome
 * unknown too. */
static void
test_fact_forget_unreadable_success (void)
{
  g_auto (FactForgetRun) run = { 0 };
  run_fact_forget_case (200, "{}", NULL, FALSE, &run);
  assert_fact_forget_exit (&run, 5);
  g_assert_cmpstr (run.out, ==, "");
  g_assert_cmpstr (run.err, ==, "wyctl: fact forget failed: "
      "fact_forget_failed\n" FACT_FORGET_UNKNOWN_HINT);
}

/* Every refusal happens before a request, and never reads as a transport
 * failure. */
static void
test_fact_forget_refusals (void)
{
  static const gchar *const no_confirm[] = {
    "--tenant", "t", "--graph", "g", "--namespace", "ns", "--relation", "r",
    "--schema-version", "1", "--batch-id", "b", "--operator", "ops",
    "--reason", "why", NULL,
  };
  static const gchar *const no_graph[] = {
    "--tenant", "t", "--namespace", "ns", "--relation", "r",
    "--schema-version", "1", "--batch-id", "b", "--operator", "ops",
    "--reason", "why", "--confirm", NULL,
  };
  static const gchar *const no_reason[] = {
    "--tenant", "t", "--graph", "g", "--namespace", "ns", "--relation", "r",
    "--schema-version", "1", "--batch-id", "b", "--operator", "ops",
    "--confirm", NULL,
  };
  static const gchar *const control_byte[] = {
    "--tenant", "t", "--graph", "g", "--namespace", "ns", "--relation", "r",
    "--schema-version", "1", "--batch-id", "b", "--operator", "ops",
    "--reason", "line\nbreak", "--confirm", NULL,
  };
  static const gchar *const delete_byte[] = {
    "--tenant", "t", "--graph", "g", "--namespace", "ns", "--relation", "r",
    "--schema-version", "1", "--batch-id", "b", "--operator", "ops\x7f",
    "--reason", "why", "--confirm", NULL,
  };
  static const gchar *const reserved_batch[] = {
    "--tenant", "t", "--graph", "g", "--namespace", "ns", "--relation", "r",
    "--schema-version", "1", "--batch-id", "reason", "--operator", "ops",
    "--reason", "why", "--confirm", NULL,
  };
  static const struct
  {
    const gchar *const *args;
    const gchar *err;
  } cases[] = {
    {no_confirm, "wyctl: fact forget erases the batch permanently; "
     "pass --confirm\n"},
    {no_graph, "wyctl: fact forget needs --tenant and --graph on the "
     "command line\n"},
    {no_reason, "wyctl: missing fact forget target option\n"},
    {control_byte, FACT_FORGET_REFUSED},
    {delete_byte, FACT_FORGET_REFUSED},
    {reserved_batch, FACT_FORGET_REFUSED},
  };
  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++) {
    g_auto (FactForgetRun) run = { 0 };
    run_fact_forget_case (200, "{}", cases[i].args, FALSE, &run);
    assert_fact_forget_exit (&run, 2);
    g_assert_null (run.request);
    g_assert_cmpstr (run.out, ==, "");
    g_assert_cmpstr (run.err, ==, cases[i].err);
  }
}

/* The configured default tenant and graph are never an erase target. */
static void
test_fact_forget_ignores_configured_target (void)
{
  static const gchar *const configured[] = {
    "--namespace", "ns", "--relation", "r", "--schema-version", "1",
    "--batch-id", "b", "--operator", "ops", "--reason", "why", "--confirm",
    NULL,
  };
  g_auto (FactForgetRun) run = { 0 };
  run_fact_forget_case (200, "{}", configured, TRUE, &run);
  assert_fact_forget_exit (&run, 2);
  g_assert_null (run.request);
  g_assert_cmpstr (run.out, ==, "");
  g_assert_cmpstr (run.err, ==, "wyctl: fact forget needs --tenant and "
      "--graph on the command line\n");

  /* Positive control: the same keyfile environment does reach the fake
   * daemon once the target is typed, so the refusal above is not an
   * environment that could reach nothing. */
  static const gchar *const typed[] = {
    "--tenant", "t", "--graph", "g", "--namespace", "ns", "--relation", "r",
    "--schema-version", "1", "--batch-id", "b", "--operator", "ops",
    "--reason", "why", "--confirm", NULL,
  };
  g_auto (FactForgetRun) control = { 0 };
  run_fact_forget_case (200, "{\"ok\":true,\"committed\":true,"
      "\"rows_purged\":1,\"queryable\":true,\"reconcile\":true,"
      "\"engine_generation\":2,\"mutation_class\":\"committed_degraded\","
      "\"degraded_class\":\"replay\"}", typed, TRUE, &control);
  assert_fact_forget_exit (&control, 0);
  g_assert_nonnull (control.request);
  g_assert_true (g_str_has_prefix (control.request,
      "DELETE /facts/t/g/r:forget?"));
  g_assert_cmpstr (control.out, ==, "action=forget batch_id=b rows_purged=1 "
      "mutation_class=committed_degraded reconcile=true\n");
}

/* #1280: `fact repair` takes forget's target and confirmation, posts to the
 * relation's :repair route, and prints the same receipt under its own
 * action. */
static void
test_fact_repair_success (void)
{
  g_auto (FactForgetRun) run = { 0 };
  run_fact_repair_case (200, "{\"ok\":true,\"committed\":true,"
      "\"rows_purged\":3,\"queryable\":true,\"reconcile\":false,"
      "\"engine_generation\":7,\"mutation_class\":\"committed_ready\"}", NULL,
      FALSE, &run);
  assert_fact_forget_exit (&run, 0);
  g_assert_cmpstr (run.out, ==, "action=repair batch_id=b%201 rows_purged=3 "
      "mutation_class=committed_ready reconcile=false\n");
  g_assert_cmpstr (run.err, ==, "");
  g_assert_nonnull (run.request);
  g_assert_true (g_str_has_prefix (run.request,
      "POST /facts/t/g/r:repair?"));
  g_assert_nonnull (g_strstr_len (run.request, -1, "namespace=ns"));
  g_assert_nonnull (g_strstr_len (run.request, -1, "schema_version=1"));
  g_assert_nonnull (g_strstr_len (run.request, -1,
      "Authorization: Bearer token-1"));
  g_assert_nonnull (g_strstr_len (run.request, -1,
      "{\"batch_id\":\"b 1\",\"operator\":\"ops\",\"reason\":\"gdpr erase\"}"));
}

/* The repair's audit failure has its own code; the rows are gone all the
 * same, and wyctl says not to retry. */
static void
test_fact_repair_audit_failed (void)
{
  g_auto (FactForgetRun) run = { 0 };
  run_fact_repair_case (500, "{\"ok\":false,"
      "\"error\":\"fact_orphan_repair_audit_failed\",\"purged\":true,"
      "\"rows_purged\":2,\"mutation_class\":\"committed_ready\"}", NULL,
      FALSE, &run);
  assert_fact_forget_exit (&run, 5);
  g_assert_cmpstr (run.out, ==, "action=repair batch_id=b%201 rows_purged=2 "
      "purged=true audit=failed\n");
  g_assert_cmpstr (run.err, ==,
      "wyctl: fact repair failed: fact_orphan_repair_audit_failed\n"
      "wyctl: rows erased; audit record failed; do not retry\n");
}

/* The error code alone says the rows are gone, even in a body that does not
 * carry the purge fields. */
static void
test_fact_repair_audit_failed_bare (void)
{
  g_auto (FactForgetRun) run = { 0 };
  run_fact_repair_case (500,
      "{\"error\":\"fact_orphan_repair_audit_failed\"}", NULL, FALSE, &run);
  assert_fact_forget_exit (&run, 5);
  g_assert_cmpstr (run.out, ==, "");
  g_assert_cmpstr (run.err, ==,
      "wyctl: fact repair failed: fact_orphan_repair_audit_failed\n"
      "wyctl: rows erased; audit record failed; do not retry\n");
}

static void
test_fact_repair_status_errors (void)
{
  static const struct
  {
    guint status;
    const gchar *code;
    gint exit_status;
    gboolean unknown;
  } cases[] = {
    {400, "invalid_fact_request", 3, FALSE},
    {401, "fact_auth_required", 6, FALSE},
    {403, "fact_repair_denied", 4, FALSE},
    {404, "fact_orphan_repair_candidate_not_found", 5, FALSE},
    {409, "graph_sealed", 4, FALSE},
    {500, "fact_orphan_repair_failed", 5, TRUE},
    {503, "fact_store_busy", 5, TRUE},
  };
  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++) {
    g_auto (FactForgetRun) run = { 0 };
    g_autofree gchar *body = g_strdup_printf ("{\"error\":\"%s\"}",
            cases[i].code);
    g_autofree gchar *expected = g_strdup_printf (
      "wyctl: fact repair failed: %s\n%s", cases[i].code,
      cases[i].unknown ? FACT_REPAIR_UNKNOWN_HINT : "");
    run_fact_repair_case (cases[i].status, body, NULL, FALSE, &run);
    assert_fact_forget_exit (&run, cases[i].exit_status);
    g_assert_cmpstr (run.out, ==, "");
    g_assert_cmpstr (run.err, ==, expected);
  }
  g_auto (FactForgetRun) unreadable = { 0 };
  run_fact_repair_case (200, "{}", NULL, FALSE, &unreadable);
  assert_fact_forget_exit (&unreadable, 5);
  g_assert_cmpstr (unreadable.out, ==, "");
  g_assert_cmpstr (unreadable.err, ==, "wyctl: fact repair failed: "
      "fact_repair_failed\n" FACT_REPAIR_UNKNOWN_HINT);
}

/* Every refusal happens before a request; the configured default tenant
 * and graph are never a repair target either. */
static void
test_fact_repair_refusals (void)
{
  static const gchar *const no_confirm[] = {
    "--tenant", "t", "--graph", "g", "--namespace", "ns", "--relation", "r",
    "--schema-version", "1", "--batch-id", "b", "--operator", "ops",
    "--reason", "why", NULL,
  };
  static const gchar *const no_graph[] = {
    "--tenant", "t", "--namespace", "ns", "--relation", "r",
    "--schema-version", "1", "--batch-id", "b", "--operator", "ops",
    "--reason", "why", "--confirm", NULL,
  };
  static const gchar *const no_reason[] = {
    "--tenant", "t", "--graph", "g", "--namespace", "ns", "--relation", "r",
    "--schema-version", "1", "--batch-id", "b", "--operator", "ops",
    "--confirm", NULL,
  };
  static const gchar *const control_byte[] = {
    "--tenant", "t", "--graph", "g", "--namespace", "ns", "--relation", "r",
    "--schema-version", "1", "--batch-id", "b", "--operator", "ops",
    "--reason", "line\nbreak", "--confirm", NULL,
  };
  static const gchar *const configured[] = {
    "--namespace", "ns", "--relation", "r", "--schema-version", "1",
    "--batch-id", "b", "--operator", "ops", "--reason", "why", "--confirm",
    NULL,
  };
  static const struct
  {
    const gchar *const *args;
    gboolean configured;
    const gchar *err;
  } cases[] = {
    {no_confirm, FALSE, "wyctl: fact repair erases the orphaned rows "
     "permanently; pass --confirm\n"},
    {no_graph, FALSE, "wyctl: fact repair needs --tenant and --graph on the "
     "command line\n"},
    {no_reason, FALSE, "wyctl: missing fact repair target option\n"},
    {control_byte, FALSE, FACT_REPAIR_REFUSED},
    {configured, TRUE, "wyctl: fact repair needs --tenant and --graph on "
     "the command line\n"},
  };
  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++) {
    g_auto (FactForgetRun) run = { 0 };
    run_fact_repair_case (200, "{}", cases[i].args, cases[i].configured,
        &run);
    assert_fact_forget_exit (&run, 2);
    g_assert_null (run.request);
    g_assert_cmpstr (run.out, ==, "");
    g_assert_cmpstr (run.err, ==, cases[i].err);
  }
}

/* Run wyctl with ARGS against a one-request fake daemon answering STATUS
 * with BODY and the header line EXTRA_HEADER (NULL for none), DELAY_MS late
 * (only the body, with HEADERS_FIRST).  An argument
 * "@TOKEN@" is replaced by a protected token file holding "token-1";
 * DAEMON_URL NULL means the fake daemon's own URL.  With CONFIGURED,
 * GSettings supplies default-tenant "t", default-graph "orders" and that
 * token file as access-token-file.  A delayed answer runs the command with
 * --timeout-ms 500, otherwise 2000. */
static void
run_fake_daemon_case_full (guint status, const gchar *body,
    const gchar *extra_header, guint delay_ms, gboolean headers_first,
    const gchar *daemon_url,
    const gchar *const *args, gboolean configured, FactForgetRun *run)
{
  g_autofree gchar *token_path = write_token_with_mode ("token-1", 0600);
  g_autofree gchar *xdg = NULL;
  g_auto (GStrv) envp = NULL;
  if (configured) {
    g_autofree gchar *token_literal = gvariant_literal_for_string (token_path);
    const gchar *const keys[] = {
      "default-tenant", "access-token-file", "default-graph", NULL,
    };
    const gchar *const values[] = {"'t'", token_literal, "'orders'", NULL};
    xdg = make_keyfile_xdg_dir (keys, values);
    envp = build_gsettings_envp (xdg, FALSE);
  }
  g_autoptr (GSocketListener) listener = NULL;
  g_autofree gchar *server_url = listen_url_for_policy_server (&listener);
  g_autoptr (GCancellable) cancel = g_cancellable_new ();
  PolicyMutationServer server = {
    .listener = listener, .cancel = cancel, .status = status, .body = body,
    .delay_ms = delay_ms, .headers_first = headers_first,
    .extra_header = extra_header,
  };
  GThread *thread = g_thread_new ("fake-daemon",
          policy_mutation_server_thread, &server);
  g_autoptr (GPtrArray) argv = g_ptr_array_new ();
  g_ptr_array_add (argv, WYL_TEST_WYCTL_PATH);
  g_ptr_array_add (argv, "--daemon-url");
  g_ptr_array_add (argv, (gpointer) (daemon_url != NULL ? daemon_url
      : server_url));
  g_ptr_array_add (argv, "--timeout-ms");
  g_ptr_array_add (argv, delay_ms > 0 ? "500" : "2000");
  for (const gchar *const *arg = args; *arg != NULL; arg++)
    g_ptr_array_add (argv, g_strcmp0 (*arg, "@TOKEN@") == 0
        ? (gpointer) token_path : (gpointer) *arg);
  g_ptr_array_add (argv, NULL);
  if (envp != NULL)
    run_child_with_env ((gchar **) argv->pdata, envp, &run->out, &run->err,
        &run->exit_status);
  else
    run_child ((gchar **) argv->pdata, &run->out, &run->err,
        &run->exit_status);
  stop_test_server (thread, cancel);
  run->request = server.request;
  g_unlink (token_path);
  if (xdg != NULL)
    remove_dir_recursive (xdg);
}

/* run_fake_daemon_case_full with the whole answer sent at once. */
static void
run_fake_daemon_case_delayed (guint status, const gchar *body,
    guint delay_ms, const gchar *daemon_url, const gchar *const *args,
    gboolean configured, FactForgetRun *run)
{
  run_fake_daemon_case_full (status, body, NULL, delay_ms, FALSE, daemon_url,
      args, configured, run);
}

/* run_fake_daemon_case_delayed with an immediate answer. */
static void
run_fake_daemon_case (guint status, const gchar *body, const gchar *daemon_url,
    const gchar *const *args, gboolean configured, FactForgetRun *run)
{
  run_fake_daemon_case_delayed (status, body, 0, daemon_url, args,
      configured, run);
}

#define FACT_STATUS_READY_BODY \
  "{\"status\":\"ready\",\"graphs_total\":2,\"graphs_ready\":2," \
  "\"graphs_degraded\":0,\"graphs_provisioned\":0,\"graphs_sealed\":0}"

#define FACT_STATUS_TENANT_BODY \
  "{\"status\":\"degraded\",\"graphs_total\":2,\"graphs_ready\":1," \
  "\"graphs_degraded\":1,\"graphs_provisioned\":0,\"graphs_sealed\":0," \
  "\"graphs\":[{\"tenant_id\":\"t\",\"graph_id\":\"orders\"," \
  "\"state\":\"ready\",\"queryable\":true,\"engine_generation\":3," \
  "\"last_error_class\":null},{\"tenant_id\":\"t\",\"graph_id\":\"bad\"," \
  "\"state\":\"replay_failed\",\"queryable\":false," \
  "\"engine_generation\":0,\"last_error_class\":\"replay_failed\"}]}"

/* #1595: a live tenant restore journal that status reports as COMMITTED
 * with publication_eligible true is promoted but not finished.  wyctl
 * suggests resume at its revision and exits 8 (in progress).  The terminal
 * receipt and a graph-scope answer keep next_command "-" and exit 0.  The
 * request scope and graph must match the body or the client refuses it. */
static void
run_restore_status_case (const gchar *scope, const gchar *graph,
    const gchar *body, const gchar *extra_header, FactForgetRun *run)
{
  const gchar *const tenant_args[] = {
    "fact", "restore", "status", "--scope", scope, "--tenant", "t",
    "--uuid", "01890a5d-ac96-774b-bcce-b302099a8057", "--format", "json",
    "--access-token-file", "@TOKEN@", "--guard-timestamp", "1",
    "--guard-loc-class", "trusted", "--guard-risk", "0", NULL,
  };
  const gchar *const graph_args[] = {
    "fact", "restore", "status", "--scope", scope, "--tenant", "t",
    "--graph", graph, "--uuid", "01890a5d-ac96-774b-bcce-b302099a8057",
    "--format", "json", "--access-token-file", "@TOKEN@",
    "--guard-timestamp", "1", "--guard-loc-class", "trusted",
    "--guard-risk", "0", NULL,
  };
  run_fake_daemon_case_full (200, body, extra_header, 0, FALSE, NULL,
      graph != NULL ? graph_args : tenant_args, FALSE, run);
}

static void
test_fact_restore_status_live_promoted (void)
{
  g_auto (FactForgetRun) run = { 0 };
  run_restore_status_case ("tenant", NULL,
      "{\"scope\":\"tenant\",\"tenant_id\":\"t\",\"graph_id\":null,"
      "\"operation_uuid\":\"01890a5d-ac96-774b-bcce-b302099a8057\","
      "\"revision\":39,\"graph_count\":2,\"publication_eligible\":true,"
      "\"state\":\"committed\",\"failure_code\":null}", NULL, &run);
  assert_fact_forget_exit (&run, 8);
  g_assert_nonnull (strstr (run.out, "\"state\":\"COMMITTED\""));
  g_assert_nonnull (strstr (run.out, "\"publication_eligible\":true"));
  g_assert_nonnull (strstr (run.out, "\"next_command\":\"wyctl "));
  g_assert_nonnull (strstr (run.out, " fact restore resume --scope tenant "));
  g_assert_nonnull (strstr (run.out, " --revision 39"));
}

static void
test_fact_restore_status_tenant_receipt (void)
{
  g_auto (FactForgetRun) run = { 0 };
  run_restore_status_case ("tenant", NULL,
      "{\"scope\":\"tenant\",\"tenant_id\":\"t\",\"graph_id\":null,"
      "\"operation_uuid\":\"01890a5d-ac96-774b-bcce-b302099a8057\","
      "\"revision\":40,\"graph_count\":2,\"publication_eligible\":false,"
      "\"state\":\"committed\",\"failure_code\":null}", NULL, &run);
  assert_fact_forget_exit (&run, 0);
  g_assert_nonnull (strstr (run.out, "\"publication_eligible\":false"));
  g_assert_nonnull (strstr (run.out, "\"next_command\":\"-\""));
}

static void
test_fact_restore_status_graph_committed (void)
{
  g_auto (FactForgetRun) run = { 0 };
  run_restore_status_case ("graph", "g",
      "{\"scope\":\"graph\",\"tenant_id\":\"t\",\"graph_id\":\"g\","
      "\"operation_uuid\":\"01890a5d-ac96-774b-bcce-b302099a8057\","
      "\"revision\":7,\"graph_count\":1,\"publication_eligible\":true,"
      "\"state\":\"committed\",\"failure_code\":null}", NULL, &run);
  assert_fact_forget_exit (&run, 0);
  g_assert_nonnull (strstr (run.out, "\"state\":\"COMMITTED\""));
  g_assert_nonnull (strstr (run.out, "\"next_command\":\"-\""));
}

/* #1594: a tenant receipt whose terminal proof was forced reads
 * COMMITTED_FORCED from the daemon's X-Wyrelog-Restore-Terminal-Proof
 * header; the JSON body is that of any committed receipt. */
static void
test_fact_restore_status_forced (void)
{
  g_auto (FactForgetRun) run = { 0 };
  run_restore_status_case ("tenant", NULL,
      "{\"scope\":\"tenant\",\"tenant_id\":\"t\",\"graph_id\":null,"
      "\"operation_uuid\":\"01890a5d-ac96-774b-bcce-b302099a8057\","
      "\"revision\":41,\"graph_count\":2,\"publication_eligible\":false,"
      "\"state\":\"committed\",\"failure_code\":null}",
      "X-Wyrelog-Restore-Terminal-Proof: forced", &run);
  assert_fact_forget_exit (&run, 0);
  g_assert_nonnull (strstr (run.out, "\"state\":\"COMMITTED_FORCED\""));
  g_assert_nonnull (strstr (run.out, "\"next_command\":\"-\""));
}

#define FACT_RESTORE_CLEARED_BODY \
  "{\"scope\":\"tenant\",\"tenant_id\":\"t\",\"graph_id\":null," \
  "\"operation_uuid\":\"01890a5d-ac96-774b-bcce-b302099a8057\"," \
  "\"revision\":41,\"graph_count\":2,\"publication_eligible\":false," \
  "\"state\":\"committed\",\"failure_code\":null}"

/* fact restore force-clear (#1594) for tenant t at revision 41, answered
 * STATUS with BODY and EXTRA_HEADER. */
static void
run_restore_force_clear_case (guint status, const gchar *body,
    const gchar *extra_header, FactForgetRun *run)
{
  const gchar *const args[] = {
    "fact", "restore", "force-clear", "--scope", "tenant", "--tenant", "t",
    "--uuid", "01890a5d-ac96-774b-bcce-b302099a8057", "--revision", "41",
    "--confirm", "--format", "json", "--access-token-file", "@TOKEN@",
    "--guard-timestamp", "1", "--guard-loc-class", "trusted",
    "--guard-risk", "0", NULL,
  };
  run_fake_daemon_case_full (status, body, extra_header, 0, FALSE, NULL,
      args, FALSE, run);
}

static void
test_fact_restore_force_clear_forced (void)
{
  g_auto (FactForgetRun) run = { 0 };
  run_restore_force_clear_case (200, FACT_RESTORE_CLEARED_BODY,
      "X-Wyrelog-Restore-Terminal-Proof: forced", &run);
  assert_fact_forget_exit (&run, 0);
  g_assert_nonnull (run.request);
  g_assert_true (g_str_has_prefix (run.request,
      "POST /facts/restore/force-clear?"));
  g_assert_nonnull (strstr (run.request, "\"scope\":\"tenant\""));
  g_assert_nonnull (strstr (run.request, "\"expected_revision\":\"41\""));
  g_assert_nonnull (strstr (run.request, "\"confirmed\":\"true\""));
  g_assert_nonnull (strstr (run.request, "\"bundle_path\":\"\""));
  g_assert_nonnull (strstr (run.out, "\"operation\":\"force-clear\""));
  g_assert_nonnull (strstr (run.out, "\"state\":\"COMMITTED_FORCED\""));
  g_assert_nonnull (strstr (run.out, "\"publication_eligible\":false"));
  g_assert_nonnull (strstr (run.out, "\"next_command\":\"-\""));
}

/* The terminal proof passed: no header, a plain COMMITTED. */
static void
test_fact_restore_force_clear_proved (void)
{
  g_auto (FactForgetRun) run = { 0 };
  run_restore_force_clear_case (200, FACT_RESTORE_CLEARED_BODY, NULL, &run);
  assert_fact_forget_exit (&run, 0);
  g_assert_nonnull (run.request);
  g_assert_nonnull (strstr (run.out, "\"state\":\"COMMITTED\""));
  g_assert_nonnull (strstr (run.out, "\"next_command\":\"-\""));
}

/* A resume that replays a forced receipt reads COMMITTED_FORCED too. */
static void
test_fact_restore_resume_forced (void)
{
  const gchar *const args[] = {
    "fact", "restore", "resume", "--scope", "tenant", "--tenant", "t",
    "--uuid", "01890a5d-ac96-774b-bcce-b302099a8057", "--revision", "41",
    "--format", "json", "--access-token-file", "@TOKEN@",
    "--guard-timestamp", "1", "--guard-loc-class", "trusted",
    "--guard-risk", "0", NULL,
  };
  g_auto (FactForgetRun) run = { 0 };
  run_fake_daemon_case_full (200, FACT_RESTORE_CLEARED_BODY,
      "X-Wyrelog-Restore-Terminal-Proof: forced", 0, FALSE, NULL, args,
      FALSE, &run);
  assert_fact_forget_exit (&run, 0);
  g_assert_nonnull (run.request);
  g_assert_true (g_str_has_prefix (run.request,
      "POST /facts/restore/resume?"));
  g_assert_nonnull (strstr (run.out, "\"state\":\"COMMITTED_FORCED\""));
  g_assert_nonnull (strstr (run.out, "\"next_command\":\"-\""));
}

/* Only a tenant receipt can be forced: a graph-scope answer carrying the
 * header stays COMMITTED. */
static void
test_fact_restore_status_graph_header_ignored (void)
{
  g_auto (FactForgetRun) run = { 0 };
  run_restore_status_case ("graph", "g",
      "{\"scope\":\"graph\",\"tenant_id\":\"t\",\"graph_id\":\"g\","
      "\"operation_uuid\":\"01890a5d-ac96-774b-bcce-b302099a8057\","
      "\"revision\":7,\"graph_count\":1,\"publication_eligible\":true,"
      "\"state\":\"committed\",\"failure_code\":null}",
      "X-Wyrelog-Restore-Terminal-Proof: forced", &run);
  assert_fact_forget_exit (&run, 0);
  g_assert_nonnull (strstr (run.out, "\"state\":\"COMMITTED\""));
  g_assert_nonnull (strstr (run.out, "\"next_command\":\"-\""));
}

/* Without --confirm or --revision, for graph scope, or with a bundle, wyctl
 * refuses force-clear as a usage error and sends nothing. */
static void
test_fact_restore_force_clear_usage (void)
{
#define FORCE_CLEAR_GUARDS \
  "--access-token-file", "@TOKEN@", "--guard-timestamp", "1", \
  "--guard-loc-class", "trusted", "--guard-risk", "0"
  const gchar *const no_confirm[] = {
    "fact", "restore", "force-clear", "--scope", "tenant", "--tenant", "t",
    "--uuid", "01890a5d-ac96-774b-bcce-b302099a8057", "--revision", "41",
    FORCE_CLEAR_GUARDS, NULL,
  };
  const gchar *const no_revision[] = {
    "fact", "restore", "force-clear", "--scope", "tenant", "--tenant", "t",
    "--uuid", "01890a5d-ac96-774b-bcce-b302099a8057", "--confirm",
    FORCE_CLEAR_GUARDS, NULL,
  };
  const gchar *const graph_scope[] = {
    "fact", "restore", "force-clear", "--scope", "graph", "--tenant", "t",
    "--graph", "g", "--uuid", "01890a5d-ac96-774b-bcce-b302099a8057",
    "--revision", "41", "--confirm", FORCE_CLEAR_GUARDS, NULL,
  };
  const gchar *const bundle[] = {
    "fact", "restore", "force-clear", "--scope", "tenant", "--tenant", "t",
    "--uuid", "01890a5d-ac96-774b-bcce-b302099a8057", "--revision", "41",
    "--confirm", "--bundle", "/trusted/backup", "--trusted-sha256",
    "0000000000000000000000000000000000000000000000000000000000000000",
    FORCE_CLEAR_GUARDS, NULL,
  };
#undef FORCE_CLEAR_GUARDS
  const gchar *const *const cases[] = {
    no_confirm, no_revision, graph_scope, bundle,
  };
  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++) {
    g_auto (FactForgetRun) run = { 0 };
    run_fake_daemon_case (200, FACT_RESTORE_CLEARED_BODY, NULL, cases[i],
        FALSE, &run);
    assert_fact_forget_exit (&run, 2);
    g_assert_null (run.request);
    g_assert_cmpstr (run.out, ==, "");
  }
}

/* A store refusal is a restore refusal: exit 4, as for the other
 * restore subcommands. */
static void
test_fact_restore_force_clear_refused (void)
{
  g_auto (FactForgetRun) run = { 0 };
  run_restore_force_clear_case (403, "{\"error\":\"restore_refused\"}", NULL,
      &run);
  assert_fact_forget_exit (&run, 4);
  g_assert_nonnull (run.request);
  g_assert_nonnull (strstr (run.out, "\"outcome\":\"refused\""));
  g_assert_nonnull (strstr (run.out, "\"failure_code\":\"restore_refused\""));
  g_assert_null (strstr (run.out, "force-clear --"));
}

static void
test_fact_status_anonymous (void)
{
  static const gchar *const args[] = {"fact", "status", NULL};
  g_auto (FactForgetRun) run = { 0 };
  run_fake_daemon_case (200, FACT_STATUS_READY_BODY, NULL, args, FALSE,
      &run);
  assert_fact_forget_exit (&run, 0);
  g_assert_cmpstr (run.out, ==, "scope=anonymous status=ready graphs_total=2 "
      "graphs_ready=2 graphs_degraded=0 graphs_provisioned=0 "
      "graphs_sealed=0\n");
  g_assert_cmpstr (run.err, ==, "");
  g_assert_nonnull (run.request);
  g_assert_true (g_str_has_prefix (run.request, "GET /facts/status "));
  g_assert_null (g_strstr_len (run.request, -1, "Authorization"));

  g_auto (FactForgetRun) degraded = { 0 };
  run_fake_daemon_case (200, "{\"status\":\"degraded\",\"graphs_total\":1,"
      "\"graphs_ready\":0,\"graphs_degraded\":1,\"graphs_sealed\":0}", NULL,
      args, FALSE, &degraded);
  assert_fact_forget_exit (&degraded, 1);
  g_assert_true (g_str_has_prefix (degraded.out,
      "scope=anonymous status=degraded "));

  g_auto (FactForgetRun) unknown = { 0 };
  run_fake_daemon_case (200, "{\"status\":\"rebalancing\",\"graphs_total\":1,"
      "\"graphs_ready\":0,\"graphs_degraded\":0,\"graphs_sealed\":0}", NULL,
      args, FALSE, &unknown);
  assert_fact_forget_exit (&unknown, 3);
  g_assert_true (g_str_has_prefix (unknown.out,
      "scope=anonymous status=rebalancing "));

  g_auto (FactForgetRun) invalid = { 0 };
  run_fake_daemon_case (200, "{}", NULL, args, FALSE, &invalid);
  assert_fact_forget_exit (&invalid, 3);
  g_assert_cmpstr (invalid.out, ==, "");
  g_assert_cmpstr (invalid.err, ==,
      "wyctl: fact status failed: invalid daemon response\n");
}

static void
test_fact_status_tenant (void)
{
  static const gchar *const args[] = {
    "fact", "status", "--tenant", "t", "--access-token-file", "@TOKEN@", NULL,
  };
  g_auto (FactForgetRun) run = { 0 };
  run_fake_daemon_case (200, FACT_STATUS_TENANT_BODY, NULL, args, FALSE,
      &run);
  assert_fact_forget_exit (&run, 1);
  g_assert_cmpstr (run.out, ==, "scope=tenant tenant=t status=degraded "
      "graphs_total=2 graphs_ready=1 graphs_degraded=1 graphs_provisioned=0 "
      "graphs_sealed=0\n"
      "graph=orders state=ready queryable=true engine_generation=3 "
      "reason=none\n"
      "graph=bad state=replay_failed queryable=false engine_generation=0 "
      "reason=replay_failed\n");
  g_assert_nonnull (run.request);
  g_assert_true (g_str_has_prefix (run.request,
      "GET /facts/status?tenant=t "));
  g_assert_nonnull (g_strstr_len (run.request, -1,
      "Authorization: Bearer token-1"));

  static const gchar *const one_graph[] = {
    "fact", "status", "--tenant", "t", "--access-token-file", "@TOKEN@",
    "--graph", "orders", NULL,
  };
  g_auto (FactForgetRun) ready = { 0 };
  run_fake_daemon_case (200, FACT_STATUS_TENANT_BODY, NULL, one_graph, FALSE,
      &ready);
  assert_fact_forget_exit (&ready, 0);
  g_assert_true (g_str_has_suffix (ready.out, "\ngraph=orders state=ready "
      "queryable=true engine_generation=3 reason=none\n"));

  static const gchar *const bad_graph[] = {
    "fact", "status", "--tenant", "t", "--access-token-file", "@TOKEN@",
    "--graph", "bad", NULL,
  };
  g_auto (FactForgetRun) failed = { 0 };
  run_fake_daemon_case (200, FACT_STATUS_TENANT_BODY, NULL, bad_graph, FALSE,
      &failed);
  assert_fact_forget_exit (&failed, 1);
  g_assert_true (g_str_has_suffix (failed.out, "\ngraph=bad "
      "state=replay_failed queryable=false engine_generation=0 "
      "reason=replay_failed\n"));

  static const gchar *const absent_graph[] = {
    "fact", "status", "--tenant", "t", "--access-token-file", "@TOKEN@",
    "--graph", "gone", NULL,
  };
  g_auto (FactForgetRun) absent = { 0 };
  run_fake_daemon_case (200, FACT_STATUS_TENANT_BODY, NULL, absent_graph, FALSE,
      &absent);
  assert_fact_forget_exit (&absent, 1);
  g_assert_true (g_str_has_suffix (absent.out, "\ngraph=gone state=absent\n"));

  g_auto (FactForgetRun) denied = { 0 };
  run_fake_daemon_case (401, "{\"error\":\"fact_status_auth_required\"}",
      NULL, args, FALSE, &denied);
  assert_fact_forget_exit (&denied, 6);
  g_assert_cmpstr (denied.out, ==, "");
}

/* Typing either --tenant or --access-token-file makes the request
 * authenticated; the configured default fills the other one. */
static void
test_fact_status_fills_from_settings (void)
{
  static const gchar *const tenant_only[] = {
    "fact", "status", "--tenant", "t", NULL,
  };
  g_auto (FactForgetRun) run = { 0 };
  run_fake_daemon_case (200, FACT_STATUS_TENANT_BODY, NULL, tenant_only,
      TRUE, &run);
  assert_fact_forget_exit (&run, 1);
  g_assert_nonnull (run.request);
  g_assert_nonnull (g_strstr_len (run.request, -1,
      "Authorization: Bearer token-1"));

  static const gchar *const token_only[] = {
    "fact", "status", "--access-token-file", "@TOKEN@", NULL,
  };
  g_auto (FactForgetRun) filled = { 0 };
  run_fake_daemon_case (200, FACT_STATUS_TENANT_BODY, NULL, token_only, TRUE,
      &filled);
  assert_fact_forget_exit (&filled, 1);
  g_assert_nonnull (filled.request);
  g_assert_true (g_str_has_prefix (filled.request,
      "GET /facts/status?tenant=t "));

  /* The configured values alone never make the request authenticated. */
  static const gchar *const anonymous[] = {"fact", "status", NULL};
  g_auto (FactForgetRun) plain = { 0 };
  run_fake_daemon_case (200, FACT_STATUS_READY_BODY, NULL, anonymous, TRUE,
      &plain);
  assert_fact_forget_exit (&plain, 0);
  g_assert_nonnull (plain.request);
  g_assert_true (g_str_has_prefix (plain.request, "GET /facts/status "));
  g_assert_null (g_strstr_len (plain.request, -1, "Authorization"));
}

/* Every refusal happens before a request. */
static void
test_fact_status_refusals (void)
{
  static const gchar *const graph_only[] = {
    "fact", "status", "--graph", "orders", NULL,
  };
  g_auto (FactForgetRun) run = { 0 };
  run_fake_daemon_case (200, FACT_STATUS_READY_BODY, NULL, graph_only,
      FALSE, &run);
  assert_fact_forget_exit (&run, 2);
  g_assert_null (run.request);
  g_assert_cmpstr (run.err, ==, "wyctl: fact status --graph needs --tenant "
      "or --access-token-file\n");

  static const gchar *const anonymous[] = {"fact", "status", NULL};
  g_auto (FactForgetRun) remote = { 0 };
  run_fake_daemon_case (200, FACT_STATUS_READY_BODY,
      "http://wyrelog.example:8080", anonymous, FALSE, &remote);
  assert_fact_forget_exit (&remote, 2);
  g_assert_null (remote.request);
  g_assert_cmpstr (remote.err, ==, "wyctl: invalid daemon transport for fact status\n");
}

static void
test_fact_verify (void)
{
  static const gchar *const args[] = {
    "fact", "verify", "--tenant", "t", "--graph", "orders",
    "--access-token-file", "@TOKEN@", "--guard-timestamp", "123",
    "--guard-loc-class", "trusted", "--guard-risk", "29", NULL,
  };
  g_auto (FactForgetRun) run = { 0 };
  run_fake_daemon_case (200, "{\"ok\":true,\"verified\":true,"
      "\"tenant_id\":\"t\",\"graph_id\":\"orders\","
      "\"orphan_repair_candidate_batches\":0,"
      "\"orphan_repair_candidate_rows\":0}", NULL, args, FALSE, &run);
  assert_fact_forget_exit (&run, 0);
  g_assert_cmpstr (run.out, ==, "tenant=t graph=orders verified=true "
      "orphan_repair_candidate_batches=0 orphan_repair_candidate_rows=0\n");
  g_assert_cmpstr (run.err, ==, "");
  g_assert_nonnull (run.request);
  g_assert_true (g_str_has_prefix (run.request, "GET /facts/verify?"));
  g_assert_nonnull (g_strstr_len (run.request, -1, "graph=orders"));

  g_auto (FactForgetRun) mismatch = { 0 };
  run_fake_daemon_case (409, "{\"error\":\"fact_graph_verification_failed\"}",
      NULL, args, FALSE, &mismatch);
  assert_fact_forget_exit (&mismatch, 1);
  g_assert_cmpstr (mismatch.out, ==, "tenant=t graph=orders verified=false\n");
  g_assert_cmpstr (mismatch.err, ==,
      "wyctl: fact verify failed: fact_graph_verification_failed\n");

  static const struct
  {
    guint status;
    const gchar *code;
    gint exit_status;
  } cases[] = {
    {400, "invalid_fact_verify_request", 3},
    {401, "fact_verify_auth_required", 6},
    {403, "fact_verify_denied", 4},
    {404, "graph_not_found", 5},
    {409, "graph_sealed", 4},
    {503, "fact_graph_verification_unavailable", 5},
  };
  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++) {
    g_auto (FactForgetRun) failed = { 0 };
    g_autofree gchar *body = g_strdup_printf ("{\"error\":\"%s\"}",
            cases[i].code);
    g_autofree gchar *expected = g_strdup_printf (
      "wyctl: fact verify failed: %s\n", cases[i].code);
    run_fake_daemon_case (cases[i].status, body, NULL, args, FALSE, &failed);
    assert_fact_forget_exit (&failed, cases[i].exit_status);
    g_assert_cmpstr (failed.out, ==, "");
    g_assert_cmpstr (failed.err, ==, expected);
  }
}

#define GRAPH_GUARDS \
  "--guard-timestamp", "123", "--guard-loc-class", "trusted", \
  "--guard-risk", "29"

/*
 * #1332: a request that runs out of time may still have been applied, so
 * these mutating commands now say how to find out instead of reporting
 * only the failure.  The test daemon answers 403 after the 500 ms budget:
 * before the change wyctl already gave up (#1324) but printed only the
 * failure line, so the exact stderr comparison is what fails, and the
 * captured request shows the command reached the daemon.
 */
#define GRAPH_CREATE_UNKNOWN \
  "wyctl: the graph create outcome is unknown; repeating the same command " \
  "is safe and finishes an interrupted create, graph_exists then means the " \
  "graph exists, and `wyctl graph list --tenant t` shows it\n"
#define SCHEMA_REGISTER_UNKNOWN \
  "wyctl: the schema register outcome is unknown; repeating the same " \
  "command is safe, and schema_already_registered then means the relation " \
  "already has a schema, possibly from an earlier registration; " \
  "`wyctl fact schema status` shows its columns\n"
#define QUOTA_CONFIGURE_UNKNOWN \
  "wyctl: the quota configure outcome is unknown; repeating the same " \
  "command is safe, and `wyctl fact quota status --tenant t --dimension " \
  "graph_count` shows the limit in force\n"

static void
test_fact_schema_register_outcomes (void)
{
  static const gchar *const args[] = {
    "fact", "schema", "register", "--tenant", "t", "--graph", "g",
    "--namespace", "ns", "--relation", "r", "--schema-version", "1",
    "--columns", "value:int64", "--max-rows", "10",
    "--access-token-file", "@TOKEN@", GRAPH_GUARDS, NULL,
  };
  const gchar *classes[] = {
    "committed_degraded", "committed_ready", "committed_barrier",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (classes); i++) {
    gboolean reconcile = i != 1;
    g_autofree gchar *body = g_strdup_printf (
      "{\"ok\":true,\"tenant_id\":\"t\",\"graph_id\":\"g\","
      "\"namespace_id\":\"ns\",\"relation_name\":\"r\","
      "\"committed\":true,\"mutation_class\":\"%s\","
      "\"queryable\":false,\"reconcile\":%s,\"engine_generation\":7%s}",
      classes[i], reconcile ? "true" : "false",
      i == 0 ? ",\"degraded_class\":\"replay_failed\"" : "");
    g_autofree gchar *expected = g_strdup_printf (
      "mutation_class=%s reconcile=%s\n", classes[i],
      reconcile ? "true" : "false");
    g_auto (FactForgetRun) run = { 0 };
    run_fake_daemon_case (200, body, NULL, args, FALSE, &run);
    assert_fact_forget_exit (&run, 0);
    g_assert_cmpstr (run.out, ==, expected);
    g_assert_cmpstr (run.err, ==, "");
    g_assert_nonnull (strstr (run.request, "max_rows=10"));
  }

  g_auto (FactForgetRun) legacy = { 0 };
  run_fake_daemon_case (200, "{\"ok\":true}", NULL, args, FALSE, &legacy);
  assert_fact_forget_exit (&legacy, 0);
  g_assert_cmpstr (legacy.out, ==, "ok\n");

  g_auto (FactForgetRun) partial = { 0 };
  run_fake_daemon_case (200, "{\"ok\":true,\"committed\":true}", NULL,
      args, FALSE, &partial);
  assert_fact_forget_exit (&partial, 5);
  g_assert_cmpstr (partial.out, ==, "");
  g_assert_cmpstr (partial.err, ==,
      "wyctl: fact schema register failed: schema_register_failed\n"
      SCHEMA_REGISTER_UNKNOWN);
}

static void
assert_unknown_outcome_case (guint status, guint delay_ms,
    const gchar *const *args, const gchar *request_prefix,
    const gchar *expected_err)
{
  g_auto (FactForgetRun) run = { 0 };
  run_fake_daemon_case_delayed (status, "{\"error\":\"denied_late\"}",
      delay_ms, NULL, args, FALSE, &run);
  assert_fact_forget_exit (&run, 5);
  g_assert_nonnull (run.request);
  g_assert_true (g_str_has_prefix (run.request, request_prefix));
  g_assert_cmpstr (run.out, ==, "");
  g_assert_cmpstr (run.err, ==, expected_err);
}

static void
test_fact_physical_recompute (void)
{
  static const gchar *const args[] = {
    "fact", "quota", "physical", "recompute", "--tenant", "t", "--graph", "g",
    "--access-token-file", "@TOKEN@", GRAPH_GUARDS, NULL,
  };
  const gchar *body = "{\"tenant_id\":\"t\",\"graph_id\":\"g\","
      "\"committed\":true,\"outcome_unknown\":false,\"old_charged_bytes\":100,"
      "\"new_charged_bytes\":40,\"old_committed_bytes\":150,\"new_committed_bytes\":90}";
  for (guint i=0; i<2; i++) {
    g_auto (FactForgetRun) run = { 0 };
    run_fake_daemon_case (i==0 ? 200 : 500, body, NULL, args, FALSE, &run);
    assert_fact_forget_exit (&run, i==0 ? 0 : 5);
    g_assert_true (g_str_has_prefix (run.request, "POST /facts/quota/physical/recompute?"));
    g_assert_cmpstr (run.out, ==, "tenant=t graph=g committed=true outcome_unknown=false old_charged_bytes=100 new_charged_bytes=40 old_committed_bytes=150 new_committed_bytes=90\n");
  }
}

static void
test_graph_schema_quota_unknown_outcome (void)
{
  static const gchar *const graph_create[] = {
    "graph", "create", "--tenant", "t", "--graph", "g",
    "--access-token-file", "@TOKEN@", GRAPH_GUARDS, NULL,
  };
  static const gchar *const schema_register[] = {
    "fact", "schema", "register", "--tenant", "t", "--graph", "g",
    "--namespace", "ns", "--relation", "r", "--schema-version", "1",
    "--columns", "value:int64", "--max-rows", "10",
    "--access-token-file", "@TOKEN@", GRAPH_GUARDS, NULL,
  };
  static const gchar *const quota_configure[] = {
    "fact", "quota", "configure", "--tenant", "t", "--limit", "5",
    "--access-token-file", "@TOKEN@", GRAPH_GUARDS, NULL,
  };
  assert_unknown_outcome_case (403, 2000, graph_create,
      "POST /graphs/create?",
      "wyctl: graph create failed: graph_create_failed\n"
      GRAPH_CREATE_UNKNOWN);
  /* A server error may follow the commit just as a lost answer may. */
  assert_unknown_outcome_case (500, 0, graph_create, "POST /graphs/create?",
      "wyctl: graph create failed: denied_late\n" GRAPH_CREATE_UNKNOWN);
  assert_unknown_outcome_case (403, 2000, schema_register,
      "POST /facts/schema/register",
      "wyctl: fact schema register failed: schema_register_failed\n"
      SCHEMA_REGISTER_UNKNOWN);
  assert_unknown_outcome_case (403, 2000, quota_configure,
      "POST /facts/quota?",
      "wyctl: fact quota configure failed: fact_quota_failed\n"
      QUOTA_CONFIGURE_UNKNOWN);

  /* Reading a quota changes nothing, so its failure carries no line. */
  static const gchar *const quota_status[] = {
    "fact", "quota", "status", "--tenant", "t",
    "--access-token-file", "@TOKEN@", GRAPH_GUARDS, NULL,
  };
  g_auto (FactForgetRun) status_run = { 0 };
  run_fake_daemon_case (500, "{\"error\":\"denied_late\"}", NULL,
      quota_status, FALSE, &status_run);
  assert_fact_forget_exit (&status_run, 5);
  g_assert_nonnull (status_run.request);
  g_assert_cmpstr (status_run.out, ==, "");
  g_assert_cmpstr (status_run.err, ==,
      "wyctl: fact quota status failed: denied_late\n");
}

/*
 * #1332: the service-principal and service-credential changes reported only
 * the failure.  Disable, issue, rotate and revoke are keyed by a request
 * id, and wyctl mints one when --request-id is omitted, but printed it only
 * on success -- after a lost answer the operator had no id to repeat or
 * recover with.  Each now prints the id it sent on any failure the daemon
 * could have seen, and an outcome-unknown line when no readable answer
 * arrived or the daemon reported a server error.
 *
 * "@ID@" in an expectation stands for the request id the fake daemon
 * received, read back from the JSON body, so the test proves wyctl prints
 * the id it actually sent.
 */
static gchar *
request_body_request_id (const gchar *request)
{
  const gchar *key = g_strstr_len (request, -1, "\"request_id\":\"");
  if (key == NULL)
    return NULL;
  key += strlen ("\"request_id\":\"");
  const gchar *end = strchr (key, '"');
  return end != NULL ? g_strndup (key, (gsize) (end - key)) : NULL;
}

static void
assert_service_change_case (guint status, const gchar *body, guint delay_ms,
    gboolean headers_first, const gchar *const *args, gint expected_exit,
    const gchar *request_prefix, const gchar *expected_err)
{
  g_auto (FactForgetRun) run = { 0 };
  run_fake_daemon_case_full (status, body, NULL, delay_ms, headers_first,
      NULL, args, FALSE, &run);
  assert_fact_forget_exit (&run, expected_exit);
  g_assert_nonnull (run.request);
  g_assert_true (g_str_has_prefix (run.request, request_prefix));
  g_assert_cmpstr (run.out, ==, "");
  g_autofree gchar *expected = NULL;
  if (strstr (expected_err, "@ID@") != NULL) {
    g_autofree gchar *id = request_body_request_id (run.request);
    g_assert_nonnull (id);
    g_auto (GStrv) parts = g_strsplit (expected_err, "@ID@", -1);
    expected = g_strjoinv (id, parts);
  } else {
    expected = g_strdup (expected_err);
  }
  g_assert_cmpstr (run.err, ==, expected);
}

#define SERVICE_GUARDS \
  "--access-token-file", "@TOKEN@", "--guard-timestamp", "123", \
  "--guard-loc-class", "public", "--guard-risk", "10"
#define LATE_403 "{\"error\":\"denied_late\"}"
#define ISSUE_UNKNOWN(verb, target) \
  "wyctl: the service-credential " verb " outcome is unknown; `wyctl " \
  "service-credential recover --request-id @ID@ --tenant __wr_default` " \
  "reports what the daemon recorded for it, and if it finds no such " \
  "operation, or the daemon offers no recover, re-run the same command " \
  "with --request-id @ID@, never a new id\n" \
  "wyctl: to abandon the attempt instead, and only once it can no longer " \
  "be running on the daemon, never right away, run `wyctl " \
  "service-credential reconcile --operation " verb " --request-id @ID@ " \
  target " --tenant __wr_default` with the token and guard options; if " \
  "the id never committed, that closes it for good, every later issue or " \
  "rotate with it is refused, and a new attempt needs a new id, and if it " \
  "did commit, reconcile reports the credential and undoes nothing\n"
#define ISSUE_TARGET "--subject svc:tenant-a:worker"
#define ROTATE_TARGET "--credential-id wlc_000000000000000000000000001"

static void
test_service_change_unknown_outcome (void)
{
  /* A bare file name, as issue and rotate require; nothing is published
   * when the change fails. */
  const gchar *destination = "wyctl-1332-absent.cred";
  g_unlink (destination);
  static const gchar *const principal_create[] = {
    "service-principal", "create", "--subject", "svc:tenant-a:worker",
    "--display-name", "Worker", "--tenant", "__wr_default", SERVICE_GUARDS,
    NULL,
  };
  static const gchar *const principal_disable[] = {
    "service-principal", "disable", "--subject", "svc:tenant-a:worker",
    "--tenant", "__wr_default", SERVICE_GUARDS, NULL,
  };
  const gchar *const credential_issue[] = {
    "service-credential", "issue", "--subject", "svc:tenant-a:worker",
    "--tenant", "__wr_default", "--destination", destination,
    "--expires-at-us", "1893456000000000", SERVICE_GUARDS, NULL,
  };
  const gchar *const credential_rotate[] = {
    "service-credential", "rotate", "--credential-id",
    "wlc_000000000000000000000000001", "--tenant", "__wr_default",
    "--destination", destination, "--expires-at-us", "1893456000000000",
    SERVICE_GUARDS, NULL,
  };
  static const gchar *const credential_revoke[] = {
    "service-credential", "revoke", "--credential-id",
    "wlc_000000000000000000000000001", "--tenant", "__wr_default",
    SERVICE_GUARDS, NULL,
  };

  assert_service_change_case (403, LATE_403, 2000, FALSE, principal_create, 5,
      "POST /service-principals",
      "wyctl: service-principal create failed: "
      "service_principal_create_failed\n"
      "wyctl: the service-principal create outcome is unknown; repeating the "
      "same command is safe, service_principal_exists then means the "
      "principal exists, and `wyctl service-principal list` shows its "
      "state\n");
  assert_service_change_case (403, LATE_403, 2000, FALSE, principal_disable,
      5, "POST /service-principals",
      "wyctl: service-principal disable failed: "
      "service_principal_disable_failed\n"
      "wyctl: service-principal disable request_id=@ID@\n"
      "wyctl: the service-principal disable outcome is unknown; repeat the "
      "same command with --request-id @ID@, not a new id, and `wyctl "
      "service-principal list` shows whether it is disabled\n");
  assert_service_change_case (403, LATE_403, 2000, FALSE, credential_issue, 5,
      "POST /service-principals/svc%3Atenant-a%3Aworker/credentials",
      "wyctl: service-credential issue failed: "
      "service_credential_issue_failed\n"
      "wyctl: service-credential issue request_id=@ID@\n"
      ISSUE_UNKNOWN ("issue", ISSUE_TARGET));
  assert_service_change_case (403, LATE_403, 2000, FALSE, credential_rotate,
      5, "POST /service-credentials/wlc_000000000000000000000000001/rotate",
      "wyctl: service-credential rotate failed: "
      "service_credential_rotate_failed\n"
      "wyctl: service-credential rotate request_id=@ID@\n"
      ISSUE_UNKNOWN ("rotate", ROTATE_TARGET));
  assert_service_change_case (403, LATE_403, 2000, FALSE, credential_revoke,
      5, "DELETE /service-credentials/wlc_000000000000000000000000001",
      "wyctl: service-credential revoke failed: "
      "service_credential_revoke_failed\n"
      "wyctl: service-credential revoke request_id=@ID@\n"
      "wyctl: the service-credential revoke outcome is unknown; repeat the "
      "same command with --request-id @ID@, not a new id, and the line it "
      "then prints shows the credential's state\n");

  /* A server error may follow the commit just as a lost answer may. */
  assert_service_change_case (500, LATE_403, 0, FALSE, credential_issue, 5,
      "POST /service-principals/svc%3Atenant-a%3Aworker/credentials",
      "wyctl: service-credential issue failed: denied_late\n"
      "wyctl: service-credential issue request_id=@ID@\n"
      ISSUE_UNKNOWN ("issue", ISSUE_TARGET));
  assert_service_change_case (500, LATE_403, 0, FALSE, credential_rotate, 5,
      "POST /service-credentials/wlc_000000000000000000000000001/rotate",
      "wyctl: service-credential rotate failed: denied_late\n"
      "wyctl: service-credential rotate request_id=@ID@\n"
      ISSUE_UNKNOWN ("rotate", ROTATE_TARGET));
  assert_service_change_case (503, LATE_403, 0, FALSE, credential_issue, 5,
      "POST /service-principals/svc%3Atenant-a%3Aworker/credentials",
      "wyctl: service-credential issue failed: denied_late\n"
      "wyctl: service-credential issue request_id=@ID@\n"
      ISSUE_UNKNOWN ("issue", ISSUE_TARGET));
  /* Other service-management conflicts retain their existing exit status. */
  assert_service_change_case (409,
      "{\"error\":\"service_principal_exists\"}", 0, FALSE,
      principal_create, 5, "POST /service-principals",
      "wyctl: service-principal create failed: service_principal_exists\n");
  /* A minted request ID is reported just like an explicit ID on refusal. */
  assert_service_change_case (409,
      "{\"error\":\"service_credential_conflict\"}",
      0, FALSE, credential_issue, 4,
      "POST /service-principals/svc%3Atenant-a%3Aworker/credentials",
      "wyctl: service-credential issue failed: service_credential_conflict\n"
      "wyctl: service-credential issue request_id=@ID@\n");
  assert_service_change_case (409,
      "{\"error\":\"service_credential_conflict\"}",
      0, FALSE, credential_rotate, 4,
      "POST /service-credentials/wlc_000000000000000000000000001/rotate",
      "wyctl: service-credential rotate failed: service_credential_conflict\n"
      "wyctl: service-credential rotate request_id=@ID@\n");
  /* A refusal whose headers arrived is known, so no outcome line; the id is
   * still printed, since the daemon saw it. */
  assert_service_change_case (403, LATE_403, 2000, TRUE, credential_revoke,
      4, "DELETE /service-credentials/wlc_000000000000000000000000001",
      "wyctl: service-credential revoke failed: "
      "service_credential_revoke_failed\n"
      "wyctl: service-credential revoke request_id=@ID@\n");
  /* After a conflict the id is the one not to reuse for other inputs. */
  static const gchar *const explicit_issue_args[] = {
    "service-credential", "issue", "--subject", "svc:tenant-a:worker",
    "--tenant", "__wr_default", "--destination", "@DEST@",
    "--expires-at-us", "1893456000000000", "--request-id",
    "222222222222222222222222222", SERVICE_GUARDS, NULL,
  };
  const gchar *explicit_issue[G_N_ELEMENTS (explicit_issue_args)];
  for (gsize i = 0; i < G_N_ELEMENTS (explicit_issue_args); i++)
    explicit_issue[i] = g_strcmp0 (explicit_issue_args[i], "@DEST@") == 0
        ? destination : explicit_issue_args[i];
  assert_service_change_case (409,
      "{\"error\":\"service_credential_conflict\"}",
      0, FALSE, explicit_issue, 4,
      "POST /service-principals/svc%3Atenant-a%3Aworker/credentials",
      "wyctl: service-credential issue failed: service_credential_conflict\n"
      "wyctl: service-credential issue "
      "request_id=222222222222222222222222222\n");

  static const gchar *const explicit_rotate_args[] = {
    "service-credential", "rotate", "--credential-id",
    "wlc_000000000000000000000000001", "--tenant", "__wr_default",
    "--destination", "@DEST@", "--expires-at-us", "1893456000000000",
    "--request-id", "222222222222222222222222223", SERVICE_GUARDS, NULL,
  };
  const gchar *explicit_rotate[G_N_ELEMENTS (explicit_rotate_args)];
  for (gsize i = 0; i < G_N_ELEMENTS (explicit_rotate_args); i++)
    explicit_rotate[i] = g_strcmp0 (explicit_rotate_args[i], "@DEST@") == 0
        ? destination : explicit_rotate_args[i];
  assert_service_change_case (409,
      "{\"error\":\"service_credential_conflict\"}", 0, FALSE, explicit_rotate, 4,
      "POST /service-credentials/wlc_000000000000000000000000001/rotate",
      "wyctl: service-credential rotate failed: service_credential_conflict\n"
      "wyctl: service-credential rotate "
      "request_id=222222222222222222222222223\n");
  g_assert_false (g_file_test (destination, G_FILE_TEST_EXISTS));
}

/* An id the client refuses never reaches the daemon, so none is printed. */
static void
test_service_change_invalid_request_id (void)
{
  g_autofree gchar *token_path = write_token_with_mode ("token-1", 0600);
  gchar *argv[] = {
    WYL_TEST_WYCTL_PATH, "--daemon-url", "http://127.0.0.1:1",
    "service-credential", "revoke", "--credential-id",
    "wlc_000000000000000000000000001", "--tenant", "__wr_default",
    "--request-id", "not-a-request-id", "--access-token-file", token_path,
    "--guard-timestamp", "123", "--guard-loc-class", "public",
    "--guard-risk", "10", NULL,
  };
  g_autofree gchar *out = NULL;
  g_autofree gchar *err = NULL;
  gint wait_status = 0;
  run_child (argv, &out, &err, &wait_status);
  g_assert_true (WIFEXITED (wait_status));
  g_assert_cmpint (WEXITSTATUS (wait_status), ==, 2);
  g_assert_cmpstr (out, ==, "");
  g_assert_null (strstr (err, "request_id="));
  g_unlink (token_path);
}

#define RECONCILE_ID "222222222222222222222222222"
#define RECONCILE_CREDENTIAL "wlc_0ujtsYcgvSTl8PAuAdqWYSMnLOv"
#define RECONCILE_UNKNOWN \
  "wyctl: the service-credential reconcile outcome is unknown; repeat the " \
  "same command with the same --request-id and target, which is safe, and " \
  "the line it then prints is the verdict\n"

/* Run a reconcile against a fake daemon answering STATUS with BODY and
 * check the exact request it sent: the route, the target tenant and guards
 * in the query, and REQUEST_BODY. */
static void
run_reconcile_case (guint status, const gchar *body, guint delay_ms,
    const gchar *const *args, const gchar *request_body, FactForgetRun *run)
{
  run_fake_daemon_case_full (status, body, NULL, delay_ms, FALSE, NULL, args,
      FALSE, run);
  g_assert_nonnull (run->request);
  g_assert_true (g_str_has_prefix (run->request,
      "POST /service-credential-operations/reconcile?"));
  g_autofree gchar *line = g_strndup (run->request,
          strcspn (run->request, "\r\n"));
  g_assert_nonnull (strstr (line, "tenant=__wr_default"));
  g_assert_nonnull (strstr (line, "guard_timestamp=123"));
  g_assert_nonnull (strstr (line, "guard_loc_class=public"));
  g_assert_nonnull (strstr (line, "guard_risk=10"));
  const gchar *sent = strstr (run->request, "\r\n\r\n");
  g_assert_nonnull (sent);
  g_assert_cmpstr (sent + 4, ==, request_body);
}

static void
test_service_credential_reconcile (void)
{
  static const gchar *const issue[] = {
    "service-credential", "reconcile", "--operation", "issue",
    "--request-id", RECONCILE_ID, "--subject", "svc:tenant-a:worker",
    "--tenant", "__wr_default", SERVICE_GUARDS, NULL,
  };
  static const gchar *const rotate[] = {
    "service-credential", "reconcile", "--operation", "rotate",
    "--request-id", RECONCILE_ID, "--credential-id", RECONCILE_CREDENTIAL,
    "--tenant", "__wr_default", SERVICE_GUARDS, NULL,
  };
  const gchar *issue_body = "{\"version\":1,\"request_id\":\"" RECONCILE_ID
      "\",\"operation\":\"issue\",\"target\":{\"subject\":"
      "\"svc:tenant-a:worker\",\"tenant\":\"__wr_default\"}}";
  const gchar *rotate_body = "{\"version\":1,\"request_id\":\""
      RECONCILE_ID "\",\"operation\":\"rotate\",\"target\":"
      "{\"old_credential_id\":\"" RECONCILE_CREDENTIAL "\"}}";

  g_auto (FactForgetRun) committed = { 0 };
  run_reconcile_case (200, "{\"version\":1,\"request_id\":\"" RECONCILE_ID
      "\",\"operation\":\"issue\",\"target\":{\"subject\":"
      "\"svc:tenant-a:worker\",\"tenant\":\"__wr_default\"},"
      "\"status\":\"committed\",\"credential_id\":\""
      RECONCILE_CREDENTIAL "\",\"generation\":2}", 0, issue, issue_body,
      &committed);
  assert_fact_forget_exit (&committed, 0);
  g_assert_cmpstr (committed.out, ==, "request_id=" RECONCILE_ID
      " operation=issue result=committed credential_id="
      RECONCILE_CREDENTIAL " generation=2\n");
  g_assert_cmpstr (committed.err, ==, "");

  g_auto (FactForgetRun) closed = { 0 };
  run_reconcile_case (200, "{\"version\":1,\"request_id\":\"" RECONCILE_ID
      "\",\"operation\":\"rotate\",\"target\":{\"old_credential_id\":"
      "\"" RECONCILE_CREDENTIAL "\"},\"status\":\"not_committed_terminal\"}",
      0, rotate, rotate_body, &closed);
  assert_fact_forget_exit (&closed, 0);
  g_assert_cmpstr (closed.out, ==, "request_id=" RECONCILE_ID
      " operation=rotate result=not_committed_terminal credential_id=- "
      "generation=0\n");
  g_assert_cmpstr (closed.err, ==, "wyctl: request_id " RECONCILE_ID
      " never committed and is now closed; a new attempt needs a new "
      "--request-id\n");

  /* The client answers a bound id's conflict as a verdict, so wyctl must
   * refuse it itself. */
  g_auto (FactForgetRun) conflict = { 0 };
  run_reconcile_case (409, "{\"error\":\"operation_request_conflict\"}", 0,
      issue, issue_body, &conflict);
  assert_fact_forget_exit (&conflict, 4);
  g_assert_cmpstr (conflict.out, ==, "");
  g_assert_cmpstr (conflict.err, ==, "wyctl: service-credential reconcile "
      "failed: operation_request_conflict\n"
      "wyctl: request_id " RECONCILE_ID " is bound to a different operation "
      "or target; do not reuse it for other inputs\n");

  static const struct
  {
    guint status;
    const gchar *body;
    guint delay_ms;
    gint exit;
    const gchar *err;
  } refusals[] = {
    {409, "{\"error\":\"x\"}", 0, 4,
     "wyctl: service-credential reconcile failed: x\n"},
    {400, "{\"error\":\"invalid_service_credential_operation\"}", 0, 3,
     "wyctl: service-credential reconcile failed: "
     "invalid_service_credential_operation\n"},
    {401, "{\"error\":\"service_credential_auth_required\"}", 0, 6,
     "wyctl: service-credential reconcile failed: "
     "service_credential_auth_required\n"},
    {403, "{\"error\":\"service_credential_denied\"}", 0, 4,
     "wyctl: service-credential reconcile failed: "
     "service_credential_denied\n"},
    {404, "{\"error\":\"service_credential_not_found\"}", 0, 5,
     "wyctl: service-credential reconcile failed: "
     "service_credential_not_found\n"},
    {503, "{\"error\":\"service_credential_unavailable\"}", 0, 5,
     "wyctl: service-credential reconcile failed: "
     "service_credential_unavailable\n" RECONCILE_UNKNOWN},
    {500, "{\"error\":\"service_credential_failed\"}", 0, 5,
     "wyctl: service-credential reconcile failed: "
     "service_credential_failed\n" RECONCILE_UNKNOWN},
    /* An answer for another id is no verdict on this one. */
    {200, "{\"version\":1,\"request_id\":\"333333333333333333333333333\","
     "\"operation\":\"issue\",\"target\":{\"subject\":"
     "\"svc:tenant-a:worker\",\"tenant\":\"__wr_default\"},"
     "\"status\":\"not_committed_terminal\"}", 0, 3,
     "wyctl: service-credential reconcile failed: "
     "service_credential_reconcile_failed\n" RECONCILE_UNKNOWN},
    {403, LATE_403, 2000, 5,
     "wyctl: service-credential reconcile failed: "
     "service_credential_reconcile_failed\n" RECONCILE_UNKNOWN},
  };
  for (gsize i = 0; i < G_N_ELEMENTS (refusals); i++) {
    g_auto (FactForgetRun) run = { 0 };
    run_reconcile_case (refusals[i].status, refusals[i].body,
        refusals[i].delay_ms, issue, issue_body, &run);
    assert_fact_forget_exit (&run, refusals[i].exit);
    g_assert_cmpstr (run.out, ==, "");
    g_assert_cmpstr (run.err, ==, refusals[i].err);
  }
}

static void
test_graph_list (void)
{
  static const gchar *const args[] = {
    "graph", "list", "--tenant", "t", "--access-token-file", "@TOKEN@",
    GRAPH_GUARDS, NULL,
  };
  g_auto (FactForgetRun) run = { 0 };
  run_fake_daemon_case (200, "{\"graphs\":[{\"tenant_id\":\"t\","
      "\"graph_id\":\"orders\",\"sealed\":false,\"schema_version\":1},"
      "{\"tenant_id\":\"t\",\"graph_id\":\"old:stuff\",\"sealed\":true,"
      "\"schema_version\":0}]}", NULL, args, FALSE, &run);
  assert_fact_forget_exit (&run, 0);
  g_assert_cmpstr (run.out, ==, "graph=orders sealed=false schema_version=1\n"
      "graph=old%3Astuff sealed=true schema_version=0\n");
  g_assert_cmpstr (run.err, ==, "");
  g_assert_nonnull (run.request);
  g_assert_true (g_str_has_prefix (run.request, "GET /graphs?"));
  g_assert_nonnull (g_strstr_len (run.request, -1, "tenant=t"));

  g_auto (FactForgetRun) other = { 0 };
  run_fake_daemon_case (200, "{\"graphs\":[{\"tenant_id\":\"u\","
      "\"graph_id\":\"orders\",\"sealed\":false,\"schema_version\":1}]}",
      NULL, args, FALSE, &other);
  assert_fact_forget_exit (&other, 5);
  g_assert_cmpstr (other.out, ==, "");

  g_auto (FactForgetRun) denied = { 0 };
  run_fake_daemon_case (403, "{\"error\":\"graph_denied\"}", NULL, args,
      FALSE, &denied);
  assert_fact_forget_exit (&denied, 4);
  g_assert_cmpstr (denied.err, ==, "wyctl: graph list failed: graph_denied\n");
}

/*
 * #1335: the registered schema reads back, one line per version and one per
 * column, so an operator can compare it with what they meant to register.
 * Names are escaped as graph list escapes them.
 */
static void
test_fact_schema_status (void)
{
  static const gchar *const args[] = {
    "fact", "schema", "status", "--tenant", "t", "--graph", "g",
    "--namespace", "ns", "--relation", "r", "--access-token-file", "@TOKEN@",
    GRAPH_GUARDS, NULL,
  };
  g_auto (FactForgetRun) run = { 0 };
  run_fake_daemon_case (200, "{\"tenant_id\":\"t\",\"graph_id\":\"g\","
      "\"namespace_id\":\"ns\",\"relation_name\":\"r\",\"schemas\":["
      "{\"schema_version\":1,\"relation_visible\":true,\"max_rows\":250,"
      "\"columns\":[{\"column_name\":\"id\",\"column_type\":\"symbol\","
      "\"nullable\":false,\"visible\":true},{\"column_name\":\"a:b\","
      "\"column_type\":\"string\",\"nullable\":true,\"visible\":false}]},"
      "{\"schema_version\":2,\"relation_visible\":false,\"max_rows\":null,"
      "\"columns\":[{\"column_name\":\"id\",\"column_type\":\"int64\","
      "\"nullable\":false,\"visible\":true}]}]}", NULL, args, FALSE, &run);
  assert_fact_forget_exit (&run, 0);
  g_assert_cmpstr (run.out, ==,
      "tenant=t graph=g namespace=ns relation=r schema_version=1 "
      "relation_visible=true max_rows=250 columns=2\n"
      "column=id type=symbol nullable=false visible=true\n"
      "column=a%3Ab type=string nullable=true visible=false\n"
      "tenant=t graph=g namespace=ns relation=r schema_version=2 "
      "relation_visible=false max_rows=none columns=1\n"
      "column=id type=int64 nullable=false visible=true\n");
  g_assert_cmpstr (run.err, ==, "");
  g_assert_nonnull (run.request);
  g_assert_true (g_str_has_prefix (run.request, "GET /facts/schema/status?"));
  g_assert_nonnull (g_strstr_len (run.request, -1, "namespace=ns"));
  g_assert_nonnull (g_strstr_len (run.request, -1, "relation=r"));

  /* A relation without a schema is not found, and reading changes nothing,
   * so a failure carries no outcome line. */
  g_auto (FactForgetRun) absent = { 0 };
  run_fake_daemon_case (404, "{\"error\":\"schema_not_found\"}", NULL,
      args, FALSE, &absent);
  assert_fact_forget_exit (&absent, 5);
  g_assert_cmpstr (absent.out, ==, "");
  g_assert_cmpstr (absent.err, ==,
      "wyctl: fact schema status failed: schema_not_found\n");

  g_auto (FactForgetRun) other = { 0 };
  run_fake_daemon_case (200, "{\"tenant_id\":\"t\",\"graph_id\":\"g\","
      "\"namespace_id\":\"ns\",\"relation_name\":\"other\",\"schemas\":["
      "{\"schema_version\":1,\"relation_visible\":true,\"max_rows\":1,"
      "\"columns\":[{\"column_name\":\"id\",\"column_type\":\"symbol\","
      "\"nullable\":false,\"visible\":true}]}]}", NULL, args, FALSE, &other);
  g_assert_false (WIFEXITED (other.exit_status)
      && WEXITSTATUS (other.exit_status) == 0);
  g_assert_cmpstr (other.out, ==, "");

  g_auto (FactForgetRun) denied = { 0 };
  run_fake_daemon_case (403, "{\"error\":\"schema_denied\"}", NULL, args,
      FALSE, &denied);
  assert_fact_forget_exit (&denied, 4);
  g_assert_cmpstr (denied.err, ==,
      "wyctl: fact schema status failed: schema_denied\n");

  static const gchar *const missing[] = {
    "fact", "schema", "status", "--tenant", "t", "--graph", "g",
    "--namespace", "ns", "--access-token-file", "@TOKEN@", GRAPH_GUARDS, NULL,
  };
  g_auto (FactForgetRun) refused = { 0 };
  run_fake_daemon_case (200, "{}", NULL, missing, FALSE, &refused);
  assert_fact_forget_exit (&refused, 2);
  g_assert_cmpstr (refused.err, ==,
      "wyctl: missing fact schema target option\n");
  g_assert_null (refused.request);
}

#define RULE_PACK_DIGEST "35360fef0000000000000000000000000000000000000000" \
  "000000000000ede1"

/* #1213: registers the pack in a file and prints the stored identity; a
 * refusal names the rule. */
static void
test_fact_rule_pack_register (void)
{
  g_autoptr (GError) error = NULL;
  g_autofree gchar *dir = g_dir_make_tmp ("wyctl-rule-pack-XXXXXX", &error);
  g_assert_no_error (error);
  g_autofree gchar *pack_path = g_build_filename (dir, "pack.dl", NULL);
  const gchar *pack = "# large orders\nbig(O) :- orders(O, 1000).\n";
  g_assert_true (g_file_set_contents (pack_path, pack, -1, NULL));
  const gchar *const args[] = {
    "fact", "rule-pack", "register", "--tenant", "t", "--graph", "g",
    "--file", pack_path, "--access-token-file", "@TOKEN@", GRAPH_GUARDS,
    NULL,
  };
  g_auto (FactForgetRun) run = { 0 };
  run_fake_daemon_case (200, "{\"ok\":true,\"tenant_id\":\"t\","
      "\"graph_id\":\"g\",\"pack_version\":2,\"rule_count\":1,"
      "\"pack_digest\":\"" RULE_PACK_DIGEST "\"}", NULL, args, FALSE, &run);
  assert_fact_forget_exit (&run, 0);
  g_assert_cmpstr (run.out, ==, "tenant=t graph=g pack_version=2 rules=1 "
      "digest=" RULE_PACK_DIGEST "\n");
  g_assert_cmpstr (run.err, ==, "");
  g_assert_nonnull (run.request);
  g_assert_true (g_str_has_prefix (run.request,
      "POST /facts/rule-pack/register?"));
  g_assert_nonnull (g_strstr_len (run.request, -1, "graph=g"));
  g_assert_true (g_str_has_suffix (run.request, pack));

  g_auto (FactForgetRun) cycle = { 0 };
  run_fake_daemon_case (400, "{\"error\":\"rule_pack_rejected\","
      "\"reason\":\"rule_pack_cycle\",\"rule_index\":2,\"atom_index\":0,"
      "\"cycle_rules\":[2,3]}", NULL, args, FALSE, &cycle);
  assert_fact_forget_exit (&cycle, 3);
  g_assert_cmpstr (cycle.out, ==, "");
  g_assert_cmpstr (cycle.err, ==,
      "wyctl: fact rule-pack register failed: rule_pack_rejected\n"
      "wyctl: rule 2 atom 0: rule_pack_cycle (cycle through rules 2,3)\n");

  g_auto (FactForgetRun) arity = { 0 };
  run_fake_daemon_case (400, "{\"error\":\"rule_pack_rejected\","
      "\"reason\":\"rule_pack_arity\",\"rule_index\":1,\"atom_index\":1}",
      NULL, args, FALSE, &arity);
  assert_fact_forget_exit (&arity, 3);
  g_assert_cmpstr (arity.err, ==,
      "wyctl: fact rule-pack register failed: rule_pack_rejected\n"
      "wyctl: rule 1 atom 1: rule_pack_arity\n");

  g_auto (FactForgetRun) sealed = { 0 };
  run_fake_daemon_case (409, "{\"error\":\"graph_sealed\"}", NULL, args,
      FALSE, &sealed);
  assert_fact_forget_exit (&sealed, 4);
  g_assert_cmpstr (sealed.err, ==,
      "wyctl: fact rule-pack register failed: graph_sealed\n");

  g_autofree gchar *absent_path = g_build_filename (dir, "absent.dl", NULL);
  const gchar *const absent_args[] = {
    "fact", "rule-pack", "register", "--tenant", "t", "--graph", "g",
    "--file", absent_path, "--access-token-file", "@TOKEN@", GRAPH_GUARDS,
    NULL,
  };
  g_auto (FactForgetRun) unreadable = { 0 };
  run_fake_daemon_case (200, "{}", NULL, absent_args, FALSE, &unreadable);
  assert_fact_forget_exit (&unreadable, 2);
  g_assert_true (g_str_has_prefix (unreadable.err,
      "wyctl: cannot read --file: "));
  g_assert_null (unreadable.request);

  static const gchar *const missing[] = {
    "fact", "rule-pack", "register", "--tenant", "t", "--graph", "g",
    "--access-token-file", "@TOKEN@", GRAPH_GUARDS, NULL,
  };
  g_auto (FactForgetRun) refused = { 0 };
  run_fake_daemon_case (200, "{}", NULL, missing, FALSE, &refused);
  assert_fact_forget_exit (&refused, 2);
  g_assert_cmpstr (refused.err, ==,
      "wyctl: missing fact rule-pack target option\n");
  g_assert_null (refused.request);

  g_assert_cmpint (g_remove (pack_path), ==, 0);
  g_assert_cmpint (g_rmdir (dir), ==, 0);
}

#undef RULE_PACK_DIGEST

#define GRAPH_SEAL_UNKNOWN_HINT \
  "wyctl: the seal outcome is unknown; `wyctl graph list` shows whether " \
  "the graph is sealed\n"

static void
test_graph_seal (void)
{
  static const gchar *const args[] = {
    "graph", "seal", "--tenant", "t", "--graph", "orders", "--confirm",
    "--access-token-file", "@TOKEN@", GRAPH_GUARDS, NULL,
  };
  g_auto (FactForgetRun) run = { 0 };
  run_fake_daemon_case (200, "{\"ok\":true,\"tenant_id\":\"t\","
      "\"graph_id\":\"orders\",\"sealed\":true}", NULL, args, FALSE, &run);
  assert_fact_forget_exit (&run, 0);
  g_assert_cmpstr (run.out, ==, "tenant=t graph=orders sealed=true\n");
  g_assert_cmpstr (run.err, ==, "");
  g_assert_nonnull (run.request);
  g_assert_true (g_str_has_prefix (run.request, "POST /graphs/seal?"));
  g_assert_nonnull (g_strstr_len (run.request, -1, "graph=orders"));

  static const struct
  {
    guint status;
    const gchar *code;
    gint exit_status;
    gboolean unknown;
  } cases[] = {
    {400, "invalid_graph_request", 3, FALSE},
    {401, "graph_auth_required", 6, FALSE},
    {403, "graph_denied", 4, FALSE},
    {404, "graph_not_found", 5, FALSE},
    {409, "graph_not_sealable", 4, FALSE},
    {500, "graph_mutation_failed", 5, TRUE},
    {503, "graph_mutation_unavailable", 5, TRUE},
  };
  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++) {
    g_auto (FactForgetRun) failed = { 0 };
    g_autofree gchar *body = g_strdup_printf ("{\"error\":\"%s\"}",
            cases[i].code);
    g_autofree gchar *expected = g_strdup_printf (
      "wyctl: graph seal failed: %s\n%s", cases[i].code,
      cases[i].unknown ? GRAPH_SEAL_UNKNOWN_HINT : "");
    run_fake_daemon_case (cases[i].status, body, NULL, args, FALSE, &failed);
    assert_fact_forget_exit (&failed, cases[i].exit_status);
    g_assert_cmpstr (failed.out, ==, "");
    g_assert_cmpstr (failed.err, ==, expected);
  }

  /* A success answer that names another graph leaves the outcome unknown. */
  g_auto (FactForgetRun) other = { 0 };
  run_fake_daemon_case (200, "{\"ok\":true,\"tenant_id\":\"t\","
      "\"graph_id\":\"archive\",\"sealed\":true}", NULL, args, FALSE,
      &other);
  assert_fact_forget_exit (&other, 5);
  g_assert_cmpstr (other.out, ==, "");
  g_assert_cmpstr (other.err, ==, "wyctl: graph seal failed: "
      "graph_seal_failed\n" GRAPH_SEAL_UNKNOWN_HINT);
}

/* Every refusal happens before a request; the configured default tenant
 * and graph are never a seal target. */
static void
test_graph_seal_refusals (void)
{
  static const gchar *const unconfirmed[] = {
    "graph", "seal", "--tenant", "t", "--graph", "orders",
    "--access-token-file", "@TOKEN@", GRAPH_GUARDS, NULL,
  };
  static const gchar *const no_tenant[] = {
    "graph", "seal", "--graph", "orders", "--confirm", GRAPH_GUARDS, NULL,
  };
  static const gchar *const no_graph[] = {
    "graph", "seal", "--tenant", "t", "--confirm", GRAPH_GUARDS, NULL,
  };
  static const struct
  {
    const gchar *const *args;
    const gchar *err;
  } cases[] = {
    {unconfirmed, "wyctl: graph seal cannot be undone; pass --confirm\n"},
    {no_tenant, "wyctl: graph seal needs --tenant and --graph on the "
     "command line\n"},
    {no_graph, "wyctl: graph seal needs --tenant and --graph on the "
     "command line\n"},
  };
  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++) {
    g_auto (FactForgetRun) run = { 0 };
    run_fake_daemon_case (200, "{}", NULL, cases[i].args, TRUE, &run);
    assert_fact_forget_exit (&run, 2);
    g_assert_null (run.request);
    g_assert_cmpstr (run.out, ==, "");
    g_assert_cmpstr (run.err, ==, cases[i].err);
  }
}

#define GRAPH_RECONCILE_UNKNOWN_HINT \
  "wyctl: the reconcile outcome is unknown; repeating `wyctl graph " \
  "reconcile` is safe\n"

static const gchar *const graph_reconcile_args[] = {
  "graph", "reconcile", "--tenant", "t", "--graph", "orders",
  "--access-token-file", "@TOKEN@", GRAPH_GUARDS, NULL,
};

/* Run graph reconcile against an answer of status and body and expect an
 * exit status and stderr, with nothing on stdout. */
static void
assert_graph_reconcile_failure (guint status, const gchar *body,
    gint exit_status, const gchar *err)
{
  g_auto (FactForgetRun) run = { 0 };
  run_fake_daemon_case (status, body, NULL, graph_reconcile_args, FALSE,
      &run);
  assert_fact_forget_exit (&run, exit_status);
  g_assert_nonnull (run.request);
  g_assert_cmpstr (run.out, ==, "");
  g_assert_cmpstr (run.err, ==, err);
}

static void
test_graph_reconcile (void)
{
  g_auto (FactForgetRun) run = { 0 };
  run_fake_daemon_case (200, "{\"ok\":true,\"tenant_id\":\"t\","
      "\"graph_id\":\"orders\",\"sealed\":true}", NULL, graph_reconcile_args,
      FALSE, &run);
  assert_fact_forget_exit (&run, 0);
  g_assert_cmpstr (run.out, ==, "tenant=t graph=orders sealed=true\n");
  g_assert_cmpstr (run.err, ==, "");
  g_assert_nonnull (run.request);
  g_assert_true (g_str_has_prefix (run.request, "POST /graphs/reconcile?"));
  g_assert_nonnull (g_strstr_len (run.request, -1, "tenant=t&"));
  g_assert_nonnull (g_strstr_len (run.request, -1, "graph=orders"));

  /* A success answer that names another graph leaves the outcome unknown,
   * as does a failure inside the daemon. */
  assert_graph_reconcile_failure (200, "{\"ok\":true,\"tenant_id\":\"t\","
      "\"graph_id\":\"archive\",\"sealed\":true}", 5,
      "wyctl: graph reconcile failed: graph_reconcile_failed\n"
      GRAPH_RECONCILE_UNKNOWN_HINT);
  assert_graph_reconcile_failure (500,
      "{\"error\":\"graph_mutation_failed\"}", 5,
      "wyctl: graph reconcile failed: graph_mutation_failed\n"
      GRAPH_RECONCILE_UNKNOWN_HINT);
  /* A busy daemon changed nothing; the caller retries. */
  assert_graph_reconcile_failure (503,
      "{\"error\":\"graph_mutation_unavailable\"}", 5,
      "wyctl: graph reconcile failed: graph_mutation_unavailable\n");
}

/* Every refusal happens before a request; the configured default tenant
 * and graph are never a reconcile target, and there is no --confirm. */
static void
test_graph_reconcile_usage (void)
{
  static const gchar *const no_tenant[] = {
    "graph", "reconcile", "--graph", "orders", GRAPH_GUARDS, NULL,
  };
  static const gchar *const no_graph[] = {
    "graph", "reconcile", "--tenant", "t", GRAPH_GUARDS, NULL,
  };
  static const gchar *const extra[] = {
    "graph", "reconcile", "--tenant", "t", "--graph", "orders", "orders",
    GRAPH_GUARDS, NULL,
  };
  static const gchar *const confirm[] = {
    "graph", "reconcile", "--tenant", "t", "--graph", "orders", "--confirm",
    GRAPH_GUARDS, NULL,
  };
  static const struct
  {
    const gchar *const *args;
    const gchar *err;
  } cases[] = {
    {no_tenant, "wyctl: graph reconcile needs --tenant and --graph on the "
     "command line\n"},
    {no_graph, "wyctl: graph reconcile needs --tenant and --graph on the "
     "command line\n"},
    {extra, "wyctl: unexpected graph reconcile argument: orders\n"},
    /* GOption words its own refusal in the user's locale. */
    {confirm, NULL},
  };
  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++) {
    g_auto (FactForgetRun) run = { 0 };
    run_fake_daemon_case (200, "{}", NULL, cases[i].args, TRUE, &run);
    assert_fact_forget_exit (&run, 2);
    g_assert_null (run.request);
    g_assert_cmpstr (run.out, ==, "");
    if (cases[i].err != NULL) {
      g_assert_cmpstr (run.err, ==, cases[i].err);
    } else {
      g_assert_true (g_str_has_prefix (run.err, "wyctl: "));
      g_assert_true (g_str_has_suffix (run.err, " --confirm\n"));
    }
  }
}

/* A graph the daemon will not reconcile is a definite refusal: exit 4 with
 * the daemon's own code, and nothing changed. */
static void
test_graph_reconcile_refused (void)
{
  assert_graph_reconcile_failure (409,
      "{\"error\":\"graph_not_reconcilable\"}", 4,
      "wyctl: graph reconcile failed: graph_not_reconcilable\n");
  assert_graph_reconcile_failure (401,
      "{\"error\":\"graph_auth_required\"}", 6,
      "wyctl: graph reconcile failed: graph_auth_required\n");
  assert_graph_reconcile_failure (403, "{\"error\":\"graph_denied\"}", 4,
      "wyctl: graph reconcile failed: graph_denied\n");
  assert_graph_reconcile_failure (503, "{\"error\":\"fact_store_disabled\"}",
      4, "wyctl: graph reconcile failed: fact_store_disabled\n");
}

/* A pending restore of the graph is a refusal too; nothing changed. */
static void
test_graph_reconcile_pending (void)
{
  assert_graph_reconcile_failure (409,
      "{\"error\":\"graph_restore_pending\"}", 4,
      "wyctl: graph reconcile failed: graph_restore_pending\n");
}

static void
test_graph_reconcile_not_found (void)
{
  assert_graph_reconcile_failure (404, "{\"error\":\"graph_not_found\"}", 5,
      "wyctl: graph reconcile failed: graph_not_found\n");
}

static void
test_tenant_list_and_create (void)
{
  static const gchar *const list[] = {
    "tenant", "list", "--access-token-file", "@TOKEN@", GRAPH_GUARDS, NULL,
  };
  g_auto (FactForgetRun) run = { 0 };
  run_fake_daemon_case (200, "{\"tenants\":[{\"tenant\":\"__wr_default\","
      "\"owner\":\"wr.system\",\"sealed_by_capacity\":null,\"sealed\":false},"
      "{\"tenant\":\"acme:eu\",\"owner\":\"alice\",\"sealed_by_capacity\":\"owner\",\"sealed\":true}]}", NULL,
      list, FALSE, &run);
  assert_fact_forget_exit (&run, 0);
  g_assert_cmpstr (run.out, ==, "tenant=__wr_default owner=wr.system sealed=false sealed_by_capacity=none\n"
      "tenant=acme%3Aeu owner=alice sealed=true sealed_by_capacity=owner\n");
  g_assert_nonnull (run.request);
  g_assert_true (g_str_has_prefix (run.request, "GET /tenants?"));
  g_assert_nonnull (g_strstr_len (run.request, -1, "tenant=__wr_default"));

  static const gchar *const create[] = {
    "tenant", "create", "--name", "acme", "--access-token-file", "@TOKEN@",
    GRAPH_GUARDS, NULL,
  };
  g_auto (FactForgetRun) created = { 0 };
  run_fake_daemon_case (200, "{\"ok\":true,\"tenant\":\"acme\","
      "\"changed\":true}", NULL, create, FALSE, &created);
  assert_fact_forget_exit (&created, 0);
  g_assert_cmpstr (created.out, ==, "tenant=acme changed=true\n");
  g_assert_true (g_str_has_prefix (created.request, "POST /tenants/create?"));
  g_assert_nonnull (g_strstr_len (created.request, -1, "name=acme"));

  g_auto (FactForgetRun) other = { 0 };
  run_fake_daemon_case (200, "{\"ok\":true,\"tenant\":\"other\","
      "\"changed\":true}", NULL, create, FALSE, &other);
  assert_fact_forget_exit (&other, 5);
  g_assert_cmpstr (other.out, ==, "");

  static const gchar *const unseal[] = {
    "tenant", "unseal", "--name", "acme", "--access-token-file", "@TOKEN@",
    GRAPH_GUARDS, NULL,
  };
  g_auto (FactForgetRun) unsealed = { 0 };
  run_fake_daemon_case (200, "{\"ok\":true,\"tenant\":\"acme\","
      "\"changed\":false}", NULL, unseal, FALSE, &unsealed);
  assert_fact_forget_exit (&unsealed, 0);
  g_assert_cmpstr (unsealed.out, ==, "tenant=acme changed=false\n");
  g_assert_true (g_str_has_prefix (unsealed.request,
      "POST /tenants/unseal?"));

  g_auto (FactForgetRun) denied = { 0 };
  run_fake_daemon_case (403, "{\"error\":\"tenant_denied\"}", NULL, create,
      FALSE, &denied);
  assert_fact_forget_exit (&denied, 4);
  g_assert_cmpstr (denied.err, ==, "wyctl: tenant create failed: "
      "tenant_denied\n");

  /* After a server error the outcome is unknown and a repeat is safe. */
  g_auto (FactForgetRun) failed = { 0 };
  run_fake_daemon_case (500, "{\"error\":\"tenant_mutation_failed\"}", NULL,
      create, FALSE, &failed);
  assert_fact_forget_exit (&failed, 5);
  g_assert_cmpstr (failed.err, ==, "wyctl: tenant create failed: "
      "tenant_mutation_failed\n"
      "wyctl: the outcome is unknown; repeating the same tenant create is "
      "safe\n");

  /* A repeated unseal reopens a tenant that another operator sealed in the
   * meantime, so after an unknown outcome wyctl does not call it safe
   * (#1274). */
  g_auto (FactForgetRun) unseal_failed = { 0 };
  run_fake_daemon_case (500, "{\"error\":\"tenant_mutation_failed\"}", NULL,
      unseal, FALSE, &unseal_failed);
  assert_fact_forget_exit (&unseal_failed, 5);
  g_assert_cmpstr (unseal_failed.err, ==, "wyctl: tenant unseal failed: "
      "tenant_mutation_failed\n"
      "wyctl: the unseal outcome is unknown; check `wyctl tenant list` "
      "before repeating it: a repeat reopens the tenant even if another "
      "operator sealed it since\n");

  /* A missing tenant is a definite answer, not an unknown outcome. */
  g_auto (FactForgetRun) missing = { 0 };
  run_fake_daemon_case (404, "{\"error\":\"tenant_not_found\"}", NULL,
      unseal, FALSE, &missing);
  assert_fact_forget_exit (&missing, 5);
  g_assert_cmpstr (missing.err, ==, "wyctl: tenant unseal failed: "
      "tenant_not_found\n");

  /* A pending repair for another change blocks every tenant change.  The
   * daemon names it, so the advice is exact and the outcome is not unknown
   * (#1274). */
  g_auto (FactForgetRun) pending = { 0 };
  run_fake_daemon_case (503, "{\"error\":\"tenant_repair_pending\"}",
      NULL, unseal, FALSE, &pending);
  assert_fact_forget_exit (&pending, 5);
  g_assert_cmpstr (pending.err, ==, "wyctl: tenant unseal failed: "
      "tenant_repair_pending\n"
      "wyctl: another tenant change failed after its commit and its repair "
      "is pending; repeat that change first (a seal with the --request-id "
      "it printed), then this one\n");

  /* This change's own repair is running in another request. */
  g_auto (FactForgetRun) repairing = { 0 };
  run_fake_daemon_case (503, "{\"error\":\"tenant_repair_in_progress\"}",
      NULL, unseal, FALSE, &repairing);
  assert_fact_forget_exit (&repairing, 5);
  g_assert_cmpstr (repairing.err, ==, "wyctl: tenant unseal failed: "
      "tenant_repair_in_progress\n"
      "wyctl: another request is completing this change's pending repair; "
      "repeat the same command once it finishes\n");

  /* A busy daemon is an ordinary unknown outcome. */
  g_auto (FactForgetRun) busy = { 0 };
  run_fake_daemon_case (503, "{\"error\":\"tenant_mutation_unavailable\"}",
      NULL, create, FALSE, &busy);
  assert_fact_forget_exit (&busy, 5);
  g_assert_cmpstr (busy.err, ==, "wyctl: tenant create failed: "
      "tenant_mutation_unavailable\n"
      "wyctl: the outcome is unknown; repeating the same tenant create is "
      "safe\n");
}

/* Return the request_id the seal request carried in its JSON body. */
static gchar *
seal_request_id (const gchar *request)
{
  const gchar *key = request != NULL
      ? strstr (request, "\"request_id\":\"") : NULL;
  if (key == NULL)
    return NULL;
  key += strlen ("\"request_id\":\"");
  const gchar *end = strchr (key, '"');
  return end != NULL ? g_strndup (key, (gsize) (end - key)) : NULL;
}

static void
test_tenant_seal (void)
{
  static const gchar *const seal[] = {
    "tenant", "seal", "--name", "acme", "--confirm",
    "--access-token-file", "@TOKEN@", GRAPH_GUARDS, NULL,
  };
  g_auto (FactForgetRun) run = { 0 };
  run_fake_daemon_case (200, "{\"ok\":true,\"tenant\":\"acme\","
      "\"changed\":true}", NULL, seal, FALSE, &run);
  assert_fact_forget_exit (&run, 0);
  g_assert_true (g_str_has_prefix (run.request, "POST /tenants/seal?"));
  g_assert_nonnull (g_strstr_len (run.request, -1, "\"version\":\"1\""));
  g_autofree gchar *minted = seal_request_id (run.request);
  g_assert_nonnull (minted);
  g_assert_cmpuint (strlen (minted), ==, 27);
  g_autofree gchar *expected = g_strdup_printf ("tenant=acme changed=true "
          "request_id=%s\n", minted);
  g_assert_cmpstr (run.out, ==, expected);

  /* A failure names the id that was sent, so the retry can reuse it. */
  g_auto (FactForgetRun) busy = { 0 };
  run_fake_daemon_case (503, "{\"error\":\"tenant_mutation_unavailable\"}",
      NULL, seal, FALSE, &busy);
  assert_fact_forget_exit (&busy, 5);
  g_autofree gchar *sent = seal_request_id (busy.request);
  g_assert_nonnull (sent);
  g_autofree gchar *hint = g_strdup_printf ("wyctl: tenant seal failed: "
          "tenant_mutation_unavailable\n"
          "wyctl: tenant seal request_id=%s\n"
          "wyctl: the seal outcome is unknown; repeat it with --request-id "
          "%s, not a new id\n", sent, sent);
  g_assert_cmpstr (busy.err, ==, hint);

  /* --request-id repeats that exact seal. */
  const gchar *const retry[] = {
    "tenant", "seal", "--name", "acme", "--confirm", "--request-id", sent,
    "--access-token-file", "@TOKEN@", GRAPH_GUARDS, NULL,
  };
  g_auto (FactForgetRun) again = { 0 };
  run_fake_daemon_case (200, "{\"ok\":true,\"tenant\":\"acme\","
      "\"changed\":false}", NULL, retry, FALSE, &again);
  assert_fact_forget_exit (&again, 0);
  g_autofree gchar *resent = seal_request_id (again.request);
  g_assert_cmpstr (resent, ==, sent);

  g_auto (FactForgetRun) conflict = { 0 };
  run_fake_daemon_case (409, "{\"error\":\"tenant_seal_superseded\"}", NULL,
      retry, FALSE, &conflict);
  assert_fact_forget_exit (&conflict, 4);
  g_autofree gchar *superseded = g_strdup_printf ("wyctl: tenant seal failed: "
          "tenant_seal_superseded\n"
          "wyctl: tenant seal request_id=%s\n"
          "wyctl: seal request_id=%s cannot apply: the tenant changed after it "
          "was recorded, or the id belongs to another request; `wyctl tenant "
          "list` shows the tenant's state; seal again without --request-id if "
          "it still needs sealing\n", sent, sent);
  g_assert_cmpstr (conflict.err, ==, superseded);

  /* A definite refusal needs no retry advice, but the id is still named:
   * a 400 can follow a repair the seal itself installed. */
  static const struct
  {
    guint status;
    const gchar *code;
    gint exit_status;
  } refusals[] = {
    {400, "invalid_tenant_request", 3},
    {403, "tenant_denied", 4},
  };
  for (gsize i = 0; i < G_N_ELEMENTS (refusals); i++) {
    g_auto (FactForgetRun) refused = { 0 };
    g_autofree gchar *body = g_strdup_printf ("{\"error\":\"%s\"}",
            refusals[i].code);
    g_autofree gchar *expected = g_strdup_printf ("wyctl: tenant seal failed: "
            "%s\nwyctl: tenant seal request_id=%s\n", refusals[i].code, sent);
    run_fake_daemon_case (refusals[i].status, body, NULL, retry, FALSE,
        &refused);
    assert_fact_forget_exit (&refused, refusals[i].exit_status);
    g_assert_cmpstr (refused.err, ==, expected);
  }

  g_auto (FactForgetRun) lost = { 0 };
  run_fake_daemon_case (500, "{\"error\":\"tenant_mutation_failed\"}", NULL,
      retry, FALSE, &lost);
  assert_fact_forget_exit (&lost, 5);
  g_autofree gchar *lost_hint = g_strdup_printf ("wyctl: tenant seal failed: "
          "tenant_mutation_failed\n"
          "wyctl: tenant seal request_id=%s\n"
          "wyctl: the seal outcome is unknown; repeat it with --request-id %s, "
          "not a new id\n", sent, sent);
  g_assert_cmpstr (lost.err, ==, lost_hint);
}

static void
test_tenant_refusals (void)
{
  static const gchar *const unconfirmed[] = {
    "tenant", "seal", "--name", "acme", "--access-token-file", "@TOKEN@",
    GRAPH_GUARDS, NULL,
  };
  static const gchar *const bad_id[] = {
    "tenant", "seal", "--name", "acme", "--confirm", "--request-id", "abc",
    "--access-token-file", "@TOKEN@", GRAPH_GUARDS, NULL,
  };
  static const gchar *const no_name[] = {
    "tenant", "create", "--access-token-file", "@TOKEN@", GRAPH_GUARDS, NULL,
  };
  static const struct
  {
    const gchar *const *args;
    const gchar *err;
  } cases[] = {
    {unconfirmed, "wyctl: tenant seal closes the whole tenant; pass "
     "--confirm\n"},
    {bad_id, "wyctl: invalid --request-id\n"},
    {no_name, "wyctl: missing --name\n"},
  };
  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++) {
    g_auto (FactForgetRun) run = { 0 };
    run_fake_daemon_case (200, "{}", NULL, cases[i].args, FALSE, &run);
    assert_fact_forget_exit (&run, 2);
    g_assert_null (run.request);
    g_assert_cmpstr (run.out, ==, "");
    g_assert_cmpstr (run.err, ==, cases[i].err);
  }
}

/* #1477: wyctl tenant data-credential, against the fake daemon. */
#define DC_ID "wdc_0ujtsYcgvSTl8PAuAdqWYSMnLOv"
#define DC_OLD_ID "wdc_0ujtsYcgvSTl8PAuAdqWYSMnLOa"
#define DC_REQUEST_ID "ABCDEFGHIJKLMNOPQRSTUVWXYZ1"
#define DC_SECRET "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnop_"
#define DC_CREDENTIAL(rotated_from) \
  "{\"credential_id\":\"" DC_ID "\",\"tenant\":\"acme\"," \
  "\"issuer\":\"alice\",\"operations\":[\"query\",\"insert\"]," \
  "\"graphs\":[\"g1\",\"g 2\"],\"all_graphs\":false,\"generation\":1," \
  "\"state\":\"active\",\"created_at_us\":100,\"expires_at_us\":200," \
  "\"last_used_at_us\":null,\"revoked_at_us\":null,\"revoked_by\":null," \
  "\"revoked_reason\":null,\"rotated_from\":" rotated_from "}"
#define DC_ISSUED(credential) \
  "{\"ok\":true,\"tenant\":\"acme\",\"replayed\":false," \
  "\"credential\":" credential ",\"secret\":\"" DC_SECRET "\"}"
#define DC_REPLAYED \
  "{\"ok\":true,\"tenant\":\"acme\",\"replayed\":true," \
  "\"credential_id\":\"" DC_ID "\",\"state\":\"active\"}"
#define DC_DOCUMENT \
  "{\"credential_id\":\"" DC_ID "\",\"credential_secret\":\"" DC_SECRET \
  "\"}\n"
#define DC_HINT(id) \
  "wyctl: the credential may have been created; re-run the same command " \
  "with `--request-id " id "` to find out (a created credential comes " \
  "back as a replay)\n"

/* Runs `wyctl [GLOBALS] tenant data-credential ACTION --tenant acme` with
 * the token, the guards and the NULL-terminated EXTRA arguments. GLOBALS,
 * when not NULL, is a NULL-terminated list of global options placed before
 * the command, where strict POSIX parsing still reads them. */
static void
run_data_credential_case_with_globals (const gchar *const *globals,
    guint status, const gchar *body, const gchar *action,
    const gchar *const *extra, FactForgetRun *run)
{
  g_autoptr (GPtrArray) args = g_ptr_array_new ();
  for (const gchar *const *arg = globals; arg != NULL && *arg != NULL; arg++)
    g_ptr_array_add (args, (gpointer) *arg);
  const gchar *const fixed[] = {
    "tenant", "data-credential", action, "--tenant", "acme",
    "--access-token-file", "@TOKEN@", GRAPH_GUARDS,
  };
  for (gsize i = 0; i < G_N_ELEMENTS (fixed); i++)
    g_ptr_array_add (args, (gpointer) fixed[i]);
  for (const gchar *const *arg = extra; arg != NULL && *arg != NULL; arg++)
    g_ptr_array_add (args, (gpointer) *arg);
  g_ptr_array_add (args, NULL);
  /* The secret file's mode must not depend on the caller's umask. */
  mode_t saved = umask (022);
  run_fake_daemon_case (status, body, NULL,
      (const gchar * const *) args->pdata, FALSE, run);
  umask (saved);
}

static void
run_data_credential_case (guint status, const gchar *body,
    const gchar *action, const gchar *const *extra, FactForgetRun *run)
{
  run_data_credential_case_with_globals (NULL, status, body, action, extra,
      run);
}

#if defined (WYL_ENABLE_FAULT_INJECTION) && !defined (G_OS_WIN32)
/* run_data_credential_case with token-file write faults FAULTS armed through
 * --fault-inject-token-file. */
static void
run_data_credential_fault_case (const gchar *faults, guint status,
    const gchar *body, const gchar *action, const gchar *const *extra,
    FactForgetRun *run)
{
  g_autofree gchar *flag = g_strconcat ("--fault-inject-token-file=", faults,
          NULL);
  const gchar *const globals[] = { flag, NULL };
  run_data_credential_case_with_globals (globals, status, body, action,
      extra, run);
}
#endif

static const gchar *
data_credential_request_body (const gchar *request)
{
  const gchar *body = request != NULL ? strstr (request, "\r\n\r\n") : NULL;
  return body != NULL ? body + 4 : NULL;
}

static void
assert_secret_absent (const FactForgetRun *run)
{
  g_assert_null (g_strstr_len (run->out, -1, DC_SECRET));
  g_assert_null (g_strstr_len (run->err, -1, DC_SECRET));
  g_assert_null (g_strstr_len (run->out, -1, "ABCDEFGHIJKLMNOPQRSTUVWXYZabc"));
  g_assert_null (g_strstr_len (run->err, -1, "ABCDEFGHIJKLMNOPQRSTUVWXYZabc"));
}

static void
assert_data_credential_document (const gchar *path)
{
  struct stat st;
  g_assert_cmpint (g_lstat (path, &st), ==, 0);
  g_assert_true (S_ISREG (st.st_mode));
  g_assert_cmpint (st.st_mode & 07777, ==, 0600);
  g_autofree gchar *contents = NULL;
  gsize len = 0;
  g_assert_true (g_file_get_contents (path, &contents, &len, NULL));
  g_assert_cmpuint (len, ==, strlen (DC_DOCUMENT));
  g_assert_cmpstr (contents, ==, DC_DOCUMENT);
}

static void
test_tenant_data_credential_issue (void)
{
  g_autofree gchar *dir = g_dir_make_tmp ("wyctl-dc-XXXXXX", NULL);
  g_assert_nonnull (dir);
  g_autofree gchar *path = g_build_filename (dir, "dc.json", NULL);
  const gchar *const two_graphs[] = {
    "--ops", "query,insert", "--graph", "a", "--graph", "b",
    "--expires-in", "1h", "--output", path, NULL,
  };
  g_auto (FactForgetRun) run = { 0 };
  run_data_credential_case (200, DC_ISSUED (DC_CREDENTIAL ("null")), "issue",
      two_graphs, &run);
  assert_fact_forget_exit (&run, 0);
  assert_data_credential_document (path);
  assert_secret_absent (&run);
  g_assert_true (g_str_has_prefix (run.request,
      "POST /tenants/data-credentials/issue?"));
  g_assert_nonnull (g_strstr_len (run.request, -1, "&name=acme "));
  g_autofree gchar *minted = seal_request_id (run.request);
  g_assert_nonnull (minted);
  g_assert_cmpuint (strlen (minted), ==, 27);
  g_autofree gchar *sent = g_strdup_printf ("{\"request_id\":\"%s\","
          "\"operations\":\"query,insert\",\"graphs\":\"a,b\","
          "\"expires_in_seconds\":3600}", minted);
  g_assert_cmpstr (data_credential_request_body (run.request), ==, sent);
  g_autofree gchar *line = g_strdup_printf ("tenant=acme credential_id="
          DC_ID " state=active operations=query,insert graphs=g1,g%%202 "
          "expires_at_us=200 request_id=%s\n", minted);
  g_assert_cmpstr (run.out, ==, line);
  g_autofree gchar *written = g_strdup_printf ("wyctl: secret written to %s "
          "(mode 0600); it is not shown again\n", path);
  g_assert_cmpstr (run.err, ==, written);
  g_assert_cmpint (g_unlink (path), ==, 0);

  /* Every graph is asked for explicitly, and the request id is reused. */
  const gchar *const all_graphs[] = {
    "--ops", "query", "--all-graphs", "--expires-in", "2d", "--output", path,
    "--request-id", DC_REQUEST_ID, NULL,
  };
  g_auto (FactForgetRun) all = { 0 };
  run_data_credential_case (200, DC_ISSUED (DC_CREDENTIAL ("null")), "issue",
      all_graphs, &all);
  assert_fact_forget_exit (&all, 0);
  assert_data_credential_document (path);
  assert_secret_absent (&all);
  g_assert_cmpstr (data_credential_request_body (all.request), ==,
      "{\"request_id\":\"" DC_REQUEST_ID "\",\"operations\":\"query\","
      "\"graphs\":\"*\",\"expires_in_seconds\":172800}");
  g_assert_true (g_str_has_suffix (all.out, " request_id=" DC_REQUEST_ID
      "\n"));
  g_assert_cmpint (g_unlink (path), ==, 0);

  static const struct
  {
    const gchar *arg;
    const gchar *seconds;
  } durations[] = {
    {"45s", "45"}, {"10m", "600"}, {"90d", "7776000"},
  };
  for (gsize i = 0; i < G_N_ELEMENTS (durations); i++) {
    const gchar *const args[] = {
      "--ops", "query", "--all-graphs", "--expires-in", durations[i].arg,
      "--output", path, NULL,
    };
    g_auto (FactForgetRun) timed = { 0 };
    run_data_credential_case (200, DC_ISSUED (DC_CREDENTIAL ("null")),
        "issue", args, &timed);
    assert_fact_forget_exit (&timed, 0);
    g_autofree gchar *suffix = g_strdup_printf ("\"expires_in_seconds\":%s}",
            durations[i].seconds);
    g_assert_true (g_str_has_suffix (data_credential_request_body
          (timed.request), suffix));
    g_assert_cmpint (g_unlink (path), ==, 0);
  }
  remove_dir_recursive (dir);
}

/* Every local refusal exits 2, sends nothing and writes nothing. */
static void
test_tenant_data_credential_issue_refusals (void)
{
  g_autofree gchar *dir = g_dir_make_tmp ("wyctl-dc-XXXXXX", NULL);
  g_assert_nonnull (dir);
  g_autofree gchar *path = g_build_filename (dir, "dc.json", NULL);
  g_autofree gchar *kept = g_build_filename (dir, "kept.json", NULL);
  g_assert_true (g_file_set_contents (kept, "keep", -1, NULL));
  g_assert_cmpint (g_chmod (kept, 0644), ==, 0);
  const gchar *const no_expiry[] = {
    "--ops", "query", "--all-graphs", "--output", path, NULL,
  };
  const gchar *const existing[] = {
    "--ops", "query", "--all-graphs", "--expires-in", "1h", "--output", kept,
    NULL,
  };
  const gchar *const no_scope[] = {
    "--ops", "query", "--expires-in", "1h", "--output", path, NULL,
  };
  const gchar *const both_scopes[] = {
    "--ops", "query", "--graph", "a", "--all-graphs", "--expires-in", "1h",
    "--output", path, NULL,
  };
  const gchar *const no_ops[] = {
    "--all-graphs", "--expires-in", "1h", "--output", path, NULL,
  };
  const gchar *const no_output[] = {
    "--ops", "query", "--all-graphs", "--expires-in", "1h", NULL,
  };
  const gchar *const bad_id[] = {
    "--ops", "query", "--all-graphs", "--expires-in", "1h", "--output", path,
    "--request-id", "abc", NULL,
  };
  const gchar *const extra[] = {
    "--ops", "query", "--all-graphs", "--expires-in", "1h", "--output", path,
    "stray", NULL,
  };
  static const gchar *const bad_durations[] = {
    "0d", "5x", "90", "--expires-in=-1h", "d", "1.5h", "01h", "1H", " 1h",
    "106751992d", "9223372036855s", "99999999999999999999999s",
  };
  static const gchar *const issue_refused =
      "wyctl: tenant data-credential issue refused before sending: check "
      "--tenant, --ops and --graph, and that the daemon URL is a literal "
      "loopback address\n";
  const gchar *const bad_ops[] = {
    "--ops", "bogus", "--all-graphs", "--expires-in", "1h", "--output", path,
    NULL,
  };
  const gchar *const bad_graph[] = {
    "--ops", "query", "--graph", "a,b", "--expires-in", "1h", "--output", path,
    NULL,
  };
  const gchar *const dup_graph[] = {
    "--ops", "query", "--graph", "a", "--graph", "a", "--expires-in", "1h",
    "--output", path, NULL,
  };
  g_autofree gchar *exists_err = g_strdup_printf ("wyctl: --output already "
          "exists: %s\n", kept);
  const struct
  {
    const gchar *const *args;
    const gchar *err;
  } cases[] = {
    {no_expiry, "wyctl: missing --expires-in; a data credential always "
     "expires\n"},
    {existing, exists_err},
    {no_scope, "wyctl: tenant data-credential issue needs --graph G "
     "(repeatable) or --all-graphs\n"},
    {both_scopes, "wyctl: pass --graph or --all-graphs, not both\n"},
    {no_ops, "wyctl: missing --ops\n"},
    {no_output, "wyctl: missing --output\n"},
    {bad_id, "wyctl: invalid --request-id\n"},
    {extra, "wyctl: unexpected tenant data-credential issue argument: "
     "stray\n"},
    {bad_ops, issue_refused},
    {bad_graph, issue_refused},
    {dup_graph, issue_refused},
  };
  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++) {
    g_auto (FactForgetRun) run = { 0 };
    run_data_credential_case (200, DC_ISSUED (DC_CREDENTIAL ("null")),
        "issue", cases[i].args, &run);
    g_assert_null (run.request);
    assert_fact_forget_exit (&run, 2);
    g_assert_cmpstr (run.out, ==, "");
    g_assert_cmpstr (run.err, ==, cases[i].err);
    g_assert_false (g_file_test (path, G_FILE_TEST_EXISTS));
  }
  for (gsize i = 0; i < G_N_ELEMENTS (bad_durations); i++) {
    const gchar *const separate[] = {
      "--ops", "query", "--all-graphs", "--output", path, "--expires-in",
      bad_durations[i], NULL,
    };
    const gchar *const joined[] = {
      "--ops", "query", "--all-graphs", "--output", path, bad_durations[i],
      NULL,
    };
    g_auto (FactForgetRun) run = { 0 };
    run_data_credential_case (200, DC_ISSUED (DC_CREDENTIAL ("null")),
        "issue", g_str_has_prefix (bad_durations[i], "--") ? joined :
        separate, &run);
    g_assert_null (run.request);
    assert_fact_forget_exit (&run, 2);
    g_assert_cmpstr (run.err, ==, "wyctl: invalid --expires-in: use a whole "
        "number of s, m, h or d, such as 90d\n");
    g_assert_false (g_file_test (path, G_FILE_TEST_EXISTS));
  }

  /* The existing file is left exactly as it was. */
  struct stat st;
  g_assert_cmpint (g_lstat (kept, &st), ==, 0);
  g_assert_cmpint (st.st_mode & 07777, ==, 0644);
  g_autofree gchar *contents = NULL;
  g_assert_true (g_file_get_contents (kept, &contents, NULL, NULL));
  g_assert_cmpstr (contents, ==, "keep");
  remove_dir_recursive (dir);
}

/* The stderr of a failed issue that sent REQUEST_ID, with the re-run hint
 * when HINT. */
static gchar *
data_credential_failure (const gchar *code, const gchar *request_id,
    gboolean hint)
{
  g_autofree gchar *advice = hint ? g_strdup_printf ("wyctl: the credential "
          "may have been created; re-run the same command with "
          "`--request-id %s` to find out (a created credential comes back as "
          "a replay)\n", request_id) : g_strdup ("");
  return g_strdup_printf ("wyctl: tenant data-credential issue failed: %s\n"
             "wyctl: tenant data-credential issue request_id=%s\n%s", code,
             request_id, advice);
}

static void
test_tenant_data_credential_issue_outcomes (void)
{
  g_autofree gchar *dir = g_dir_make_tmp ("wyctl-dc-XXXXXX", NULL);
  g_assert_nonnull (dir);
  g_autofree gchar *path = g_build_filename (dir, "dc.json", NULL);
  const gchar *const minted_args[] = {
    "--ops", "query", "--all-graphs", "--expires-in", "1h", "--output", path,
    NULL,
  };
  const gchar *const repeated_args[] = {
    "--ops", "query", "--all-graphs", "--expires-in", "1h", "--output", path,
    "--request-id", DC_REQUEST_ID, NULL,
  };

  /* A replay: the credential exists, its secret is gone for good. */
  g_auto (FactForgetRun) replay = { 0 };
  run_data_credential_case (200, DC_REPLAYED, "issue", repeated_args,
      &replay);
  assert_fact_forget_exit (&replay, 4);
  g_assert_false (g_file_test (path, G_FILE_TEST_EXISTS));
  g_assert_cmpstr (replay.out, ==, "");
  g_assert_cmpstr (replay.err, ==, "wyctl: tenant data-credential issue "
      "request_id=" DC_REQUEST_ID " was already applied: credential " DC_ID
      " exists and its secret cannot be shown again\n"
      "wyctl: if that secret is lost, revoke the credential with `wyctl "
      "tenant data-credential revoke --tenant acme --id " DC_ID "`\n");

  /* A complete success answer that cannot be used may follow a commit. */
  g_auto (FactForgetRun) unusable = { 0 };
  run_data_credential_case (200, "{\"ok\":true,\"tenant\":\"acme\","
      "\"replayed\":false,\"credential\":" DC_CREDENTIAL ("null") "}",
      "issue", minted_args, &unusable);
  assert_fact_forget_exit (&unusable, 5);
  g_assert_false (g_file_test (path, G_FILE_TEST_EXISTS));
  g_assert_cmpstr (unusable.out, ==, "");
  g_autofree gchar *unusable_id = seal_request_id (unusable.request);
  g_assert_nonnull (unusable_id);
  g_autofree gchar *unusable_expected = data_credential_failure
        ("invalid daemon response", unusable_id, TRUE);
  g_assert_cmpstr (unusable.err, ==, unusable_expected);

  /* Each answer's exit status, and whether it may have committed.  A
   * request id minted for this run cannot have committed before, so the
   * answers http.c gives before its write drop the hint; one the operator
   * repeats may name a credential an earlier run created. */
  static const struct
  {
    guint status;
    const gchar *code;
    gint exit_status;
    gboolean pre_commit;
  } answers[] = {
    {400, "invalid_data_credential_request", 3, FALSE},
    {400, "data_credential_expiry_exceeds_maximum", 3, FALSE},
    {400, "data_credential_unknown_graph", 3, FALSE},
    {400, "data_credential_expiry_invalid", 3, TRUE},
    {400, "data_credential_expiry_required", 3, TRUE},
    {400, "invalid_tenant_request", 3, TRUE},
    {400, "invalid_tenant_auth", 3, TRUE},
    {401, "tenant_auth_required", 6, TRUE},
    {401, "tenant_invalid", 6, TRUE},
    {403, "data_credential_denied", 4, FALSE},
    {403, "data_credential_operation_denied", 4, TRUE},
    {403, "tenant_mfa_required", 4, TRUE},
    {403, "tenant_builtin_immutable", 4, TRUE},
    {403, "tenant_denied", 4, TRUE},
    {404, "tenant_not_found", 5, FALSE},
    {409, "data_credential_cap_exceeded", 4, FALSE},
    {409, "data_credential_request_conflict", 4, FALSE},
    {409, "tenant_sealed", 4, TRUE},
    {500, "data_credential_failed", 5, FALSE},
    {500, "policy_write_cleanup_failed", 5, FALSE},
    {503, "data_credential_unavailable", 5, FALSE},
    {502, "bad_gateway", 5, FALSE},
  };
  for (gsize i = 0; i < G_N_ELEMENTS (answers); i++) {
    g_autofree gchar *body = g_strdup_printf ("{\"error\":\"%s\"}",
            answers[i].code);
    g_auto (FactForgetRun) minted = { 0 };
    run_data_credential_case (answers[i].status, body, "issue", minted_args,
        &minted);
    assert_fact_forget_exit (&minted, answers[i].exit_status);
    g_assert_false (g_file_test (path, G_FILE_TEST_EXISTS));
    g_assert_cmpstr (minted.out, ==, "");
    g_autofree gchar *id = seal_request_id (minted.request);
    g_assert_nonnull (id);
    g_autofree gchar *expected = data_credential_failure (answers[i].code,
            id, !answers[i].pre_commit);
    g_assert_cmpstr (minted.err, ==, expected);

    g_auto (FactForgetRun) repeated = { 0 };
    run_data_credential_case (answers[i].status, body, "issue",
        repeated_args, &repeated);
    assert_fact_forget_exit (&repeated, answers[i].exit_status);
    g_autofree gchar *repeated_expected = data_credential_failure
          (answers[i].code, DC_REQUEST_ID, TRUE);
    g_assert_cmpstr (repeated.err, ==, repeated_expected);
  }

  /* Nothing answers: the request may have been applied. */
  static const gchar *const unreachable[] = {
    "tenant", "data-credential", "issue", "--tenant", "acme", "--ops",
    "query", "--all-graphs", "--expires-in", "1h", "--output", "@OUT@",
    "--request-id", DC_REQUEST_ID, "--access-token-file", "@TOKEN@",
    GRAPH_GUARDS, NULL,
  };
  g_autoptr (GPtrArray) lost_args = g_ptr_array_new ();
  for (const gchar *const *arg = unreachable; *arg != NULL; arg++)
    g_ptr_array_add (lost_args, g_strcmp0 (*arg, "@OUT@") == 0
        ? (gpointer) path : (gpointer) *arg);
  g_ptr_array_add (lost_args, NULL);
  g_auto (FactForgetRun) lost = { 0 };
  run_fake_daemon_case (200, "{}", "http://127.0.0.1:1",
      (const gchar * const *) lost_args->pdata, FALSE, &lost);
  assert_fact_forget_exit (&lost, 5);
  g_assert_false (g_file_test (path, G_FILE_TEST_EXISTS));
  g_assert_null (lost.request);
  g_autofree gchar *lost_expected = data_credential_failure
        ("tenant_data_credential_issue_failed", DC_REQUEST_ID, TRUE);
  g_assert_cmpstr (lost.err, ==, lost_expected);

  /* The daemon succeeded but the secret could not be written. */
  if (geteuid () != 0) {
    g_autofree gchar *locked = g_build_filename (dir, "locked", NULL);
    g_assert_cmpint (g_mkdir (locked, 0500), ==, 0);
    g_autofree gchar *blocked = g_build_filename (locked, "dc.json", NULL);
    const gchar *const blocked_args[] = {
      "--ops", "query", "--all-graphs", "--expires-in", "1h", "--output",
      blocked, NULL,
    };
    g_auto (FactForgetRun) failed = { 0 };
    run_data_credential_case (200, DC_ISSUED (DC_CREDENTIAL ("null")),
        "issue", blocked_args, &failed);
    assert_fact_forget_exit (&failed, 1);
    assert_secret_absent (&failed);
    g_assert_false (g_file_test (blocked, G_FILE_TEST_EXISTS));
    g_assert_cmpstr (failed.out, ==, "");
    g_autofree gchar *expected = g_strdup_printf ("wyctl: credential " DC_ID
            " was issued, but its secret could not be written to %s: "
            "permission denied; the secret is gone\n"
            "wyctl: revoke it with `wyctl tenant data-credential revoke "
            "--tenant acme --id " DC_ID "`, then issue a new one\n", blocked);
    g_assert_cmpstr (failed.err, ==, expected);
    g_assert_cmpint (g_chmod (locked, 0700), ==, 0);
  }
  remove_dir_recursive (dir);
}

static void
test_tenant_data_credential_rotate (void)
{
  g_autofree gchar *dir = g_dir_make_tmp ("wyctl-dc-XXXXXX", NULL);
  g_assert_nonnull (dir);
  g_autofree gchar *path = g_build_filename (dir, "dc.json", NULL);
  const gchar *const args[] = {
    "--id", DC_OLD_ID, "--output", path, "--request-id", DC_REQUEST_ID, NULL,
  };
  g_auto (FactForgetRun) run = { 0 };
  run_data_credential_case (200, DC_ISSUED (DC_CREDENTIAL ("\"" DC_OLD_ID
      "\"")), "rotate", args, &run);
  assert_fact_forget_exit (&run, 0);
  assert_data_credential_document (path);
  assert_secret_absent (&run);
  g_assert_true (g_str_has_prefix (run.request,
      "POST /tenants/data-credentials/rotate?"));
  g_assert_cmpstr (data_credential_request_body (run.request), ==,
      "{\"credential_id\":\"" DC_OLD_ID "\",\"request_id\":\"" DC_REQUEST_ID
      "\"}");
  g_assert_cmpstr (run.out, ==, "tenant=acme credential_id=" DC_ID
      " rotated_from=" DC_OLD_ID " generation=1 state=active "
      "expires_at_us=200 request_id=" DC_REQUEST_ID "\n");
  g_autofree gchar *written = g_strdup_printf ("wyctl: secret written to %s "
          "(mode 0600); it is not shown again\n", path);
  g_assert_cmpstr (run.err, ==, written);
  g_assert_cmpint (g_unlink (path), ==, 0);

  g_auto (FactForgetRun) replay = { 0 };
  run_data_credential_case (200, DC_REPLAYED, "rotate", args, &replay);
  assert_fact_forget_exit (&replay, 4);
  g_assert_false (g_file_test (path, G_FILE_TEST_EXISTS));
  g_assert_cmpstr (replay.err, ==, "wyctl: tenant data-credential rotate "
      "request_id=" DC_REQUEST_ID " was already applied: credential " DC_ID
      " exists and its secret cannot be shown again\n"
      "wyctl: if that secret is lost, revoke the credential with `wyctl "
      "tenant data-credential revoke --tenant acme --id " DC_ID "`\n");

  g_auto (FactForgetRun) inactive = { 0 };
  run_data_credential_case (409, "{\"error\":\"data_credential_not_active\"}",
      "rotate", args, &inactive);
  assert_fact_forget_exit (&inactive, 4);
  g_assert_cmpstr (inactive.err, ==, "wyctl: tenant data-credential rotate "
      "failed: data_credential_not_active\n"
      "wyctl: tenant data-credential rotate request_id=" DC_REQUEST_ID "\n"
      DC_HINT (DC_REQUEST_ID));

  const gchar *const no_id[] = { "--output", path, NULL };
  const gchar *const bad_id[] = { "--id", "wdc_short", "--output", path, NULL };
  const gchar *const no_output[] = { "--id", DC_OLD_ID, NULL };
  const struct
  {
    const gchar *const *args;
    const gchar *err;
  } refusals[] = {
    {no_id, "wyctl: missing --id\n"},
    {bad_id, "wyctl: tenant data-credential rotate refused before sending: "
     "check --tenant and --id, and that the daemon URL is a literal "
     "loopback address\n"},
    {no_output, "wyctl: missing --output\n"},
  };
  for (gsize i = 0; i < G_N_ELEMENTS (refusals); i++) {
    g_auto (FactForgetRun) refused = { 0 };
    run_data_credential_case (200, DC_ISSUED (DC_CREDENTIAL ("\"" DC_OLD_ID
        "\"")), "rotate", refusals[i].args, &refused);
    assert_fact_forget_exit (&refused, 2);
    g_assert_null (refused.request);
    g_assert_cmpstr (refused.err, ==, refusals[i].err);
    g_assert_false (g_file_test (path, G_FILE_TEST_EXISTS));
  }

  if (geteuid () != 0) {
    g_autofree gchar *locked = g_build_filename (dir, "locked", NULL);
    g_assert_cmpint (g_mkdir (locked, 0500), ==, 0);
    g_autofree gchar *blocked = g_build_filename (locked, "dc.json", NULL);
    const gchar *const blocked_args[] = {
      "--id", DC_OLD_ID, "--output", blocked, NULL,
    };
    g_auto (FactForgetRun) failed = { 0 };
    run_data_credential_case (200, DC_ISSUED (DC_CREDENTIAL ("\"" DC_OLD_ID
        "\"")), "rotate", blocked_args, &failed);
    assert_fact_forget_exit (&failed, 1);
    assert_secret_absent (&failed);
    g_assert_cmpstr (failed.out, ==, "");
    g_autofree gchar *expected = g_strdup_printf ("wyctl: credential " DC_ID
            " replaced " DC_OLD_ID ", which is now revoked, but its secret "
            "could not be written to %s: permission denied; the secret is "
            "gone\n"
            "wyctl: rotate it again with `wyctl tenant data-credential rotate "
            "--tenant acme --id " DC_ID " --output <fresh path>`\n", blocked);
    g_assert_cmpstr (failed.err, ==, expected);
    g_assert_cmpint (g_chmod (locked, 0700), ==, 0);
  }
  remove_dir_recursive (dir);
}

#if defined (WYL_ENABLE_FAULT_INJECTION) && !defined (G_OS_WIN32)
#define DC_FAULT_ARMED \
  "wyctl: WARNING: token-file write fault injection ARMED; test only, not " \
  "for production\n"

/* The stderr of an issue or rotate whose secret write failed with an I/O
 * error and was cleaned up, after the ARMED line. */
static gchar *
data_credential_fault_gone_err (gboolean rotating, const gchar *path)
{
  if (rotating)
    return g_strdup_printf (DC_FAULT_ARMED "wyctl: credential " DC_ID
               " replaced " DC_OLD_ID ", which is now revoked, but its "
               "secret could not be written to %s: I/O error; the secret "
               "is gone\n"
               "wyctl: rotate it again with `wyctl tenant data-credential "
               "rotate --tenant acme --id " DC_ID " --output <fresh "
               "path>`\n", path);
  return g_strdup_printf (DC_FAULT_ARMED "wyctl: credential " DC_ID
             " was issued, but its secret could not be written to %s: "
             "I/O error; the secret is gone\n"
             "wyctl: revoke it with `wyctl tenant data-credential revoke "
             "--tenant acme --id " DC_ID "`, then issue a new one\n", path);
}

/* The stderr of an issue or rotate whose secret write failed and whose
 * cleanup could not remove the incomplete file, after the ARMED line. */
static gchar *
data_credential_fault_incomplete_err (gboolean rotating, const gchar *path)
{
  if (rotating)
    return g_strdup_printf (DC_FAULT_ARMED "wyctl: credential " DC_ID
               " replaced " DC_OLD_ID ", which is now revoked, but writing its "
               "secret to %s failed and an incomplete copy could not be "
               "removed; delete it, do not use it\n"
               "wyctl: rotate it again with `wyctl tenant data-credential "
               "rotate --tenant acme --id " DC_ID " --output <fresh "
               "path>`\n", path);
  return g_strdup_printf (DC_FAULT_ARMED "wyctl: credential " DC_ID
             " was issued, but writing its secret to %s failed and an "
             "incomplete copy could not be removed; delete it, do not use "
             "it\n"
             "wyctl: revoke it with `wyctl tenant data-credential revoke "
             "--tenant acme --id " DC_ID "`, then issue a new one\n", path);
}

/* An owner-only file left at PATH: empty, or the complete document. */
static void
assert_data_credential_leftover (const gchar *path, gboolean complete)
{
  if (complete) {
    assert_data_credential_document (path);
    return;
  }
  struct stat st;
  g_assert_cmpint (g_lstat (path, &st), ==, 0);
  g_assert_true (S_ISREG (st.st_mode));
  g_assert_cmpint (st.st_mode & 07777, ==, 0600);
  g_assert_cmpint (st.st_size, ==, 0);
}

/* #1546: each token-file write fault point, armed from the command line,
 * against issue and rotate. The daemon answer is a success, so every outcome
 * here is the local secret write's. */
static void
test_tenant_data_credential_write_faults (void)
{
  typedef enum
  {
    DC_FAULT_GONE,
    DC_FAULT_EMPTY_REMAINS,
    DC_FAULT_COMPLETE_REMAINS,
    DC_FAULT_UNCERTAIN,
    DC_FAULT_WRITTEN,
  } DcFaultOutcome;
  static const struct
  {
    const gchar *fault;
    DcFaultOutcome outcome;
  } faults[] = {
    {"write", DC_FAULT_GONE},
    {"file-sync", DC_FAULT_GONE},
    {"file-close", DC_FAULT_GONE},
    {"write,cleanup-unlink", DC_FAULT_EMPTY_REMAINS},
    {"file-sync,cleanup-unlink", DC_FAULT_COMPLETE_REMAINS},
    {"dir-sync", DC_FAULT_UNCERTAIN},
    {"dir-close", DC_FAULT_WRITTEN},
  };
  g_autofree gchar *dir = g_dir_make_tmp ("wyctl-dc-XXXXXX", NULL);
  g_assert_nonnull (dir);
  g_autofree gchar *path = g_build_filename (dir, "dc.json", NULL);
  for (gsize rotating = 0; rotating < 2; rotating++) {
    for (gsize i = 0; i < G_N_ELEMENTS (faults); i++) {
      const gchar *const issue_args[] = {
        "--ops", "query", "--all-graphs", "--expires-in", "1h", "--output",
        path, "--request-id", DC_REQUEST_ID, NULL,
      };
      const gchar *const rotate_args[] = {
        "--id", DC_OLD_ID, "--output", path, "--request-id", DC_REQUEST_ID,
        NULL,
      };
      g_auto (FactForgetRun) run = { 0 };
      if (rotating)
        run_data_credential_fault_case (faults[i].fault, 200,
            DC_ISSUED (DC_CREDENTIAL ("\"" DC_OLD_ID "\"")), "rotate",
            rotate_args, &run);
      else
        run_data_credential_fault_case (faults[i].fault, 200,
            DC_ISSUED (DC_CREDENTIAL ("null")), "issue", issue_args, &run);
      assert_secret_absent (&run);
      g_assert_nonnull (run.request);

      const gchar *success_line = rotating
          ? "tenant=acme credential_id=" DC_ID " rotated_from=" DC_OLD_ID
          " generation=1 state=active expires_at_us=200 request_id="
          DC_REQUEST_ID "\n"
          : "tenant=acme credential_id=" DC_ID " state=active "
          "operations=query,insert graphs=g1,g%202 expires_at_us=200 "
          "request_id=" DC_REQUEST_ID "\n";
      g_autofree gchar *expected_err = NULL;
      switch (faults[i].outcome) {
        case DC_FAULT_GONE:
          assert_fact_forget_exit (&run, 1);
          g_assert_cmpstr (run.out, ==, "");
          g_assert_false (g_file_test (path, G_FILE_TEST_EXISTS));
          expected_err = data_credential_fault_gone_err (rotating != 0, path);
          break;
        case DC_FAULT_EMPTY_REMAINS:
        case DC_FAULT_COMPLETE_REMAINS:
          assert_fact_forget_exit (&run, 1);
          g_assert_cmpstr (run.out, ==, "");
          assert_data_credential_leftover (path,
              faults[i].outcome == DC_FAULT_COMPLETE_REMAINS);
          expected_err = data_credential_fault_incomplete_err (rotating != 0,
                  path);
          break;
        case DC_FAULT_UNCERTAIN:
          assert_fact_forget_exit (&run, 1);
          g_assert_cmpstr (run.out, ==, success_line);
          assert_data_credential_document (path);
          expected_err = g_strdup_printf (DC_FAULT_ARMED "wyctl: secret "
                  "written to %s (mode 0600), but flushing its directory "
                  "failed, so the file may not survive a crash; inspect it "
                  "before acting on it\n", path);
          break;
        case DC_FAULT_WRITTEN:
          /* Pins the outcome; test-wyctl-token-file covers the firing. */
          assert_fact_forget_exit (&run, 0);
          g_assert_cmpstr (run.out, ==, success_line);
          assert_data_credential_document (path);
          expected_err = g_strdup_printf (DC_FAULT_ARMED "wyctl: secret "
                  "written to %s (mode 0600); it is not shown again\n", path);
          break;
        default:
          g_assert_not_reached ();
      }
      g_assert_cmpstr (run.err, ==, expected_err);
      g_unlink (path);
    }
  }
  remove_dir_recursive (dir);
}

/* A repeated --fault-inject-token-file adds to what is armed, as the comma
 * form does. A failed write's cleanup does flush the directory, but ignores
 * the result, so a dir-sync fault there changes nothing visible; the two
 * orders together are the proof: write first shows a later flag does not
 * replace an earlier one, and write second shows the later flag is armed at
 * all. Either way the write fault decides the outcome, and the ARMED line is
 * printed once. */
static void
test_tenant_data_credential_repeated_fault_flags (void)
{
  static const gchar *const orders[][3] = {
    {"--fault-inject-token-file=write",
     "--fault-inject-token-file=dir-sync", NULL},
    {"--fault-inject-token-file=dir-sync",
     "--fault-inject-token-file=write", NULL},
  };
  g_autofree gchar *dir = g_dir_make_tmp ("wyctl-dc-XXXXXX", NULL);
  g_assert_nonnull (dir);
  g_autofree gchar *path = g_build_filename (dir, "dc.json", NULL);
  const gchar *const issue_args[] = {
    "--ops", "query", "--all-graphs", "--expires-in", "1h", "--output", path,
    "--request-id", DC_REQUEST_ID, NULL,
  };
  for (gsize i = 0; i < G_N_ELEMENTS (orders); i++) {
    g_auto (FactForgetRun) run = { 0 };
    run_data_credential_case_with_globals (orders[i], 200,
        DC_ISSUED (DC_CREDENTIAL ("null")), "issue", issue_args, &run);
    assert_secret_absent (&run);
    assert_fact_forget_exit (&run, 1);
    g_assert_cmpstr (run.out, ==, "");
    g_assert_false (g_file_test (path, G_FILE_TEST_EXISTS));
    g_autofree gchar *expected = data_credential_fault_gone_err (FALSE, path);
    g_assert_cmpstr (run.err, ==, expected);
  }
  remove_dir_recursive (dir);
}

#define AUTH_FAULT_LOGIN_BODY \
  "{\"session_token\":\"session\",\"access_token\":\"new-access\"," \
  "\"refresh_token\":\"new-refresh\",\"username\":\"alice\"," \
  "\"tenant\":\"__wr_default\",\"principal_state\":\"authenticated\"," \
  "\"session_state\":\"active\"}"

/* Runs wyctl ARGS against a one-request fake daemon answering 200 with BODY,
 * with file-sync and cleanup-unlink armed, so the first protected write
 * fails and leaves its incomplete file behind. A non-NULL SKIP passes
 * --fault-inject-token-file-skip=SKIP, aiming the faults at a later write;
 * SKIP_FIRST puts it before the fault flag instead of after. */
static void
run_auth_incomplete_case (const gchar *body, const gchar *skip,
    gboolean skip_first, const gchar *const *args, FactForgetRun *run)
{
  g_autoptr (GSocketListener) listener = NULL;
  g_autofree gchar *daemon_url = listen_url_for_policy_server (&listener);
  g_autoptr (GCancellable) cancel = g_cancellable_new ();
  PolicyCheckServer server = {
    .listener = listener, .cancel = cancel, .response_body = body,
  };
  GThread *thread = g_thread_new ("auth-incomplete",
          policy_check_server_thread, &server);
  g_autoptr (GPtrArray) argv = g_ptr_array_new ();
  g_ptr_array_add (argv, (gpointer) WYL_TEST_WYCTL_PATH);
  g_ptr_array_add (argv, (gpointer) "--daemon-url");
  g_ptr_array_add (argv, daemon_url);
  g_ptr_array_add (argv, (gpointer) "--timeout-ms");
  g_ptr_array_add (argv, (gpointer) "1000");
  g_autofree gchar *skip_arg = skip == NULL ? NULL
      : g_strconcat ("--fault-inject-token-file-skip=", skip, NULL);
  if (skip_arg != NULL && skip_first)
    g_ptr_array_add (argv, skip_arg);
  g_ptr_array_add (argv,
      (gpointer) "--fault-inject-token-file=file-sync,cleanup-unlink");
  if (skip_arg != NULL && !skip_first)
    g_ptr_array_add (argv, skip_arg);
  for (const gchar *const *arg = args; *arg != NULL; arg++)
    g_ptr_array_add (argv, (gpointer) *arg);
  g_ptr_array_add (argv, NULL);
  run_child ((gchar **) argv->pdata, &run->out, &run->err,
      &run->exit_status);
  stop_test_server (thread, cancel);
  run->request = server.request;
}

static void
assert_token_leftover (const gchar *path, const gchar *expected)
{
  struct stat st;
  g_assert_cmpint (g_lstat (path, &st), ==, 0);
  g_assert_true (S_ISREG (st.st_mode));
  g_assert_cmpint (st.st_mode & 07777, ==, 0600);
  g_autofree gchar *contents = NULL;
  g_assert_true (g_file_get_contents (path, &contents, NULL, NULL));
  g_assert_cmpstr (contents, ==, expected);
}

static void
assert_tokens_absent (const FactForgetRun *run)
{
  static const gchar *const secrets[] = {
    "new-access", "new-refresh", "access-1", "refresh-1",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (secrets); i++) {
    g_assert_null (g_strstr_len (run->out, -1, secrets[i]));
    g_assert_null (g_strstr_len (run->err, -1, secrets[i]));
  }
}

/* #1546: login publishes the refresh file first, so the faults land there;
 * the refresh leftover is named and the access file is never written. */
static void
test_login_publication_incomplete_remains (void)
{
  g_autofree gchar *dir = g_dir_make_tmp ("wyctl-login-incomplete-XXXXXX",
          NULL);
  g_assert_nonnull (dir);
  g_autofree gchar *access_path = g_build_filename (dir, "access", NULL);
  g_autofree gchar *refresh_path = g_build_filename (dir, "refresh", NULL);
  const gchar *const args[] = {
    "auth", "login", "--subject", "alice", "--skip-mfa", "--tenant",
    "__wr_default", "--token-output", access_path, "--refresh-token-output",
    refresh_path, NULL,
  };
  g_auto (FactForgetRun) run = { 0 };
  run_auth_incomplete_case (AUTH_FAULT_LOGIN_BODY, NULL, FALSE, args, &run);
  assert_tokens_absent (&run);
  assert_fact_forget_exit (&run, 1);
  g_assert_cmpstr (run.out, ==, "");
  g_autofree gchar *expected = g_strdup_printf (DC_FAULT_ARMED "wyctl: "
          "token-file publication failed: I/O error and an incomplete file "
          "remains: %s; delete it; server logout was attempted\n",
          refresh_path);
  g_assert_cmpstr (run.err, ==, expected);
  g_assert_nonnull (run.request);
  g_assert_nonnull (g_strstr_len (run.request, -1, "POST /auth/login?"));
  assert_token_leftover (refresh_path, "new-refresh");
  g_assert_false (g_file_test (access_path, G_FILE_TEST_EXISTS));
  remove_dir_recursive (dir);
}

/* #1551: skipping the first protected write aims the faults at the access
 * file. The pair writer rolls the refresh file back, and the access leftover
 * is the one named. The skip flag works before or after the fault flag. */
static void
test_login_publication_skip_aims_access (void)
{
  for (gsize order = 0; order < 2; order++) {
    g_autofree gchar *dir = g_dir_make_tmp ("wyctl-login-skip-XXXXXX", NULL);
    g_assert_nonnull (dir);
    g_autofree gchar *access_path = g_build_filename (dir, "access", NULL);
    g_autofree gchar *refresh_path = g_build_filename (dir, "refresh", NULL);
    const gchar *const args[] = {
      "auth", "login", "--subject", "alice", "--skip-mfa", "--tenant",
      "__wr_default", "--token-output", access_path,
      "--refresh-token-output", refresh_path, NULL,
    };
    g_auto (FactForgetRun) run = { 0 };
    run_auth_incomplete_case (AUTH_FAULT_LOGIN_BODY, "1", order == 1, args,
        &run);
    assert_tokens_absent (&run);
    assert_fact_forget_exit (&run, 1);
    g_assert_cmpstr (run.out, ==, "");
    g_autofree gchar *expected = g_strdup_printf (DC_FAULT_ARMED "wyctl: "
            "token-file publication failed: I/O error and an incomplete file "
            "remains: %s; delete it; server logout was attempted\n",
            access_path);
    g_assert_cmpstr (run.err, ==, expected);
    g_assert_nonnull (run.request);
    g_assert_nonnull (g_strstr_len (run.request, -1, "POST /auth/login?"));
    assert_token_leftover (access_path, "new-access");
    g_assert_false (g_file_test (refresh_path, G_FILE_TEST_EXISTS));
    remove_dir_recursive (dir);
  }
}

/* The full path wyctl prints for the one replace temporary (.wyctl-token-*)
 * left in DIR: the symlink-resolved directory plus the entry's name. */
static gchar *
replace_leftover_path (const gchar *dir)
{
  GDir *entries = g_dir_open (dir, 0, NULL);
  g_assert_nonnull (entries);
  gchar *found = NULL;
  const gchar *name;
  while ((name = g_dir_read_name (entries)) != NULL) {
    if (!g_str_has_prefix (name, ".wyctl-token-"))
      continue;
    g_assert_null (found);
    found = g_strdup (name);
  }
  g_dir_close (entries);
  g_assert_nonnull (found);
  gchar *resolved = realpath (dir, NULL);
  g_assert_nonnull (resolved);
  gchar *path = g_build_filename (resolved, found, NULL);
  free (resolved);
  g_free (found);
  return path;
}

/* Writes an owner-only token file holding CONTENTS. */
static void
write_owner_only_token (const gchar *path, const gchar *contents)
{
  g_assert_true (g_file_set_contents (path, contents, -1, NULL));
  g_assert_cmpint (g_chmod (path, 0600), ==, 0);
}

/* #1551: auth refresh whose refresh-file replace fails and cannot remove its
 * temporary names that file, which holds the new refresh token; both token
 * files keep their old contents. */
static void
test_refresh_file_replace_incomplete_remains (void)
{
  g_autofree gchar *dir = g_dir_make_tmp ("wyctl-refresh-replace-XXXXXX",
          NULL);
  g_assert_nonnull (dir);
  g_autofree gchar *access_path = g_build_filename (dir, "access", NULL);
  g_autofree gchar *refresh_path = g_build_filename (dir, "refresh", NULL);
  write_owner_only_token (access_path, "access-1");
  write_owner_only_token (refresh_path, "refresh-1");
  const gchar *const args[] = {
    "auth", "refresh", "--tenant", "__wr_default", "--token-file",
    access_path, "--refresh-token-file", refresh_path, NULL,
  };
  g_auto (FactForgetRun) run = { 0 };
  run_auth_incomplete_case (AUTH_FAULT_LOGIN_BODY, NULL, FALSE, args, &run);
  assert_tokens_absent (&run);
  assert_fact_forget_exit (&run, 1);
  g_assert_cmpstr (run.out, ==, "");
  g_autofree gchar *leftover = replace_leftover_path (dir);
  g_autofree gchar *expected = g_strdup_printf (DC_FAULT_ARMED "wyctl: "
          "refresh rotated at daemon but local refresh-token publication "
          "failed; do not retry; login may be required\n"
          "wyctl: a temporary file holding the new refresh token remains at "
          "%s; delete it\n", leftover);
  g_assert_cmpstr (run.err, ==, expected);
  g_assert_nonnull (run.request);
  assert_token_leftover (leftover, "new-refresh");
  assert_token_leftover (refresh_path, "refresh-1");
  assert_token_leftover (access_path, "access-1");
  remove_dir_recursive (dir);
}

/* #1551: skip 1 lets the refresh-file replace through, so the access-file
 * replace fails and leaves the temporary holding the new access token; the
 * old access file stays usable. */
static void
test_refresh_access_replace_incomplete_remains (void)
{
  g_autofree gchar *dir = g_dir_make_tmp ("wyctl-access-replace-XXXXXX",
          NULL);
  g_assert_nonnull (dir);
  g_autofree gchar *access_path = g_build_filename (dir, "access", NULL);
  g_autofree gchar *refresh_path = g_build_filename (dir, "refresh", NULL);
  write_owner_only_token (access_path, "access-1");
  write_owner_only_token (refresh_path, "refresh-1");
  const gchar *const args[] = {
    "auth", "refresh", "--tenant", "__wr_default", "--token-file",
    access_path, "--refresh-token-file", refresh_path, NULL,
  };
  g_auto (FactForgetRun) run = { 0 };
  run_auth_incomplete_case (AUTH_FAULT_LOGIN_BODY, "1", FALSE, args, &run);
  assert_tokens_absent (&run);
  assert_fact_forget_exit (&run, 1);
  g_assert_cmpstr (run.out, ==, "");
  g_autofree gchar *leftover = replace_leftover_path (dir);
  g_autofree gchar *expected = g_strdup_printf (DC_FAULT_ARMED "wyctl: "
          "refresh token was saved; old access token remains usable and "
          "another refresh can recover the access file\n"
          "wyctl: a temporary file holding the new access token remains at "
          "%s; delete it\n", leftover);
  g_assert_cmpstr (run.err, ==, expected);
  g_assert_nonnull (run.request);
  assert_token_leftover (leftover, "new-access");
  assert_token_leftover (refresh_path, "new-refresh");
  assert_token_leftover (access_path, "access-1");
  remove_dir_recursive (dir);
}

/* #1546: auth service-token names the incomplete access-token file. */
static void
test_service_token_output_incomplete_remains (void)
{
  g_autofree gchar *dir = g_dir_make_tmp ("wyctl-st-incomplete-XXXXXX",
          NULL);
  g_assert_nonnull (dir);
  g_autofree gchar *credential_path = g_build_filename (dir,
          "credential.json", NULL);
  g_autofree gchar *output_path = g_build_filename (dir, "access.token",
          NULL);
  g_assert_true (g_file_set_contents (credential_path,
      "{\"version\":1,\"credential_id\":\"wlc_0ujtsYcgvSTl8PAuAdqWYSMnLOv\","
      "\"credential_secret\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}"
      "\n", -1, NULL));
  g_assert_cmpint (g_chmod (credential_path, 0600), ==, 0);
  const gchar *const args[] = {
    "auth", "service-token", "--credential-file", credential_path,
    "--token-output", output_path, NULL,
  };
  g_auto (FactForgetRun) run = { 0 };
  run_auth_incomplete_case ("{\"access_token\":\"access-1\"}", NULL, FALSE,
      args, &run);
  assert_tokens_absent (&run);
  g_assert_null (g_strstr_len (run.err, -1, "aaaaaaaaaaaaaaaa"));
  assert_fact_forget_exit (&run, 1);
  g_assert_cmpstr (run.out, ==, "");
  g_autofree gchar *expected = g_strdup_printf (DC_FAULT_ARMED "wyctl: "
          "unable to publish access token: %s\n"
          "wyctl: an incomplete file remains at %s; delete it\n",
          output_path, output_path);
  g_assert_cmpstr (run.err, ==, expected);
  g_assert_nonnull (run.request);
  assert_token_leftover (output_path, "access-1");
  remove_dir_recursive (dir);
}

/* #1546: refresh recreating a missing access file. The refresh file is
 * replaced first, and a replace counts as a protected write, so skip 1 lets
 * it pass unfaulted; then the access create fails and leaves its file: the
 * next refresh would read that file as present, so wyctl says to delete it
 * first. */
static void
test_refresh_access_incomplete_remains (void)
{
  g_autofree gchar *dir = g_dir_make_tmp ("wyctl-refresh-incomplete-XXXXXX",
          NULL);
  g_assert_nonnull (dir);
  g_autofree gchar *access_path = g_build_filename (dir, "access", NULL);
  g_autofree gchar *refresh_path = g_build_filename (dir, "refresh", NULL);
  g_assert_true (g_file_set_contents (refresh_path, "refresh-1", -1, NULL));
  g_assert_cmpint (g_chmod (refresh_path, 0600), ==, 0);
  const gchar *const args[] = {
    "auth", "refresh", "--tenant", "__wr_default", "--token-file",
    access_path, "--refresh-token-file", refresh_path, NULL,
  };
  g_auto (FactForgetRun) run = { 0 };
  run_auth_incomplete_case (AUTH_FAULT_LOGIN_BODY, "1", FALSE, args, &run);
  assert_tokens_absent (&run);
  assert_fact_forget_exit (&run, 1);
  g_assert_cmpstr (run.out, ==, "");
  g_autofree gchar *expected = g_strdup_printf (DC_FAULT_ARMED "wyctl: "
          "refresh token was saved; access-file creation failed and an "
          "incomplete file remains at %s; delete it, then refresh again\n",
          access_path);
  g_assert_cmpstr (run.err, ==, expected);
  g_assert_nonnull (run.request);
  assert_token_leftover (refresh_path, "new-refresh");
  assert_token_leftover (access_path, "new-access");
  remove_dir_recursive (dir);
}
#endif

/* --fault-inject-token-file and --fault-inject-token-file-skip exist only in
 * fault-injection builds, and are hidden from help there. */
static void
test_fault_inject_token_file_flag (void)
{
  g_autofree gchar *out = NULL;
  g_autofree gchar *err = NULL;
  gint wait_status = 0;
#if defined (WYL_ENABLE_FAULT_INJECTION) && !defined (G_OS_WIN32)
  static const gchar *const helps[] = { "--help", "--help-all" };
  for (gsize i = 0; i < G_N_ELEMENTS (helps); i++) {
    gchar *help_argv[] = { WYL_TEST_WYCTL_PATH, (gchar *) helps[i], NULL };
    g_clear_pointer (&out, g_free);
    g_clear_pointer (&err, g_free);
    run_child (help_argv, &out, &err, &wait_status);
    g_assert_true (wait_status_is_success (wait_status));
    g_assert_nonnull (g_strstr_len (out, -1, "--daemon-url"));
    g_assert_null (g_strstr_len (out, -1, "fault-inject"));
    g_assert_null (g_strstr_len (err, -1, "fault-inject"));
  }

  static const gchar *const rejected[] = {
    "--fault-inject-token-file=bogus",
    "--fault-inject-token-file=write,",
    "--fault-inject-token-file=",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (rejected); i++) {
    gchar *bad_argv[] = {
      WYL_TEST_WYCTL_PATH, (gchar *) rejected[i], "status", NULL,
    };
    g_clear_pointer (&out, g_free);
    g_clear_pointer (&err, g_free);
    run_child (bad_argv, &out, &err, &wait_status);
    g_assert_true (WIFEXITED (wait_status));
    g_assert_cmpint (WEXITSTATUS (wait_status), ==, 2);
    g_assert_cmpstr (out, ==, "");
    g_autofree gchar *expected = g_strdup_printf ("wyctl: invalid "
            "--fault-inject-token-file value: %s\n", rejected[i]
            + strlen ("--fault-inject-token-file="));
    g_assert_cmpstr (err, ==, expected);
  }

  static const gchar *const skip_rejected[] = {
    "", "x", "-1", "1x", "4294967296",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (skip_rejected); i++) {
    g_autofree gchar *arg = g_strconcat ("--fault-inject-token-file-skip=",
            skip_rejected[i], NULL);
    gchar *bad_argv[] = { WYL_TEST_WYCTL_PATH, arg, "status", NULL };
    g_clear_pointer (&out, g_free);
    g_clear_pointer (&err, g_free);
    run_child (bad_argv, &out, &err, &wait_status);
    g_assert_true (WIFEXITED (wait_status));
    g_assert_cmpint (WEXITSTATUS (wait_status), ==, 2);
    g_assert_cmpstr (out, ==, "");
    g_autofree gchar *expected = g_strdup_printf ("wyctl: invalid "
            "--fault-inject-token-file-skip value: %s\n", skip_rejected[i]);
    g_assert_cmpstr (err, ==, expected);
  }

  /* The skip count alone arms nothing, so it prints no ARMED warning; 0, no
   * skip, is a valid count. */
  static const gchar *const skip_accepted[] = {
    "--fault-inject-token-file-skip=1", "--fault-inject-token-file-skip=0",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (skip_accepted); i++) {
    gchar *skip_argv[] = {
      WYL_TEST_WYCTL_PATH, (gchar *) skip_accepted[i], "--version", NULL,
    };
    g_clear_pointer (&out, g_free);
    g_clear_pointer (&err, g_free);
    run_child (skip_argv, &out, &err, &wait_status);
    g_assert_true (wait_status_is_success (wait_status));
    g_assert_cmpstr (err, ==, "");
  }
#else
  gchar *absent_argv[] = {
    WYL_TEST_WYCTL_PATH, "--fault-inject-token-file=write", "status", NULL,
  };
  run_child (absent_argv, &out, &err, &wait_status);
  g_assert_true (WIFEXITED (wait_status));
  g_assert_cmpint (WEXITSTATUS (wait_status), ==, 2);
  g_assert_cmpstr (out, ==, "");
  g_assert_cmpstr (err, ==, "wyctl: Unknown option "
      "--fault-inject-token-file=write\n");

  gchar *skip_absent_argv[] = {
    WYL_TEST_WYCTL_PATH, "--fault-inject-token-file-skip=1", "status", NULL,
  };
  g_clear_pointer (&out, g_free);
  g_clear_pointer (&err, g_free);
  run_child (skip_absent_argv, &out, &err, &wait_status);
  g_assert_true (WIFEXITED (wait_status));
  g_assert_cmpint (WEXITSTATUS (wait_status), ==, 2);
  g_assert_cmpstr (out, ==, "");
  g_assert_cmpstr (err, ==, "wyctl: Unknown option "
      "--fault-inject-token-file-skip=1\n");
#endif
}

static void
test_tenant_data_credential_revoke (void)
{
  const gchar *const args[] = { "--id", DC_ID, NULL };
  g_auto (FactForgetRun) run = { 0 };
  run_data_credential_case (200, "{\"ok\":true,\"tenant\":\"acme\","
      "\"credential_id\":\"" DC_ID "\",\"state\":\"revoked\","
      "\"changed\":true}", "revoke", args, &run);
  assert_fact_forget_exit (&run, 0);
  g_assert_true (g_str_has_prefix (run.request,
      "POST /tenants/data-credentials/revoke?"));
  g_assert_cmpstr (data_credential_request_body (run.request), ==,
      "{\"credential_id\":\"" DC_ID "\"}");
  g_assert_cmpstr (run.out, ==, "tenant=acme credential_id=" DC_ID
      " state=revoked changed=true\n");
  g_assert_cmpstr (run.err, ==, "");

  g_auto (FactForgetRun) again = { 0 };
  run_data_credential_case (200, "{\"ok\":true,\"tenant\":\"acme\","
      "\"credential_id\":\"" DC_ID "\",\"state\":\"revoked\","
      "\"changed\":false}", "revoke", args, &again);
  assert_fact_forget_exit (&again, 0);
  g_assert_cmpstr (again.out, ==, "tenant=acme credential_id=" DC_ID
      " state=revoked changed=false\n");

  g_auto (FactForgetRun) lost = { 0 };
  run_data_credential_case (500, "{\"error\":\"data_credential_failed\"}",
      "revoke", args, &lost);
  assert_fact_forget_exit (&lost, 5);
  g_assert_cmpstr (lost.out, ==, "");
  g_assert_cmpstr (lost.err, ==, "wyctl: tenant data-credential revoke "
      "failed: data_credential_failed\n"
      "wyctl: the revoke outcome is unknown; repeating the same revoke is "
      "safe\n");

  g_auto (FactForgetRun) missing = { 0 };
  run_data_credential_case (404, "{\"error\":\"data_credential_not_found\"}",
      "revoke", args, &missing);
  assert_fact_forget_exit (&missing, 5);
  g_assert_cmpstr (missing.err, ==, "wyctl: tenant data-credential revoke "
      "failed: data_credential_not_found\n");

  const gchar *const bad_id[] = {
    "--id", "wsc_0ujtsYcgvSTl8PAuAdqWYSMnLOv", NULL,
  };
  g_auto (FactForgetRun) refused = { 0 };
  run_data_credential_case (200, "{}", "revoke", bad_id, &refused);
  assert_fact_forget_exit (&refused, 2);
  g_assert_null (refused.request);
  g_assert_cmpstr (refused.err, ==, "wyctl: tenant data-credential revoke "
      "refused before sending: check --tenant and --id\n");
}

static void
test_tenant_data_credential_list (void)
{
  g_auto (FactForgetRun) run = { 0 };
  run_data_credential_case (200, "{\"tenant\":\"acme\",\"credentials\":["
      "{\"credential_id\":\"" DC_ID "\",\"tenant\":\"acme\","
      "\"issuer\":\"al:ice\",\"operations\":[\"query\",\"delete\"],"
      "\"graphs\":[],\"all_graphs\":true,\"generation\":7,"
      "\"state\":\"revoked\",\"created_at_us\":100,\"expires_at_us\":900,"
      "\"last_used_at_us\":150,\"revoked_at_us\":160,\"revoked_by\":\"bob\","
      "\"revoked_reason\":\"owner/transferred\",\"rotated_from\":\""
      DC_OLD_ID "\"}," DC_CREDENTIAL ("null") "]}", "list", NULL, &run);
  assert_fact_forget_exit (&run, 0);
  g_assert_true (g_str_has_prefix (run.request,
      "GET /tenants/data-credentials?"));
  g_assert_nonnull (g_strstr_len (run.request, -1, "&name=acme "));
  g_assert_cmpstr (run.out, ==, "credential_id=" DC_ID " state=revoked "
      "operations=query,delete graphs=* issuer=al%3Aice generation=7 "
      "created_at_us=100 expires_at_us=900 last_used_at_us=150 "
      "revoked_at_us=160 revoked_by=bob revoked_reason=owner%2Ftransferred "
      "rotated_from=" DC_OLD_ID "\n"
      "credential_id=" DC_ID " state=active operations=query,insert "
      "graphs=g1,g%202 issuer=alice generation=1 created_at_us=100 "
      "expires_at_us=200 last_used_at_us=- revoked_at_us=- revoked_by=- "
      "revoked_reason=- rotated_from=-\n");
  g_assert_cmpstr (run.err, ==, "");

  g_auto (FactForgetRun) denied = { 0 };
  run_data_credential_case (403, "{\"error\":\"data_credential_denied\"}",
      "list", NULL, &denied);
  assert_fact_forget_exit (&denied, 4);
  g_assert_cmpstr (denied.err, ==, "wyctl: tenant data-credential list "
      "failed: data_credential_denied\n");

  /* --tenant is never taken from the configured default. */
  static const gchar *const configured[] = {
    "tenant", "data-credential", "list", "--access-token-file", "@TOKEN@",
    GRAPH_GUARDS, NULL,
  };
  g_auto (FactForgetRun) untargeted = { 0 };
  run_fake_daemon_case (200, "{}", NULL, configured, TRUE, &untargeted);
  assert_fact_forget_exit (&untargeted, 2);
  g_assert_null (untargeted.request);
  g_assert_cmpstr (untargeted.err, ==, "wyctl: missing --tenant\n");
}

/* Each subcommand's help lists only its own options and the exit codes. */
static void
test_tenant_data_credential_help (void)
{
  static const struct
  {
    const gchar *action;
    const gchar *present;
    const gchar *absent;
  } cases[] = {
    {"issue", "--all-graphs", "--id"},
    {"rotate", "--output", "--ops"},
    {"revoke", "--id", "--output"},
    {"list", "--tenant", "--id"},
  };
  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++) {
    gchar *argv[] = {
      WYL_TEST_WYCTL_PATH, "tenant", "data-credential",
      (gchar *) cases[i].action, "--help", NULL,
    };
    g_autofree gchar *out = NULL;
    g_autofree gchar *err = NULL;
    gint status = 0;
    run_child (argv, &out, &err, &status);
    g_assert_true (WIFEXITED (status));
    g_assert_cmpint (WEXITSTATUS (status), ==, 0);
    g_assert_nonnull (g_strstr_len (out, -1, cases[i].present));
    g_assert_null (g_strstr_len (out, -1, cases[i].absent));
    g_assert_nonnull (g_strstr_len (out, -1, "Exit codes:"));
    g_assert_nonnull (g_strstr_len (out, -1, "--guard-risk"));
  }

  gchar *unknown[] = {
    WYL_TEST_WYCTL_PATH, "tenant", "data-credential", "show", NULL,
  };
  g_autofree gchar *out = NULL;
  g_autofree gchar *err = NULL;
  gint status = 0;
  run_child (unknown, &out, &err, &status);
  g_assert_true (WIFEXITED (status));
  g_assert_cmpint (WEXITSTATUS (status), ==, 2);
  g_assert_cmpstr (err, ==, "wyctl: unknown tenant data-credential command: "
      "show\n");
}

static void
test_profile_status (void)
{
  static const gchar *const args[] = {"profile", "status", NULL};
  g_auto (FactForgetRun) run = { 0 };
  run_fake_daemon_case (200, "{\"profile\":\"service\","
      "\"system_url\":\"http://127.0.0.1:8765\","
      "\"event_spool_dir\":\"/var/spool/wy relog\",\"event_queue_limit\":64}",
      NULL, args, FALSE, &run);
  assert_fact_forget_exit (&run, 0);
  g_assert_cmpstr (run.out, ==, "profile=service "
      "system_url=http://127.0.0.1:8765 "
      "event_spool_dir=/var/spool/wy%20relog event_queue_limit=64\n");
  g_assert_cmpstr (run.err, ==, "");
  g_assert_true (g_str_has_prefix (run.request, "GET /profile/status "));
  g_assert_null (g_strstr_len (run.request, -1, "Authorization"));

  g_auto (FactForgetRun) plain = { 0 };
  run_fake_daemon_case (200, "{\"profile\":\"system\",\"system_url\":null,"
      "\"event_spool_dir\":null,\"event_queue_limit\":0}", NULL, args, FALSE,
      &plain);
  assert_fact_forget_exit (&plain, 0);
  g_assert_cmpstr (plain.out, ==, "profile=system system_url=none "
      "event_spool_dir=none event_queue_limit=0\n");

  g_auto (FactForgetRun) failed = { 0 };
  run_fake_daemon_case (503, "{\"error\":\"not_ready\"}", NULL, args, FALSE,
      &failed);
  assert_fact_forget_exit (&failed, 1);
  g_assert_cmpstr (failed.out, ==, "");
  g_assert_cmpstr (failed.err, ==,
      "wyctl: profile status failed: not_ready\n");

  static const gchar *const invalid_bodies[] = {
    "{}",
    "{\"profile\":\"system\",\"system_url\":null,\"event_spool_dir\":null}",
    "{\"profile\":\"system\",\"system_url\":null,\"event_spool_dir\":null,"
    "\"event_queue_limit\":0,\"extra\":1}",
    "{\"profile\":\"system\",\"system_url\":null,\"event_spool_dir\":null,"
    "\"event_queue_limit\":4294967296}",
    /* A repeated key is refused rather than resolved either way (#1274). */
    "{\"profile\":\"system\",\"profile\":\"service\",\"system_url\":null,"
    "\"event_spool_dir\":null,\"event_queue_limit\":0}",
    "{\"profile\":\"system\",\"system_url\":null,\"system_url\":null,"
    "\"event_spool_dir\":null,\"event_queue_limit\":0}",
    "{\"profile\":\"system\",\"system_url\":null,\"event_spool_dir\":null,"
    "\"event_spool_dir\":null,\"event_queue_limit\":0}",
    "{\"profile\":\"system\",\"system_url\":null,\"event_spool_dir\":null,"
    "\"event_queue_limit\":0,\"event_queue_limit\":0}",
    /* profile is printed as a key=value token, so it must be one. */
    "{\"profile\":null,\"system_url\":null,\"event_spool_dir\":null,"
    "\"event_queue_limit\":0}",
    "{\"profile\":\"\",\"system_url\":null,\"event_spool_dir\":null,"
    "\"event_queue_limit\":0}",
    "{\"profile\":\"sys tem\",\"system_url\":null,\"event_spool_dir\":null,"
    "\"event_queue_limit\":0}",
    "{\"profile\":\"system\",\"system_url\":null,\"event_spool_dir\":null,"
    "\"event_queue_limit\":\"64\"}",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (invalid_bodies); i++) {
    g_auto (FactForgetRun) invalid = { 0 };
    run_fake_daemon_case (200, invalid_bodies[i], NULL, args, FALSE,
        &invalid);
    assert_fact_forget_exit (&invalid, 3);
    g_assert_cmpstr (invalid.out, ==, "");
    g_assert_cmpstr (invalid.err, ==,
        "wyctl: profile status failed: invalid daemon response\n");
  }
}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/wyctl/fact/physical-recompute", test_fact_physical_recompute);
  g_test_add_func ("/wyctl/login-remote-error", test_login_reports_remote_error);
#ifndef G_OS_WIN32
  g_test_add_func ("/wyctl/login-parent-symlink", test_login_parent_symlink);
#endif
  g_test_add_data_func ("/wyctl/login-existing-access-preflight",
      GINT_TO_POINTER (1), test_login_existing_output_prevents_request);
  g_test_add_data_func ("/wyctl/login-existing-refresh-preflight",
      GINT_TO_POINTER (0), test_login_existing_output_prevents_request);
  g_test_add_data_func ("/wyctl/login-raced-access-collision",
      GINT_TO_POINTER (1), test_login_raced_output_reports_collision);
  g_test_add_data_func ("/wyctl/login-raced-refresh-collision",
      GINT_TO_POINTER (0), test_login_raced_output_reports_collision);

  static const gchar *settings_cases[] = {
    "missing", "missing-key", "wrong-type", "uint-missing", "uint-wrong",
    "disabled", "explicit", "empty", "version", "help", "auth-timeout",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (settings_cases); i++) {
    g_autofree gchar *path = g_strdup_printf ("/wyctl/settings-diagnostic/%s",
            settings_cases[i]);
    g_test_add_data_func (path, settings_cases[i], test_settings_diagnostic);
  }

  static const gchar *proxy_cases[] = {
    "status", "policy", "mfa", "automatic", "dummy", "version",
    "invalid-token", "partial", "normal", "fact-status", "fact-verify",
    "graph-list", "graph-seal", "tenant-list",
  };
  for (gsize i = 0; i < G_N_ELEMENTS (proxy_cases); i++) {
    g_autofree gchar *path = g_strdup_printf ("/wyctl/proxy-schema/%s",
            proxy_cases[i]);
    g_test_add_data_func (path, proxy_cases[i], test_proxy_schema_environment);
  }

  g_test_add_func ("/wyctl/version", test_version);
  g_test_add_func ("/wyctl/top-level-help", test_top_level_help);
  g_test_add_func ("/wyctl/status-connection-failure",
      test_status_connection_failure);
  g_test_add_func ("/wyctl/status-rejects-invalid-timeout",
      test_status_rejects_invalid_timeout);
  g_test_add_func ("/wyctl/status-accepts-hour-timeout",
      test_status_accepts_hour_timeout);
  g_test_add_func ("/wyctl/long-request/status",
      test_status_outlasts_soup_io_timeout);
  g_test_add_func ("/wyctl/long-request/auth-logout",
      test_auth_logout_outlasts_soup_io_timeout);
  g_test_add_func ("/wyctl/status-times-out", test_status_times_out);
  g_test_add_func ("/wyctl/status-readiness", test_status_readiness);
  g_test_add_func ("/wyctl/status-requires-daemon-url",
      test_status_requires_daemon_url);
  g_test_add_func ("/wyctl/status-rejects-invalid-daemon-url",
      test_status_rejects_invalid_daemon_url);
  g_test_add_func ("/wyctl/status-help-command-first",
      test_status_help_command_first);
  g_test_add_func ("/wyctl/policy-help", test_policy_help);
  g_test_add_func ("/wyctl/policy-validation", test_policy_validation);
  g_test_add_func ("/wyctl/policy-check", test_policy_check);
  g_test_add_func ("/wyctl/policy-decision-sends-guard",
      test_policy_decision_sends_guard);
  g_test_add_func ("/wyctl/policy-decision-without-guard-sends-none",
      test_policy_decision_without_guard_sends_none);
  g_test_add_func ("/wyctl/policy-explain-catalogue-names-guard",
      test_policy_explain_catalogue_names_guard);
  g_test_add_func ("/wyctl/policy-decision-guard-requires-all-three",
      test_policy_decision_guard_requires_all_three);
  g_test_add_func ("/wyctl/policy-check-connection-failure",
      test_policy_check_connection_failure);
  g_test_add_func ("/wyctl/policy-permission-help",
      test_policy_permission_help);
  g_test_add_func ("/wyctl/policy-permission-validation",
      test_policy_permission_validation);
  g_test_add_func ("/wyctl/policy-permission-grant-success",
      test_policy_permission_grant_success);
  g_test_add_func ("/wyctl/policy-permission-revoke-success",
      test_policy_permission_revoke_success);
  g_test_add_func ("/wyctl/policy-permission-grant-status-errors",
      test_policy_permission_grant_status_errors);
  g_test_add_func ("/wyctl/policy-permission-revoke-status-errors",
      test_policy_permission_revoke_status_errors);
  g_test_add_func ("/wyctl/policy-permission-transition-success",
      test_policy_permission_transition_success);
  g_test_add_func ("/wyctl/policy-permission-transition-status-errors",
      test_policy_permission_transition_status_errors);
  g_test_add_func ("/wyctl/policy-permission-transition-help",
      test_policy_permission_transition_help);
  g_test_add_func ("/wyctl/policy-permission-transition-validation",
      test_policy_permission_transition_validation);
  g_test_add_func ("/wyctl/policy-role-help", test_policy_role_help);
  g_test_add_func ("/wyctl/policy-role-validation",
      test_policy_role_validation);
  g_test_add_func ("/wyctl/policy-role-grant-success",
      test_policy_role_grant_success);
  g_test_add_func ("/wyctl/policy-role-revoke-success",
      test_policy_role_revoke_success);
  g_test_add_func ("/wyctl/policy-role-grant-status-errors",
      test_policy_role_grant_status_errors);
  g_test_add_func ("/wyctl/policy-role-revoke-status-errors",
      test_policy_role_revoke_status_errors);
  g_test_add_func ("/wyctl/policy-mutation-timeouts",
      test_policy_mutation_timeouts);
  g_test_add_func ("/wyctl/audit-help", test_audit_help);
  g_test_add_func ("/wyctl/audit-validation", test_audit_validation);
  g_test_add_func ("/wyctl/audit-query", test_audit_query);
  g_test_add_func ("/wyctl/status-gsettings-supplies-daemon-url",
      test_status_gsettings_supplies_daemon_url);
  g_test_add_func ("/wyctl/status-cli-overrides-gsettings",
      test_status_cli_overrides_gsettings);
  g_test_add_func ("/wyctl/status-kill-switch-disables-gsettings",
      test_status_kill_switch_disables_gsettings);
  g_test_add_func ("/wyctl/policy-check-gsettings-supplies-daemon-url",
      test_policy_check_gsettings_supplies_daemon_url);
  g_test_add_func ("/wyctl/audit-query-gsettings-supplies-daemon-url",
      test_audit_query_gsettings_supplies_daemon_url);
  g_test_add_func ("/wyctl/fact-put-gsettings-supplies-daemon-url",
      test_fact_put_gsettings_supplies_daemon_url);
  g_test_add_func ("/wyctl/fact-forget-success", test_fact_forget_success);
  g_test_add_func ("/wyctl/fact-restore-status-live-promoted",
      test_fact_restore_status_live_promoted);
  g_test_add_func ("/wyctl/fact-restore-status-tenant-receipt",
      test_fact_restore_status_tenant_receipt);
  g_test_add_func ("/wyctl/fact-restore-status-graph-committed",
      test_fact_restore_status_graph_committed);
  g_test_add_func ("/wyctl/fact-restore-status-forced",
      test_fact_restore_status_forced);
  g_test_add_func ("/wyctl/fact-restore-force-clear-forced",
      test_fact_restore_force_clear_forced);
  g_test_add_func ("/wyctl/fact-restore-force-clear-proved",
      test_fact_restore_force_clear_proved);
  g_test_add_func ("/wyctl/fact-restore-force-clear-usage",
      test_fact_restore_force_clear_usage);
  g_test_add_func ("/wyctl/fact-restore-force-clear-refused",
      test_fact_restore_force_clear_refused);
  g_test_add_func ("/wyctl/fact-restore-resume-forced",
      test_fact_restore_resume_forced);
  g_test_add_func ("/wyctl/fact-restore-status-graph-header-ignored",
      test_fact_restore_status_graph_header_ignored);
  g_test_add_func ("/wyctl/fact-forget-audit-failed",
      test_fact_forget_audit_failed);
  g_test_add_func ("/wyctl/fact-forget-audit-failed-bare",
      test_fact_forget_audit_failed_bare);
  g_test_add_func ("/wyctl/mfa-enroll-start-times-out",
      test_mfa_enroll_start_times_out);
  g_test_add_func ("/wyctl/mfa-enroll-confirm-times-out",
      test_mfa_enroll_confirm_times_out);
  g_test_add_func ("/wyctl/mfa-enroll-confirm-refused-has-no-hint",
      test_mfa_enroll_confirm_refused_has_no_hint);
  g_test_add_func ("/wyctl/fact-unsafe-error-code-not-printed",
      test_fact_unsafe_error_code_not_printed);
  g_test_add_func ("/wyctl/fact-forget-status-errors",
      test_fact_forget_status_errors);
  g_test_add_func ("/wyctl/fact-forget-times-out",
      test_fact_forget_times_out);
  g_test_add_func ("/wyctl/fact-mutation-times-out",
      test_fact_mutation_times_out);
  g_test_add_func ("/wyctl/fact-update-posts-update-route",
      test_fact_update_posts_update_route);
  g_test_add_func ("/wyctl/fact-update-graph-posts-graph-route",
      test_fact_update_graph_posts_graph_route);
  g_test_add_func ("/wyctl/fact-put-needs-relation",
      test_fact_put_needs_relation);
  g_test_add_func ("/wyctl/graph-schema-quota-unknown-outcome",
      test_graph_schema_quota_unknown_outcome);
  g_test_add_func ("/wyctl/service-change-unknown-outcome",
      test_service_change_unknown_outcome);
  g_test_add_func ("/wyctl/service-change-invalid-request-id",
      test_service_change_invalid_request_id);
  g_test_add_func ("/wyctl/service-credential-reconcile",
      test_service_credential_reconcile);
  g_test_add_func ("/wyctl/auth-logout-times-out",
      test_auth_logout_times_out);
  g_test_add_func ("/wyctl/auth-logout-refused-token-names-refresh",
      test_auth_logout_refused_token_names_refresh);
  g_test_add_func ("/wyctl/auth-logout-server-error-is-unknown",
      test_auth_logout_server_error_is_unknown);
  g_test_add_func ("/wyctl/auth-logout-settled-refusal-has-no-hint",
      test_auth_logout_settled_refusal_has_no_hint);
  g_test_add_func ("/wyctl/auth-logout-rejects-invalid-timeout",
      test_auth_logout_rejects_invalid_timeout);
  g_test_add_func ("/wyctl/fact-forget-unknown-outcome",
      test_fact_forget_unknown_outcome);
  g_test_add_func ("/wyctl/fact-forget-unreadable-success",
      test_fact_forget_unreadable_success);
  g_test_add_func ("/wyctl/fact-forget-refusals", test_fact_forget_refusals);
  g_test_add_func ("/wyctl/fact-status-anonymous", test_fact_status_anonymous);
  g_test_add_func ("/wyctl/fact-status-tenant", test_fact_status_tenant);
  g_test_add_func ("/wyctl/fact-status-fills-from-settings",
      test_fact_status_fills_from_settings);
  g_test_add_func ("/wyctl/fact-status-refusals", test_fact_status_refusals);
  g_test_add_func ("/wyctl/fact-verify", test_fact_verify);
  g_test_add_func ("/wyctl/graph-list", test_graph_list);
  g_test_add_func ("/wyctl/fact-schema-status", test_fact_schema_status);
  g_test_add_func ("/wyctl/fact-schema-register-outcomes",
      test_fact_schema_register_outcomes);
  g_test_add_func ("/wyctl/fact-rule-pack-register",
      test_fact_rule_pack_register);
  g_test_add_func ("/wyctl/graph-seal", test_graph_seal);
  g_test_add_func ("/wyctl/graph-seal-refusals", test_graph_seal_refusals);
  g_test_add_func ("/wyctl/graph-reconcile", test_graph_reconcile);
  g_test_add_func ("/wyctl/graph-reconcile-usage",
      test_graph_reconcile_usage);
  g_test_add_func ("/wyctl/graph-reconcile-refused",
      test_graph_reconcile_refused);
  g_test_add_func ("/wyctl/graph-reconcile-pending",
      test_graph_reconcile_pending);
  g_test_add_func ("/wyctl/graph-reconcile-not-found",
      test_graph_reconcile_not_found);
  g_test_add_func ("/wyctl/tenant-list-and-create",
      test_tenant_list_and_create);
  g_test_add_func ("/wyctl/tenant-seal", test_tenant_seal);
  g_test_add_func ("/wyctl/tenant-refusals", test_tenant_refusals);
  g_test_add_func ("/wyctl/tenant-data-credential-issue",
      test_tenant_data_credential_issue);
  g_test_add_func ("/wyctl/tenant-data-credential-issue-refusals",
      test_tenant_data_credential_issue_refusals);
  g_test_add_func ("/wyctl/tenant-data-credential-issue-outcomes",
      test_tenant_data_credential_issue_outcomes);
  g_test_add_func ("/wyctl/tenant-data-credential-rotate",
      test_tenant_data_credential_rotate);
  g_test_add_func ("/wyctl/tenant-data-credential-revoke",
      test_tenant_data_credential_revoke);
  g_test_add_func ("/wyctl/tenant-data-credential-list",
      test_tenant_data_credential_list);
  g_test_add_func ("/wyctl/tenant-data-credential-help",
      test_tenant_data_credential_help);
#if defined (WYL_ENABLE_FAULT_INJECTION) && !defined (G_OS_WIN32)
  g_test_add_func ("/wyctl/tenant-data-credential-write-faults",
      test_tenant_data_credential_write_faults);
  g_test_add_func ("/wyctl/tenant-data-credential-repeated-fault-flags",
      test_tenant_data_credential_repeated_fault_flags);
  g_test_add_func ("/wyctl/login-publication-incomplete-remains",
      test_login_publication_incomplete_remains);
  g_test_add_func ("/wyctl/login-publication-skip-aims-access",
      test_login_publication_skip_aims_access);
  g_test_add_func ("/wyctl/refresh-file-replace-incomplete-remains",
      test_refresh_file_replace_incomplete_remains);
  g_test_add_func ("/wyctl/refresh-access-replace-incomplete-remains",
      test_refresh_access_replace_incomplete_remains);
  g_test_add_func ("/wyctl/service-token-output-incomplete-remains",
      test_service_token_output_incomplete_remains);
  g_test_add_func ("/wyctl/refresh-access-incomplete-remains",
      test_refresh_access_incomplete_remains);
#endif
  g_test_add_func ("/wyctl/fault-inject-token-file-flag",
      test_fault_inject_token_file_flag);
  g_test_add_func ("/wyctl/profile-status", test_profile_status);
  g_test_add_func ("/wyctl/fact-forget-ignores-configured-target",
      test_fact_forget_ignores_configured_target);
  g_test_add_func ("/wyctl/fact-repair-success", test_fact_repair_success);
  g_test_add_func ("/wyctl/fact-repair-audit-failed",
      test_fact_repair_audit_failed);
  g_test_add_func ("/wyctl/fact-repair-audit-failed-bare",
      test_fact_repair_audit_failed_bare);
  g_test_add_func ("/wyctl/fact-repair-status-errors",
      test_fact_repair_status_errors);
  g_test_add_func ("/wyctl/fact-repair-refusals", test_fact_repair_refusals);
  g_test_add_func ("/wyctl/datalog-query-gsettings-supplies-daemon-url",
      test_datalog_query_gsettings_supplies_daemon_url);
  g_test_add_func (
    "/wyctl/policy-check-gsettings-daemon-url-is-the-transport-target",
    test_policy_check_gsettings_daemon_url_is_the_transport_target);
  g_test_add_func ("/wyctl/policy-check-safety-reject-prevents-http",
      test_policy_check_safety_reject_prevents_http);
  g_test_add_func ("/wyctl/audit-query-safety-reject-prevents-http",
      test_audit_query_safety_reject_prevents_http);
  g_test_add_func ("/wyctl/service-token-preflight-and-malformed-input",
      test_service_token_preflight_and_malformed_input);
  g_test_add_func ("/wyctl/service-token-help", test_service_token_help);
  g_test_add_func ("/wyctl/service-token-reports-remote-error",
      test_service_token_reports_remote_error);

  return wyl_test_normalize_exit_status (g_test_run ());
}
