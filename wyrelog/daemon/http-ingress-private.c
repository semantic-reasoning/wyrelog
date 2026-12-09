/* SPDX-License-Identifier: GPL-3.0-or-later */
#if defined(__unix__) || defined(__APPLE__)
#define _POSIX_C_SOURCE 200809L
#endif
#include "daemon/http-ingress-private.h"
#include "wyl-log-private.h"

typedef struct
{
  WylRemoteHumanMode mode;
  GSocketAddress *address;
  gchar *socket_path;
  GSocketAddress *data_address;
  gboolean data_plaintext;
  gboolean data_mtls;
  gchar *data_socket_path;
  GHashTable *data_proxy_addresses;
  GTlsCertificate *proxy_identity;
} WylRemoteHumanIngress;

static void
remote_human_ingress_free (gpointer data)
{
  WylRemoteHumanIngress *ingress = data;
  g_clear_object (&ingress->address);
  g_clear_object (&ingress->data_address);
  g_clear_object (&ingress->proxy_identity);
  g_clear_pointer (&ingress->data_proxy_addresses, g_hash_table_unref);
  g_free (ingress->socket_path);
  g_free (ingress->data_socket_path);
  g_free (ingress);
}

#ifdef G_OS_UNIX
#include <errno.h>
#include <glib/gstdio.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct
{
  gchar *path;
  dev_t device;
  ino_t inode;
} WylProxySocket;

static void
proxy_socket_free (gpointer data)
{
  WylProxySocket *socket = data;
  struct stat st;
  if (g_lstat (socket->path, &st) == 0 && S_ISSOCK (st.st_mode)
      && st.st_dev == socket->device && st.st_ino == socket->inode)
    g_unlink (socket->path);
  g_free (socket->path);
  g_free (socket);
}

static gboolean
proxy_socket_ancestors_are_safe (const gchar *directory)
{
  g_autofree gchar *path = g_path_get_dirname (directory);
  for (;;) {
    struct stat st;
    if (g_lstat (path, &st) != 0 || !S_ISDIR (st.st_mode)
        || (st.st_uid != 0 && st.st_uid != geteuid ())
        || ((st.st_mode & 0022) != 0
        && !(st.st_uid == 0 && (st.st_mode & 01000) != 0)))
      return FALSE;
    if (g_str_equal (path, "/"))
      return TRUE;
    gchar *parent = g_path_get_dirname (path);
    g_free (path);
    path = parent;
  }
}

static gboolean
listen_proxy_socket (SoupServer *server, const gchar *path, const gchar *key,
    GError **error)
{
  g_autofree gchar *directory = g_path_get_dirname (path);
  struct stat parent;
  if (g_lstat (directory, &parent) != 0 || !S_ISDIR (parent.st_mode)
      || parent.st_uid != geteuid () || (parent.st_mode & 0027) != 0
      || !proxy_socket_ancestors_are_safe (directory)) {
    g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
        "proxy socket directory must be owned by the daemon and accessible "
        "only to the daemon and its proxy group (mode 0700 or 0750), "
        "under trusted directories");
    return FALSE;
  }

  g_autoptr (GSocketAddress) address = g_unix_socket_address_new (path);
  g_autoptr (GSocket) socket = g_socket_new (G_SOCKET_FAMILY_UNIX,
          G_SOCKET_TYPE_STREAM, G_SOCKET_PROTOCOL_DEFAULT, error);
  if (socket == NULL || !g_socket_bind (socket, address, FALSE, error))
    return FALSE;

  struct stat st;
  if (g_lstat (path, &st) != 0 || !S_ISSOCK (st.st_mode)
      || st.st_uid != geteuid ()) {
    g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_FAILED,
        "could not verify the bound proxy socket");
    return FALSE;
  }
  WylProxySocket *bound = g_new0 (WylProxySocket, 1);
  bound->path = g_strdup (path);
  bound->device = st.st_dev;
  bound->inode = st.st_ino;
  g_object_set_data_full (G_OBJECT (server), key, bound, proxy_socket_free);

  if ((st.st_gid != parent.st_gid && chown (path, -1, parent.st_gid) != 0)
      || g_chmod (path, 0660) != 0) {
    int saved = errno;
    g_set_error (error, G_FILE_ERROR, g_file_error_from_errno (saved),
        "could not set proxy socket permissions: %s", g_strerror (saved));
    return FALSE;
  }
  return g_socket_listen (socket, error)
         && soup_server_listen_socket (server, socket, 0, error);
}
#endif

gboolean
wyl_daemon_http_listen_remote (SoupServer *server,
    const WylDaemonOptions *opts, GError **error)
{
  if (opts->remote_human_mode_resolved == WYL_REMOTE_HUMAN_DISABLED
      && !opts->remote_data_plaintext)
    return TRUE;

  gboolean mutual_tls = opts->remote_human_mode_resolved == WYL_REMOTE_HUMAN_PROXY_MTLS
      || opts->remote_data_client_ca != NULL;
  if (mutual_tls) {
#if SOUP_CHECK_VERSION(3, 2, 0)
    soup_server_set_tls_database (server, opts->remote_human_tls_database);
    soup_server_set_tls_auth_mode (server, G_TLS_AUTHENTICATION_REQUIRED);
#else
    g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
        "remote mutual TLS requires libsoup 3.2 or later");
    return FALSE;
#endif
  }
  gboolean listening = FALSE;
  switch (opts->remote_human_mode_resolved) {
    case WYL_REMOTE_HUMAN_PROXY_UNIX:
#ifdef G_OS_UNIX
      listening = (opts->remote_human_listen == NULL
          || listen_proxy_socket (server, opts->remote_human_listen,
          "wyl-remote-human-proxy-socket", error))
          && (opts->remote_data_listen == NULL || opts->remote_data_plaintext
          || listen_proxy_socket (server, opts->remote_data_listen,
          "wyl-remote-data-proxy-socket", error));
#else
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
          "proxy-unix requires Unix-domain socket support");
#endif
      break;
    case WYL_REMOTE_HUMAN_PROXY_MTLS:
    case WYL_REMOTE_HUMAN_TLS:
      soup_server_set_tls_certificate (server, opts->remote_human_tls);
      listening = (opts->remote_human_address == NULL
          || soup_server_listen (server, opts->remote_human_address,
          SOUP_SERVER_LISTEN_HTTPS, error))
          && (opts->remote_data_address == NULL || opts->remote_data_plaintext
          || soup_server_listen (server, opts->remote_data_address,
          SOUP_SERVER_LISTEN_HTTPS, error));
      break;
    case WYL_REMOTE_HUMAN_DEV_HTTP:
      if (opts->production_mode) {
        g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
            "remote human dev-http is incompatible with production");
        return FALSE;
      }
      listening = soup_server_listen (server, opts->remote_human_address, 0, error);
      break;
    case WYL_REMOTE_HUMAN_DISABLED:
      listening = TRUE;
      break;
  }
  if (!listening)
    return FALSE;
  if (opts->remote_data_plaintext) {
    if (!soup_server_listen (server, opts->remote_data_address, 0, error))
      return FALSE;
    WYL_LOG_WARN (WYL_LOG_SECTION_BOOT,
        "remote data listener on %s uses plaintext HTTP and expects a TLS-terminating proxy",
        opts->remote_data_listen);
  }
  WylRemoteHumanIngress *ingress = g_new0 (WylRemoteHumanIngress, 1);
  ingress->mode = opts->remote_human_mode_resolved;
  ingress->address = opts->remote_human_address != NULL
      ? g_object_ref (opts->remote_human_address) : NULL;
  ingress->socket_path = g_strdup (opts->remote_human_listen);
  ingress->data_address = opts->remote_data_address != NULL
      ? g_object_ref (opts->remote_data_address) : NULL;
  ingress->data_plaintext = opts->remote_data_plaintext;
  ingress->data_mtls = opts->remote_data_client_ca != NULL;
  if (opts->remote_data_proxy_addresses != NULL)
    ingress->data_proxy_addresses = g_hash_table_ref (opts->remote_data_proxy_addresses);
  if (!ingress->data_plaintext)
    ingress->data_socket_path = g_strdup (opts->remote_data_listen);
  ingress->proxy_identity = opts->remote_human_proxy_identity != NULL
      ? g_object_ref (opts->remote_human_proxy_identity) : NULL;
  g_object_set_data_full (G_OBJECT (server), "wyl-remote-human-ingress",
      ingress, remote_human_ingress_free);
  return TRUE;
}

static gboolean
matches_remote_address (GSocketAddress *local, GSocketAddress *configured)
{
  if (!G_IS_INET_SOCKET_ADDRESS (local) || !G_IS_INET_SOCKET_ADDRESS (configured))
    return FALSE;
  GInetSocketAddress *local_inet = G_INET_SOCKET_ADDRESS (local);
  GInetSocketAddress *bind_inet = G_INET_SOCKET_ADDRESS (configured);
  return g_inet_socket_address_get_port (local_inet)
         == g_inet_socket_address_get_port (bind_inet)
         && g_inet_address_equal (g_inet_socket_address_get_address (local_inet),
             g_inet_socket_address_get_address (bind_inet));
}

#if SOUP_CHECK_VERSION(3, 2, 0)
typedef struct
{
  const guint8 *data;
  gsize length;
} DerValue;

static gboolean
der_take (DerValue *input, guint8 tag, DerValue *value)
{
  if (input->length < 2 || input->data[0] != tag)
    return FALSE;

  const guint8 *data = input->data;
  gsize header = 2;
  gsize length = data[1];
  if (length >= 128) {
    gsize octets = length & 0x7f;
    if (octets == 0 || octets > sizeof length || octets > input->length - header
        || data[header] == 0)
      return FALSE;

    length = 0;
    for (gsize i = 0; i < octets; i++)
      length = (length << 8) | data[header++];
    if (length < 128)
      return FALSE;
  }
  if (length > input->length - header)
    return FALSE;

  if (value != NULL)
    *value = (DerValue) { data + header, length };
  input->data += header + length;
  input->length -= header + length;
  return TRUE;
}

static gboolean
der_take_optional (DerValue *input, guint8 tag)
{
  return input->length == 0 || input->data[0] != tag || der_take (input, tag, NULL);
}

static gboolean
der_take_oid (DerValue *input, DerValue *oid)
{
  if (!der_take (input, 0x06, oid) || oid->length == 0)
    return FALSE;

  gboolean component_start = TRUE;
  for (gsize i = 0; i < oid->length; i++) {
    if (component_start && oid->data[i] == 0x80)
      return FALSE;
    component_start = (oid->data[i] & 0x80) == 0;
  }
  return component_start;
}

static gboolean
extended_key_usage_allows_client_auth (DerValue encoded)
{
  /* id-kp-clientAuth, 1.3.6.1.5.5.7.3.2 */
  static const guint8 client_auth_oid[] = { 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02 };
  DerValue purposes;
  if (!der_take (&encoded, 0x30, &purposes) || encoded.length != 0)
    return FALSE;

  gboolean allows_client_auth = FALSE;
  while (purposes.length != 0) {
    DerValue oid;
    if (!der_take_oid (&purposes, &oid))
      return FALSE;
    if (oid.length == sizeof client_auth_oid
        && memcmp (oid.data, client_auth_oid, sizeof client_auth_oid) == 0)
      allows_client_auth = TRUE;
  }
  return allows_client_auth;
}

/* GIO verifies the trust chain. Some glib-networking versions do not
 * enforce extended key usage when authenticating a client. Check the
 * leaf certificate's EKU extension independently of the TLS backend. */
static gboolean
data_certificate_allows_client_auth (GTlsCertificate *peer)
{
  /* serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo */
  static const guint8 tbs_tags[] = { 0x02, 0x30, 0x30, 0x30, 0x30, 0x30 };
  /* id-ce-extKeyUsage, 2.5.29.37 */
  static const guint8 extended_key_usage_oid[] = { 0x55, 0x1d, 0x25 };
  g_autoptr (GByteArray) der = NULL;
  g_object_get (peer, "certificate", &der, NULL);
  if (der == NULL)
    return FALSE;

  DerValue input = { der->data, der->len };
  DerValue certificate, tbs;
  if (!der_take (&input, 0x30, &certificate) || input.length != 0
      || !der_take (&certificate, 0x30, &tbs)
      || !der_take_optional (&tbs, 0xa0))
    return FALSE;
  for (gsize i = 0; i < G_N_ELEMENTS (tbs_tags); i++)
    if (!der_take (&tbs, tbs_tags[i], NULL))
      return FALSE;
  if (!der_take_optional (&tbs, 0x81) || !der_take_optional (&tbs, 0x82))
    return FALSE;
  if (tbs.length == 0)
    return TRUE;

  DerValue wrapper, extensions;
  if (!der_take (&tbs, 0xa3, &wrapper) || tbs.length != 0
      || !der_take (&wrapper, 0x30, &extensions) || wrapper.length != 0)
    return FALSE;

  gboolean saw_extended_key_usage = FALSE;
  while (extensions.length != 0) {
    DerValue extension, oid, value;
    if (!der_take (&extensions, 0x30, &extension) || !der_take_oid (&extension, &oid)
        || !der_take_optional (&extension, 0x01)
        || !der_take (&extension, 0x04, &value) || extension.length != 0)
      return FALSE;
    if (oid.length == sizeof extended_key_usage_oid
        && memcmp (oid.data, extended_key_usage_oid, sizeof extended_key_usage_oid) == 0) {
      if (saw_extended_key_usage || !extended_key_usage_allows_client_auth (value))
        return FALSE;
      saw_extended_key_usage = TRUE;
    }
  }
  return TRUE;
}

static gboolean
data_accept_certificate (SoupServerMessage *msg, GTlsCertificate *peer,
    GTlsCertificateFlags errors, gpointer unused)
{
  (void) msg;
  (void) unused;
  return peer != NULL && errors == 0 && data_certificate_allows_client_auth (peer);
}

static gboolean
proxy_accept_certificate (SoupServerMessage *msg, GTlsCertificate *peer,
    GTlsCertificateFlags errors, GTlsCertificate *identity)
{
  (void) msg;
  /* GIO prompts the server to accept client certificates even with a clean
   * chain. Require validation by the configured CA and the expected leaf. */
  return errors == 0 && g_tls_certificate_is_same (peer, identity);
}
#endif

void
wyl_daemon_http_prepare_remote_human_handshake (SoupServer *server,
    SoupServerMessage *msg)
{
#if SOUP_CHECK_VERSION(3, 2, 0)
  const WylRemoteHumanIngress *ingress =
      g_object_get_data (G_OBJECT (server), "wyl-remote-human-ingress");
  if (ingress != NULL && ingress->mode == WYL_REMOTE_HUMAN_PROXY_MTLS)
    g_signal_connect_object (msg, "accept-certificate",
        G_CALLBACK (proxy_accept_certificate), ingress->proxy_identity, 0);
  else if (ingress != NULL && ingress->data_mtls)
    g_signal_connect (msg, "accept-certificate", G_CALLBACK (data_accept_certificate), NULL);
#else
  (void) server;
  (void) msg;
#endif
}

WylRemoteIngress
wyl_daemon_http_remote_transport (SoupServer *server,
    SoupServerMessage *msg)
{
  const WylRemoteHumanIngress *ingress =
      g_object_get_data (G_OBJECT (server), "wyl-remote-human-ingress");
  if (ingress == NULL)
    return WYL_REMOTE_INGRESS_NONE;

  GSocketAddress *local = soup_server_message_get_local_address (msg);
  if (ingress->data_plaintext && matches_remote_address (local, ingress->data_address))
    return WYL_REMOTE_INGRESS_DATA;

  WylRemoteIngress kind = WYL_REMOTE_INGRESS_NONE;
  if (ingress->mode == WYL_REMOTE_HUMAN_PROXY_UNIX) {
#ifdef G_OS_UNIX
    if (G_IS_UNIX_SOCKET_ADDRESS (local)) {
      const gchar *path = g_unix_socket_address_get_path (G_UNIX_SOCKET_ADDRESS (local));
      if (g_strcmp0 (path, ingress->data_socket_path) == 0)
        kind = WYL_REMOTE_INGRESS_DATA;
      else if (g_strcmp0 (path, ingress->socket_path) == 0)
        kind = WYL_REMOTE_INGRESS_HUMAN;
    }
#else
    return WYL_REMOTE_INGRESS_NONE;
#endif
  } else {
    if (matches_remote_address (local, ingress->data_address))
      kind = WYL_REMOTE_INGRESS_DATA;
    else if (matches_remote_address (local, ingress->address))
      kind = WYL_REMOTE_INGRESS_HUMAN;
    if (!ingress->data_mtls && (ingress->mode == WYL_REMOTE_HUMAN_DEV_HTTP
        || ingress->mode == WYL_REMOTE_HUMAN_TLS))
      return kind;
    if (kind == WYL_REMOTE_INGRESS_NONE)
      return WYL_REMOTE_INGRESS_NONE;
#if SOUP_CHECK_VERSION(3, 2, 0)
    GTlsCertificate *peer = soup_server_message_get_tls_peer_certificate (msg);
    if (peer == NULL || soup_server_message_get_tls_peer_certificate_errors (msg) != 0)
      return WYL_REMOTE_INGRESS_NONE;
    if (ingress->data_mtls)
      return data_certificate_allows_client_auth (peer) ? kind : WYL_REMOTE_INGRESS_NONE;
    if (ingress->mode != WYL_REMOTE_HUMAN_PROXY_MTLS
        || !g_tls_certificate_is_same (peer, ingress->proxy_identity))
      return WYL_REMOTE_INGRESS_NONE;
#else
    return WYL_REMOTE_INGRESS_NONE;
#endif
  }

  /* get_list joins duplicate headers, so only one exact assertion can pass. */
  SoupMessageHeaders *headers = soup_server_message_get_request_headers (msg);
  return g_strcmp0 (soup_message_headers_get_list (headers,
             "X-Forwarded-Proto"), "https") == 0 ? kind : WYL_REMOTE_INGRESS_NONE;
}

void
wyl_daemon_http_capture_remote_data_source (SoupServer *server, SoupServerMessage *msg)
{
  const WylRemoteHumanIngress *ingress =
      g_object_get_data (G_OBJECT (server), "wyl-remote-human-ingress");
  GSocketAddress *peer_address = soup_server_message_get_remote_address (msg);
  g_autofree gchar *peer = G_IS_INET_SOCKET_ADDRESS (peer_address)
      ? wyl_daemon_remote_data_canonical_ip (
    g_inet_socket_address_get_address (G_INET_SOCKET_ADDRESS (peer_address)))
      : g_strdup ("unix");
  g_autofree gchar *source = NULL;
  if (ingress != NULL && ingress->data_proxy_addresses != NULL
      && g_hash_table_contains (ingress->data_proxy_addresses, peer)) {
    SoupMessageHeaders *headers = soup_server_message_get_request_headers (msg);
    const gchar *forwarded = soup_message_headers_get_list (headers, "X-Forwarded-For");
    if (forwarded != NULL) {
      g_autoptr (GInetAddress) address = g_inet_address_new_from_string (forwarded);
      if (address != NULL && !g_inet_address_get_is_any (address)
          && !g_inet_address_get_is_multicast (address))
        source = wyl_daemon_remote_data_canonical_ip (address);
    }
  }

  g_object_set_data_full (G_OBJECT (msg), "wyl-remote-data-source",
      source != NULL ? g_steal_pointer (&source) : g_strdup (peer), g_free);
  g_object_set_data_full (G_OBJECT (msg), "wyl-remote-data-peer",
      g_steal_pointer (&peer), g_free);
}
