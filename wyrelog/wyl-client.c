/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <errno.h>
#include <string.h>
#include <sodium.h>

#include "wyrelog/wyl-client-private.h"
#include "wyrelog/wyl-client-codec-private.h"
#include "wyrelog/wyl-client-url-private.h"
#include "wyrelog/wyl-common-private.h"
#include "wyrelog/auth/service-credential-operation-destination-private.h"
#include "wyrelog/auth/service-credential-private.h"
#include "wyrelog/policy/store-private.h"
#include "wyrelog/wyl-request-id-private.h"
#include "wyrelog/wyl-permission-scope-private.h"

static void client_store_remote_response (WylClient *client,
    guint status, GBytes *body);

static wyrelog_error_t client_data_credential_send (WylClient *client,
    SoupMessage *message, gsize max_body, gchar **out_data, gsize *out_len);

struct _WylClient
{
  GObject parent_instance;
  gchar *base_url;
  gchar *session_token;
  gchar *access_token;
  gchar *refresh_token;
  gchar *username;
  gchar *tenant;
  gchar *selected_tenant;
  gchar *principal_state;
  gchar *session_state;
  gchar *last_error_code;
  guint last_http_status;
  gboolean last_response_complete;
  SoupSession *session;
  guint timeout_ms;
  gboolean allow_remote_http;
  gboolean data_only;
  gboolean skip_data_tls_verify;
};

#define WYL_CLIENT_LAST_ERROR_CODE_MAX_LEN 127
#define WYL_CLIENT_ERROR_RESPONSE_SCAN_MAX_LEN 4096
/* libsoup's default SoupSession:timeout, kept when no budget is set. */
#define WYL_CLIENT_SOUP_IO_TIMEOUT_S 60

struct _WylClientDecision
{
  gint decision;
  gchar *deny_reason;
  gchar *deny_origin;
};

struct _WylClientFactAppendResult
{
  gboolean inserted;
  gboolean committed;
  gboolean queryable;
  gboolean reconcile;
  gchar *batch_id;
  gchar *operation_id;
  gchar *payload_digest;
  gchar *mutation_class;
  gchar *degraded_class;
  gint64 committed_row_delta;
  gint64 logical_byte_delta;
  guint64 engine_generation;
};

struct _WylClientServiceCredentialOperationReconcileResult
{
  WylClientServiceCredentialOperationReconcileResultKind kind;
  gchar *credential_id;
  guint64 generation;
};

G_DEFINE_FINAL_TYPE (WylClient, wyl_client, G_TYPE_OBJECT);

static gboolean parse_login_response_json (const gchar * data, gsize size,
    gboolean require_session_token,
    gchar ** out_session_token,
    gchar ** out_access_token, gchar ** out_refresh_token,
    gchar ** out_username, gchar ** out_tenant, gchar ** out_principal_state,
    gchar ** out_session_state);
static gboolean parse_simple_json_bool_member (const gchar * data,
    gsize size, const gchar * member, gboolean * out_value);

static void
append_json_string (GString *json, const gchar *value)
{
  g_string_append_c (json, '"');
  for (const guchar * p = (const guchar *)(value != NULL ? value : "");
      *p != '\0'; p++) {
    switch (*p) {
      case '"':
        g_string_append (json, "\\\"");
        break;
      case '\\':
        g_string_append (json, "\\\\");
        break;
      case '\n':
        g_string_append (json, "\\n");
        break;
      case '\r':
        g_string_append (json, "\\r");
        break;
      case '\t':
        g_string_append (json, "\\t");
        break;
      default:
        if (*p < 0x20)
          g_string_append_printf (json, "\\u%04x", *p);
        else
          g_string_append_c (json, (gchar) * p);
        break;
    }
  }
  g_string_append_c (json, '"');
}

static void
wyl_client_clear_login_state (WylClient *self)
{
  g_clear_pointer (&self->session_token, g_free);
  g_clear_pointer (&self->access_token, g_free);
  g_clear_pointer (&self->refresh_token, g_free);
  g_clear_pointer (&self->username, g_free);
  g_clear_pointer (&self->tenant, g_free);
  g_clear_pointer (&self->selected_tenant, g_free);
  g_clear_pointer (&self->principal_state, g_free);
  g_clear_pointer (&self->session_state, g_free);
}

static void
wyl_client_finalize (GObject *object)
{
  WylClient *self = WYL_CLIENT (object);

  g_free (self->base_url);
  wyl_client_clear_login_state (self);
  g_free (self->last_error_code);
  g_clear_object (&self->session);

  G_OBJECT_CLASS (wyl_client_parent_class)->finalize (object);
}

static void
wyl_client_class_init (WylClientClass *klass)
{
  GObjectClass *object_class = G_OBJECT_CLASS (klass);

  object_class->finalize = wyl_client_finalize;
}

static void
wyl_client_init (WylClient *self)
{
  (void) self;
}

static gboolean
credential_part_is_valid (const gchar *value)
{
  if (value == NULL || value[0] == '\0')
    return FALSE;

  for (const gchar * p = value; *p != '\0'; p++) {
    if (g_ascii_isspace (*p) || g_ascii_iscntrl (*p))
      return FALSE;
  }
  return TRUE;
}

wyrelog_error_t
wyl_client_new (const gchar *base_url, WylClient **out_client)
{
  if (out_client == NULL)
    return WYRELOG_E_INVALID;
  *out_client = NULL;
  if (base_url == NULL || base_url[0] == '\0')
    return WYRELOG_E_INVALID;

  g_autoptr (GError) error = NULL;
  g_autoptr (GUri) uri = g_uri_parse (base_url, G_URI_FLAGS_NONE, &error);
  if (uri == NULL)
    return WYRELOG_E_INVALID;

  const gchar *scheme = g_uri_get_scheme (uri);
  if (g_strcmp0 (scheme, "http") != 0 && g_strcmp0 (scheme, "https") != 0)
    return WYRELOG_E_INVALID;

  WylClient *client = g_object_new (WYL_TYPE_CLIENT, NULL);
  client->base_url = g_strdup (base_url);
  client->session = soup_session_new ();
  wyl_client_apply_transport (client->session, base_url, FALSE, NULL);
  *out_client = client;
  return WYRELOG_E_OK;
}

void
wyl_client_apply_transport (SoupSession *session, const gchar *url,
    gboolean allow_remote_http, GTlsDatabase *tls_database)
{
  if (tls_database != NULL)
    soup_session_set_tls_database (session, tls_database);
  if (allow_remote_http
      || wyl_client_secret_url_is_canonical_literal_loopback (url))
    soup_session_set_proxy_resolver (session, NULL);
}

void
wyl_client_configure_transport (WylClient *client, gboolean allow_remote_http,
    GTlsDatabase *tls_database)
{
  client->allow_remote_http = allow_remote_http;
  wyl_client_apply_transport (client->session, client->base_url,
      allow_remote_http, tls_database);
}

wyrelog_error_t
wyl_client_new_for_data (const gchar *base_url, WylClientDataTransport transport,
    const gchar *ca_file, WylClient **out_client)
{
  if (out_client == NULL)
    return WYRELOG_E_INVALID;
  *out_client = NULL;
  gboolean allow_http = (transport & WYL_CLIENT_DATA_TRANSPORT_ALLOW_HTTP) != 0;
  gboolean skip_verify = (transport & WYL_CLIENT_DATA_TRANSPORT_SKIP_TLS_VERIFY) != 0;
  if ((transport & ~(WYL_CLIENT_DATA_TRANSPORT_ALLOW_HTTP
      | WYL_CLIENT_DATA_TRANSPORT_SKIP_TLS_VERIFY)) != 0
      || !wyl_client_human_url_is_allowed (base_url, allow_http))
    return WYRELOG_E_INVALID;
  g_autoptr (GUri) uri = g_uri_parse (base_url, G_URI_FLAGS_NONE, NULL);
  if (skip_verify && (ca_file != NULL || !g_str_equal (g_uri_get_scheme (uri), "https")))
    return WYRELOG_E_INVALID;

  g_autoptr (GTlsDatabase) database = NULL;
  if (ca_file != NULL) {
    g_autofree gchar *path = g_canonicalize_filename (ca_file, NULL);
    database = g_tls_file_database_new (path, NULL);
    if (database == NULL)
      return WYRELOG_E_IO;
  }
  wyrelog_error_t rc = wyl_client_new (base_url, out_client);
  if (rc == WYRELOG_E_OK) {
    (*out_client)->data_only = TRUE;
    (*out_client)->skip_data_tls_verify = skip_verify;
    wyl_client_configure_transport (*out_client, allow_http, database);
    if (skip_verify)
      soup_session_set_proxy_resolver ((*out_client)->session, NULL);
  }
  return rc;
}

static gboolean
accept_unverified_data_certificate (SoupMessage *message, GTlsCertificate *certificate,
    GTlsCertificateFlags errors, gpointer unused)
{
  (void) message;
  (void) certificate;
  (void) errors;
  (void) unused;
  return TRUE;
}

static gboolean
client_prepare_transport (WylClient *client, SoupMessage *message)
{
  if (!wyl_client_human_url_is_allowed (client->base_url,
      client->allow_remote_http)
      || !wyl_client_url_has_same_origin (client->base_url,
      soup_message_get_uri (message)))
    return FALSE;
  if (client->data_only && !g_object_get_data (G_OBJECT (message), "wyl-data-operation"))
    return FALSE;
  if (client->skip_data_tls_verify)
    g_signal_connect (message, "accept-certificate",
        G_CALLBACK (accept_unverified_data_certificate), NULL);
  soup_message_add_flags (message, SOUP_MESSAGE_NO_REDIRECT);
  return TRUE;
}

gchar *
wyl_client_dup_base_url (const WylClient *client)
{
  g_return_val_if_fail (WYL_IS_CLIENT ((WylClient *) client), NULL);
  return g_strdup (client->base_url);
}

gchar *
wyl_client_dup_session_token (const WylClient *client)
{
  g_return_val_if_fail (WYL_IS_CLIENT ((WylClient *) client), NULL);
  return g_strdup (client->session_token);
}

gchar *
wyl_client_dup_access_token (const WylClient *client)
{
  g_return_val_if_fail (WYL_IS_CLIENT ((WylClient *) client), NULL);
  return g_strdup (client->access_token);
}

gchar *
wyl_client_dup_refresh_token (const WylClient *client)
{
  g_return_val_if_fail (WYL_IS_CLIENT ((WylClient *) client), NULL);
  return g_strdup (client->refresh_token);
}

gchar *
wyl_client_dup_username (const WylClient *client)
{
  g_return_val_if_fail (WYL_IS_CLIENT ((WylClient *) client), NULL);
  return g_strdup (client->username);
}

gchar *
wyl_client_dup_tenant (const WylClient *client)
{
  g_return_val_if_fail (WYL_IS_CLIENT ((WylClient *) client), NULL);
  return g_strdup (client->selected_tenant != NULL ? client->selected_tenant
      : client->tenant);
}

gchar *
wyl_client_dup_principal_state (const WylClient *client)
{
  g_return_val_if_fail (WYL_IS_CLIENT ((WylClient *) client), NULL);
  return g_strdup (client->principal_state);
}

gchar *
wyl_client_dup_session_state (const WylClient *client)
{
  g_return_val_if_fail (WYL_IS_CLIENT ((WylClient *) client), NULL);
  return g_strdup (client->session_state);
}

guint
wyl_client_get_last_http_status (const WylClient *client)
{
  g_return_val_if_fail (WYL_IS_CLIENT ((WylClient *) client), 0);
  return client->last_http_status;
}

gchar *
wyl_client_dup_last_error_code (const WylClient *client)
{
  g_return_val_if_fail (WYL_IS_CLIENT ((WylClient *) client), NULL);
  return g_strdup (client->last_error_code);
}

SoupSession *
wyl_client_get_soup_session (WylClient *client)
{
  g_return_val_if_fail (WYL_IS_CLIENT (client), NULL);
  return client->session;
}

void
wyl_client_set_timeout_ms (WylClient *client, guint timeout_ms)
{
  g_return_if_fail (WYL_IS_CLIENT (client));
  client->timeout_ms = timeout_ms;
  /* With a budget, the client's deadline is the only bound: libsoup's own
   * I/O timeout would otherwise drop an answer slower than 60 s that the
   * budget allows (#1327).  Without one, keep libsoup's default. */
  soup_session_set_timeout (client->session,
      timeout_ms > 0 ? 0 : WYL_CLIENT_SOUP_IO_TIMEOUT_S);
}

typedef struct
{
  GCancellable *cancellable;
  GCond cond;
  GMutex mutex;
  gboolean done;
  guint timeout_ms;
  GThread *thread;
} WylClientTimeout;

static gpointer
client_timeout_thread_func (gpointer data)
{
  WylClientTimeout *timeout = data;

  g_mutex_lock (&timeout->mutex);
  gint64 deadline = g_get_monotonic_time () + (gint64) timeout->timeout_ms
      * 1000;
  while (!timeout->done) {
    if (!g_cond_wait_until (&timeout->cond, &timeout->mutex, deadline))
      break;
  }
  if (!timeout->done)
    g_cancellable_cancel (timeout->cancellable);
  g_mutex_unlock (&timeout->mutex);

  return NULL;
}

/* Arm the client's request deadline: a fresh cancellable per request, since
 * a cancelled one stays cancelled, and a thread that cancels it when
 * timeout_ms elapses.  A zero timeout leaves the request unbounded. */
static void
client_timeout_begin (WylClient *client, WylClientTimeout *timeout)
{
  *timeout = (WylClientTimeout) {
    .timeout_ms = client->timeout_ms,
  };
  if (client->timeout_ms == 0)
    return;
  timeout->cancellable = g_cancellable_new ();
  g_cond_init (&timeout->cond);
  g_mutex_init (&timeout->mutex);
  timeout->thread = g_thread_new ("wyl-client-timeout",
          client_timeout_thread_func, timeout);
}

/* Disarm and join, so the thread never outlives the caller's frame. */
static void
client_timeout_end (WylClientTimeout *timeout)
{
  if (timeout->thread != NULL) {
    g_mutex_lock (&timeout->mutex);
    timeout->done = TRUE;
    g_cond_signal (&timeout->cond);
    g_mutex_unlock (&timeout->mutex);
    g_thread_join (g_steal_pointer (&timeout->thread));
    g_mutex_clear (&timeout->mutex);
    g_cond_clear (&timeout->cond);
  }
  g_clear_object (&timeout->cancellable);
}

/* soup_session_send_and_read bounded by the client's timeout (#1324). */
static GBytes *
client_session_send_and_read (WylClient *client, SoupMessage *message,
    GError **error)
{
  if (!client_prepare_transport (client, message))
    return NULL;
  WylClientTimeout timeout;
  client_timeout_begin (client, &timeout);
  GBytes *body = soup_session_send_and_read (client->session, message,
          timeout.cancellable, error);
  client_timeout_end (&timeout);
  return body;
}

static wyrelog_error_t
client_send_message_collect (WylClient *client, SoupMessage *message,
    GBytes **out_body, guint *out_status)
{
  if (out_body != NULL)
    g_clear_pointer (out_body, g_bytes_unref);
  if (client == NULL || !WYL_IS_CLIENT (client) || message == NULL)
    return WYRELOG_E_INVALID;
  wyl_client_clear_last_http_error (client);
  if (out_status != NULL)
    *out_status = 0;

  g_autoptr (GError) error = NULL;
  GBytes *body = client_session_send_and_read (client, message, &error);
  guint status = soup_message_get_status (message);
  client_store_remote_response (client, status, body);
  if (out_status != NULL)
    *out_status = status;
  if (body == NULL) {
    if (g_error_matches (error, G_TLS_ERROR, G_TLS_ERROR_BAD_CERTIFICATE))
      client->last_error_code = g_strdup ("tls_certificate_verification_failed");
    return WYRELOG_E_IO;
  }
  if (out_body != NULL)
    *out_body = body;
  else
    g_bytes_unref (body);
  return WYRELOG_E_OK;
}

static wyrelog_error_t
client_send_message_collect_bounded (WylClient *client, SoupMessage *message,
    gsize max_body_size, GBytes **out_body, guint *out_status)
{
  if (out_body != NULL)
    g_clear_pointer (out_body, g_bytes_unref);
  if (client == NULL || !WYL_IS_CLIENT (client) || message == NULL
      || out_body == NULL || max_body_size == 0)
    return WYRELOG_E_INVALID;
  wyl_client_clear_last_http_error (client);
  if (out_status != NULL)
    *out_status = 0;

  g_autoptr (GError) error = NULL;
  if (!client_prepare_transport (client, message))
    return WYRELOG_E_INVALID;
  WylClientTimeout timeout;
  client_timeout_begin (client, &timeout);
  GCancellable *cancellable = timeout.cancellable;

  wyrelog_error_t rc = WYRELOG_E_IO;
  g_autoptr (GInputStream) stream = soup_session_send (client->session, message,
          cancellable, &error);
  if (stream != NULL) {
    const guint status = soup_message_get_status (message);
    client_store_remote_response (client, status, NULL);
    if (out_status != NULL)
      *out_status = status;
    if (status < 200 || status >= 300) {
      (void) g_input_stream_close (stream, cancellable, NULL);
      rc = WYRELOG_E_OK;
    } else {
      goffset content_length = soup_message_headers_get_content_length
            (soup_message_get_response_headers (message));
      if (content_length >= 0 && (guint64) content_length > max_body_size) {
        (void) g_input_stream_close (stream, cancellable, NULL);
      } else {
        GByteArray *bytes = g_byte_array_sized_new (content_length > 0
            ? MIN ((guint64) content_length, max_body_size) : 4096u);
        guint8 buffer[16384];
        gboolean too_large = FALSE;
        while (TRUE) {
          gsize read_size = MIN (sizeof buffer,
                  max_body_size - bytes->len + 1);
          gssize n_read = g_input_stream_read (stream, buffer, read_size,
                  cancellable, &error);
          if (n_read < 0)
            break;
          if (n_read == 0) {
            rc = WYRELOG_E_OK;
            break;
          }
          if ((gsize) n_read > max_body_size - bytes->len) {
            too_large = TRUE;
            break;
          }
          g_byte_array_append (bytes, buffer, (guint) n_read);
        }
        (void) g_input_stream_close (stream, cancellable, NULL);
        if (rc == WYRELOG_E_OK && !too_large)
          *out_body = g_byte_array_free_to_bytes (bytes);
        else {
          g_byte_array_unref (bytes);
          rc = WYRELOG_E_IO;
        }
      }
    }
  }

  client_timeout_end (&timeout);
  return rc;
}

wyrelog_error_t
wyl_client_send_message (WylClient *client, SoupMessage *message,
    GBytes **out_body)
{
  if (out_body == NULL)
    return WYRELOG_E_INVALID;
  g_clear_pointer (out_body, g_bytes_unref);
  if (client == NULL || !WYL_IS_CLIENT (client) || message == NULL)
    return WYRELOG_E_INVALID;
  guint status = 0;
  g_autoptr (GBytes) body = NULL;
  wyrelog_error_t rc =
      client_send_message_collect (client, message, &body, &status);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (status < 200 || status >= 300) {
    if (status >= 300 && status < 400) {
      const gchar *location = soup_message_headers_get_one
            (soup_message_get_response_headers (message), "Location");
      g_autofree gchar *origin = NULL;
      if (location != NULL)
        origin = g_uri_to_string (soup_message_get_uri (message));
      /* The transport never follows redirects, and secret-bearing callers
       * must additionally prove that an absolute redirect preserves the
       * canonical loopback authority before choosing to follow one. */
      if (origin == NULL
          || !wyl_client_secret_redirect_is_same_authority (origin, location))
        return WYRELOG_E_IO;
    }
    return WYRELOG_E_IO;
  }

  *out_body = g_steal_pointer (&body);
  return WYRELOG_E_OK;
}

static wyrelog_error_t
client_login_internal (WylClient *client, const gchar *username,
    const gchar *password, gboolean skip_mfa, const gchar *requested_tenant)
{
  if (client != NULL && WYL_IS_CLIENT (client))
    wyl_client_clear_last_http_error (client);
  if (client == NULL || !WYL_IS_CLIENT (client) || username == NULL ||
      username[0] == '\0')
    return WYRELOG_E_INVALID;
  if (skip_mfa && password != NULL)
    return WYRELOG_E_INVALID;
  if (password != NULL && password[0] != '\0')
    return WYRELOG_E_INVALID;

  g_autofree gchar *base_url = wyl_client_dup_base_url (client);
  if (base_url == NULL)
    return WYRELOG_E_INVALID;
  if (!wyl_client_human_url_is_allowed (base_url, client->allow_remote_http))
    return WYRELOG_E_INVALID;
  while (base_url[0] != '\0' && g_str_has_suffix (base_url, "/"))
    base_url[strlen (base_url) - 1] = '\0';

  g_autofree gchar *escaped_username =
      g_uri_escape_string (username, NULL, TRUE);
  g_autofree gchar *escaped_tenant = requested_tenant != NULL
      ? g_uri_escape_string (requested_tenant, NULL, TRUE) : NULL;
  g_autofree gchar *uri = NULL;
  if (skip_mfa) {
    uri = g_strdup_printf ("%s/auth/login?username=%s&skip_mfa=true%s%s",
            base_url, escaped_username,
            escaped_tenant != NULL ? "&tenant=" : "",
            escaped_tenant != NULL ? escaped_tenant : "");
  } else {
    uri = g_strdup_printf ("%s/auth/login?username=%s%s%s", base_url,
            escaped_username, escaped_tenant != NULL ? "&tenant=" : "",
            escaped_tenant != NULL ? escaped_tenant : "");
  }

  g_autoptr (SoupMessage) message = soup_message_new ("POST", uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;

  g_autoptr (GBytes) body = NULL;
  wyrelog_error_t rc = wyl_client_send_message (client, message, &body);
  if (rc != WYRELOG_E_OK) {
    wyl_client_clear_login_state (client);
    return rc;
  }

  gsize body_size = 0;
  const gchar *body_data = g_bytes_get_data (body, &body_size);
  g_autofree gchar *session_token = NULL;
  g_autofree gchar *access_token = NULL;
  g_autofree gchar *refresh_token = NULL;
  g_autofree gchar *parsed_username = NULL;
  g_autofree gchar *tenant = NULL;
  g_autofree gchar *principal_state = NULL;
  g_autofree gchar *session_state = NULL;
  if (!parse_login_response_json (body_data, body_size, TRUE, &session_token,
      &access_token, &refresh_token, &parsed_username, &tenant,
      &principal_state, &session_state)) {
    wyl_client_clear_login_state (client);
    return WYRELOG_E_IO;
  }

  wyl_client_clear_login_state (client);
  client->session_token = g_steal_pointer (&session_token);
  client->access_token = g_steal_pointer (&access_token);
  client->refresh_token = g_steal_pointer (&refresh_token);
  client->username = g_steal_pointer (&parsed_username);
  client->tenant = g_steal_pointer (&tenant);
  client->selected_tenant = g_strdup (client->tenant);
  client->principal_state = g_steal_pointer (&principal_state);
  client->session_state = g_steal_pointer (&session_state);
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_client_login (WylClient *client, const gchar *username,
    const gchar *password)
{
  return client_login_internal (client, username, password, FALSE, NULL);
}

wyrelog_error_t
wyl_client_login_skip_mfa (WylClient *client, const gchar *username)
{
  return client_login_internal (client, username, NULL, TRUE, NULL);
}

wyrelog_error_t
wyl_client_login_for_tenant (WylClient *client, const gchar *username,
    const gchar *tenant)
{
  if (tenant == NULL || !wyl_policy_store_tenant_id_is_valid (tenant))
    return WYRELOG_E_INVALID;
  return client_login_internal (client, username, "", FALSE, tenant);
}

wyrelog_error_t
wyl_client_login_skip_mfa_for_tenant (WylClient *client,
    const gchar *username, const gchar *tenant)
{
  if (tenant == NULL || !wyl_policy_store_tenant_id_is_valid (tenant))
    return WYRELOG_E_INVALID;
  return client_login_internal (client, username, NULL, TRUE, tenant);
}

wyrelog_error_t
wyl_client_set_bearer_credentials (WylClient *client,
    const gchar *access_token, const gchar *tenant)
{
  if (client == NULL || !WYL_IS_CLIENT (client) ||
      !credential_part_is_valid (access_token) ||
      !credential_part_is_valid (tenant))
    return WYRELOG_E_INVALID;

  wyl_client_clear_login_state (client);
  client->access_token = g_strdup (access_token);
  client->tenant = g_strdup (tenant);
  client->selected_tenant = g_strdup (tenant);
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_client_set_refresh_token (WylClient *client, const gchar *refresh_token)
{
  if (client == NULL || !WYL_IS_CLIENT (client) ||
      !credential_part_is_valid (refresh_token))
    return WYRELOG_E_INVALID;
  if (g_strcmp0 (client->refresh_token, refresh_token) != 0)
    g_clear_pointer (&client->session_token, g_free);
  g_free (client->refresh_token);
  client->refresh_token = g_strdup (refresh_token);
  return WYRELOG_E_OK;
}

typedef struct
{
  gpointer data;
  gsize size;
} ClientSecretBytes;

static void
client_secret_bytes_free (gpointer user_data)
{
  ClientSecretBytes *owner = user_data;
  if (owner == NULL)
    return;
  if (owner->data != NULL)
    sodium_memzero (owner->data, owner->size);
  g_free (owner->data);
  g_free (owner);
}

wyrelog_error_t
wyl_client_token_refresh (WylClient *client)
{
  if (client != NULL && WYL_IS_CLIENT (client))
    wyl_client_clear_last_http_error (client);
  if (client == NULL || !WYL_IS_CLIENT (client))
    return WYRELOG_E_INVALID;
  if (client->refresh_token == NULL || client->refresh_token[0] == '\0')
    return WYRELOG_E_INVALID;

  g_autofree gchar *base_url = wyl_client_dup_base_url (client);
  if (base_url == NULL
      || !wyl_client_human_url_is_allowed (base_url, client->allow_remote_http))
    return WYRELOG_E_INVALID;
  while (base_url[0] != '\0' && g_str_has_suffix (base_url, "/"))
    base_url[strlen (base_url) - 1] = '\0';

  g_autofree gchar *uri = g_strdup_printf ("%s/auth/refresh", base_url);
  g_autoptr (SoupMessage) message = soup_message_new ("POST", uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;

  /*
   * #1030: the token goes in the body, not the query.  In a URL it reaches
   * shell history, /proc/<pid>/cmdline for any process that can read this
   * one's arguments, and any proxy or client log -- and it is the
   * longest-lived credential this client holds.  The daemon still accepts the
   * query form for callers that already exist, but this client never sends it
   * there, including as a fallback: a fallback that ever fires puts the token
   * back in all three places, and retrying a credential on a second channel
   * after a failure is the shape d8abfc9b removed from this client.
   */
  g_autoptr (GString) json = g_string_new ("{\"refresh_token\":");
  if (json == NULL)
    return WYRELOG_E_NOMEM;
  append_json_string (json, client->refresh_token);
  g_string_append_c (json, '}');

  gsize json_len = json->len;
  gpointer request_data = g_memdup2 (json->str, json_len);
  if (request_data == NULL) {
    sodium_memzero (json->str, json->len);
    return WYRELOG_E_NOMEM;
  }
  ClientSecretBytes *body_owner = g_new (ClientSecretBytes, 1);
  if (body_owner == NULL) {
    sodium_memzero (request_data, json_len);
    g_free (request_data);
    sodium_memzero (json->str, json->len);
    return WYRELOG_E_NOMEM;
  }
  body_owner->data = request_data;
  body_owner->size = json_len;
  g_autoptr (GBytes) request_body = g_bytes_new_with_free_func (request_data,
          json_len, client_secret_bytes_free, body_owner);
  if (request_body == NULL) {
    client_secret_bytes_free (body_owner);
    sodium_memzero (json->str, json->len);
    return WYRELOG_E_NOMEM;
  }
  soup_message_set_request_body_from_bytes (message, "application/json",
      request_body);
  sodium_memzero (json->str, json->len);

  g_autoptr (GBytes) body = NULL;
  wyrelog_error_t rc = wyl_client_send_message (client, message, &body);
  if (rc != WYRELOG_E_OK)
    return rc;

  gsize body_size = 0;
  const gchar *body_data = g_bytes_get_data (body, &body_size);
  g_autofree gchar *session_token = NULL;
  g_autofree gchar *access_token = NULL;
  g_autofree gchar *refresh_token = NULL;
  g_autofree gchar *parsed_username = NULL;
  g_autofree gchar *tenant = NULL;
  g_autofree gchar *principal_state = NULL;
  g_autofree gchar *session_state = NULL;
  if (!parse_login_response_json (body_data, body_size, FALSE, &session_token,
      &access_token, &refresh_token, &parsed_username, &tenant,
      &principal_state, &session_state))
    return WYRELOG_E_IO;

  /* A refresh response cannot recover the digest-only session credential.
   * Ignore legacy response copies; preserve only the secret already held. */
  g_clear_pointer (&session_token, g_free);
  session_token = g_steal_pointer (&client->session_token);
  wyl_client_clear_login_state (client);
  client->session_token = g_steal_pointer (&session_token);
  client->access_token = g_steal_pointer (&access_token);
  client->refresh_token = g_steal_pointer (&refresh_token);
  client->username = g_steal_pointer (&parsed_username);
  client->tenant = g_steal_pointer (&tenant);
  client->selected_tenant = g_strdup (client->tenant);
  client->principal_state = g_steal_pointer (&principal_state);
  client->session_state = g_steal_pointer (&session_state);
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_client_mfa_verify (WylClient *client, const gchar *otp)
{
  if (client != NULL && WYL_IS_CLIENT (client))
    wyl_client_clear_last_http_error (client);
  if (client == NULL || !WYL_IS_CLIENT (client) || otp == NULL
      || strlen (otp) != 6 || strspn (otp, "0123456789") != 6
      || client->session_token == NULL || client->session_token[0] == '\0')
    return WYRELOG_E_INVALID;
  g_autofree gchar *base_url = wyl_client_dup_base_url (client);
  if (base_url == NULL
      || !wyl_client_human_url_is_allowed (base_url, client->allow_remote_http))
    return WYRELOG_E_INVALID;
  while (base_url[0] != '\0' && g_str_has_suffix (base_url, "/"))
    base_url[strlen (base_url) - 1] = '\0';
  g_autofree gchar *uri = g_strdup_printf ("%s/auth/mfa/verify", base_url);
  g_autoptr (SoupMessage) message = soup_message_new ("POST", uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  g_autoptr (GString) json = g_string_new ("{\"session_token\":");
  if (json == NULL)
    return WYRELOG_E_NOMEM;
  append_json_string (json, client->session_token);
  g_string_append (json, ",\"code\":");
  append_json_string (json, otp);
  g_string_append_c (json, '}');
  gsize json_len = json->len;
  gpointer request_data = g_memdup2 (json->str, json_len);
  if (request_data == NULL)
    return WYRELOG_E_NOMEM;
  ClientSecretBytes *owner = g_new (ClientSecretBytes, 1);
  if (owner == NULL) {
    sodium_memzero (request_data, json_len);
    g_free (request_data);
    return WYRELOG_E_NOMEM;
  }
  owner->data = request_data;
  owner->size = json_len;
  g_autoptr (GBytes) request_body = g_bytes_new_with_free_func (request_data,
          json_len, client_secret_bytes_free, owner);
  if (request_body == NULL) {
    client_secret_bytes_free (owner);
    return WYRELOG_E_NOMEM;
  }
  soup_message_set_request_body_from_bytes (message, "application/json",
      request_body);
  sodium_memzero (json->str, json->len);
  g_autoptr (GBytes) body = NULL;
  wyrelog_error_t rc = wyl_client_send_message (client, message, &body);
  if (rc != WYRELOG_E_OK)
    return rc;
  gsize body_size = 0;
  const gchar *body_data = g_bytes_get_data (body, &body_size);
  g_autofree gchar *session_token = NULL;
  g_autofree gchar *access_token = NULL;
  g_autofree gchar *refresh_token = NULL;
  g_autofree gchar *username = NULL;
  g_autofree gchar *tenant = NULL;
  g_autofree gchar *principal_state = NULL;
  g_autofree gchar *session_state = NULL;
  if (!parse_login_response_json (body_data, body_size, TRUE, &session_token,
      &access_token, &refresh_token, &username, &tenant, &principal_state,
      &session_state))
    return WYRELOG_E_IO;
  wyl_client_clear_login_state (client);
  client->session_token = g_steal_pointer (&session_token);
  client->access_token = g_steal_pointer (&access_token);
  client->refresh_token = g_steal_pointer (&refresh_token);
  client->username = g_steal_pointer (&username);
  client->tenant = g_steal_pointer (&tenant);
  client->selected_tenant = g_strdup (client->tenant);
  client->principal_state = g_steal_pointer (&principal_state);
  client->session_state = g_steal_pointer (&session_state);
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_client_logout (WylClient *client)
{
  if (client != NULL && WYL_IS_CLIENT (client))
    wyl_client_clear_last_http_error (client);
  if (client == NULL || !WYL_IS_CLIENT (client) || client->access_token == NULL
      || client->access_token[0] == '\0')
    return WYRELOG_E_INVALID;
  g_autofree gchar *base_url = wyl_client_dup_base_url (client);
  if (base_url == NULL
      || !wyl_client_human_url_is_allowed (base_url, client->allow_remote_http))
    return WYRELOG_E_INVALID;
  while (base_url[0] != '\0' && g_str_has_suffix (base_url, "/"))
    base_url[strlen (base_url) - 1] = '\0';
  g_autofree gchar *uri = g_strdup_printf ("%s/auth/logout", base_url);
  g_autoptr (SoupMessage) message = soup_message_new ("POST", uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  g_autofree gchar *authorization = g_strdup_printf ("Bearer %s",
          client->access_token);
  soup_message_headers_replace (soup_message_get_request_headers (message),
      "Authorization", authorization);
  g_autoptr (GBytes) body = NULL;
  wyrelog_error_t rc = wyl_client_send_message (client, message, &body);
  if (rc == WYRELOG_E_OK)
    wyl_client_clear_login_state (client);
  return rc;
}

static wyrelog_error_t
client_policy_mutation_request (WylClient *client, const gchar *path,
    const gchar *subject, const gchar *target_name, const gchar *target_value,
    const gchar *scope, const gchar *event, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk)
{
  if (client != NULL && WYL_IS_CLIENT (client))
    wyl_client_clear_last_http_error (client);
  if (client == NULL || !WYL_IS_CLIENT (client) || path == NULL ||
      subject == NULL || subject[0] == '\0' || target_name == NULL ||
      target_value == NULL || target_value[0] == '\0' || scope == NULL ||
      scope[0] == '\0')
    return WYRELOG_E_INVALID;
  if (event != NULL && event[0] == '\0')
    return WYRELOG_E_INVALID;
  if (guard_timestamp < 0 || guard_loc_class == NULL || guard_risk < 0 ||
      guard_risk > 100 || !wyl_guard_loc_class_is_valid (guard_loc_class))
    return WYRELOG_E_INVALID;

  g_autofree gchar *session_token = wyl_client_dup_session_token (client);
  g_autofree gchar *access_token = wyl_client_dup_access_token (client);
  gboolean has_session = session_token != NULL && session_token[0] != '\0';
  gboolean has_access = access_token != NULL && access_token[0] != '\0';
  if (!has_session && !has_access)
    return WYRELOG_E_INVALID;
  gboolean use_access_token = has_access;
  g_autofree gchar *tenant = wyl_client_dup_tenant (client);
  if (tenant == NULL || tenant[0] == '\0')
    return WYRELOG_E_INVALID;

  g_autofree gchar *base_url = wyl_client_dup_base_url (client);
  if (base_url == NULL)
    return WYRELOG_E_INVALID;
  while (base_url[0] != '\0' && g_str_has_suffix (base_url, "/"))
    base_url[strlen (base_url) - 1] = '\0';

  g_autofree gchar *escaped_subject = g_uri_escape_string (subject, NULL, TRUE);
  g_autofree gchar *escaped_target =
      g_uri_escape_string (target_value, NULL, TRUE);
  g_autofree gchar *escaped_scope = g_uri_escape_string (scope, NULL, TRUE);
  g_autofree gchar *escaped_tenant = g_uri_escape_string (tenant, NULL, TRUE);
  g_autofree gchar *escaped_event =
      event != NULL ? g_uri_escape_string (event, NULL, TRUE) : NULL;
  g_autofree gchar *escaped_loc =
      g_uri_escape_string (guard_loc_class, NULL, TRUE);
  g_autofree gchar *uri = NULL;
  if (use_access_token) {
    if (escaped_event != NULL) {
      uri = g_strdup_printf ("%s/%s?subject=%s&%s=%s&scope=%s&tenant=%s"
              "&event=%s"
              "&guard_timestamp=%" G_GINT64_FORMAT
              "&guard_loc_class=%s&guard_risk=%" G_GINT64_FORMAT,
              base_url, path, escaped_subject, target_name, escaped_target,
              escaped_scope, escaped_tenant, escaped_event, guard_timestamp,
              escaped_loc, guard_risk);
    } else {
      uri = g_strdup_printf ("%s/%s?subject=%s&%s=%s&scope=%s&tenant=%s"
              "&guard_timestamp=%" G_GINT64_FORMAT
              "&guard_loc_class=%s&guard_risk=%" G_GINT64_FORMAT,
              base_url, path, escaped_subject, target_name, escaped_target,
              escaped_scope, escaped_tenant, guard_timestamp, escaped_loc,
              guard_risk);
    }
  } else {
    g_autofree gchar *escaped_session =
        g_uri_escape_string (session_token, NULL, TRUE);
    if (escaped_event != NULL) {
      uri = g_strdup_printf ("%s/%s?subject=%s&%s=%s&scope=%s&event=%s"
              "&tenant=%s&session_token=%s&guard_timestamp=%" G_GINT64_FORMAT
              "&guard_loc_class=%s&guard_risk=%" G_GINT64_FORMAT,
              base_url, path, escaped_subject, target_name, escaped_target,
              escaped_scope, escaped_event, escaped_tenant, escaped_session,
              guard_timestamp, escaped_loc, guard_risk);
    } else {
      uri = g_strdup_printf ("%s/%s?subject=%s&%s=%s&scope=%s&tenant=%s"
              "&session_token=%s&guard_timestamp=%" G_GINT64_FORMAT
              "&guard_loc_class=%s&guard_risk=%" G_GINT64_FORMAT,
              base_url, path, escaped_subject, target_name, escaped_target,
              escaped_scope, escaped_tenant, escaped_session, guard_timestamp,
              escaped_loc, guard_risk);
    }
  }

  g_autoptr (SoupMessage) message = soup_message_new ("POST", uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  if (use_access_token) {
    g_autofree gchar *authorization = g_strdup_printf ("Bearer %s",
            access_token);
    soup_message_headers_replace (soup_message_get_request_headers (message),
        "Authorization", authorization);
  }

  g_autoptr (GError) error = NULL;
  g_autoptr (GBytes) body =
      client_session_send_and_read (client, message, &error);
  guint status = soup_message_get_status (message);
  /* #1323: record the response so the last-error accessors report the
   * daemon's code for these calls, as client.h documents. */
  client_store_remote_response (client, status, body);
  if (body == NULL)
    return WYRELOG_E_IO;

  if (status >= 200 && status < 300)
    return WYRELOG_E_OK;
  if (status == 400)
    return WYRELOG_E_INVALID;
  if (status == 401)
    return WYRELOG_E_AUTH;
  if (status == 403)
    return WYRELOG_E_POLICY;
  /*
   * #1044: a sealed tenant answers 409 here, and without this arm it fell
   * through to WYRELOG_E_IO -- which reads as a transport failure, the class
   * a caller retries.  That seeds at this layer the same non-terminating
   * loop the daemon's 409 exists to break, because the retry fails
   * identically forever.
   *
   * POLICY rather than CONFLICT: error.h scopes CONFLICT to an idempotency
   * key already bound to a different mutation, and says it is distinct from
   * POLICY so callers can report a conflict without misclassifying authority
   * failures.  A sealed tenant is an authority state.
   *
   * The service ladder below reaches the same conclusion by a different
   * route: a sealed tenant reaches it too, because
   * service_management_front_door resolves its bearer through the same
   * set_auth_failure_error, but its routes also answer 409 for genuine
   * existence and idempotency conflicts.  A single mapping cannot serve
   * both, so that ladder parses the body's error code and answers POLICY
   * only for tenant_sealed (#1061).  Here the status alone is sufficient,
   * because tenant_sealed is the only 409 these policy routes produce.
   */
  if (status == 409)
    return WYRELOG_E_POLICY;
  return WYRELOG_E_IO;
}

static gboolean
client_service_subject_is_valid (const gchar *subject)
{
  return subject != NULL && g_str_has_prefix (subject, "svc:")
         && credential_part_is_valid (subject)
         && wyl_policy_service_subject_is_valid (subject, strlen (subject));
}

void
wyl_client_clear_last_http_error (WylClient *client)
{
  client->last_http_status = 0;
  client->last_response_complete = FALSE;
  g_clear_pointer (&client->last_error_code, g_free);
}

gboolean
wyl_client_last_response_is_complete (WylClient *client)
{
  return client != NULL && WYL_IS_CLIENT (client)
         && client->last_response_complete;
}

static gboolean
client_service_management_begin (WylClient *client)
{
  if (client == NULL || !WYL_IS_CLIENT (client))
    return FALSE;
  wyl_client_clear_last_http_error (client);
  return TRUE;
}

/* An error code the client keeps: [a-z0-9_], 1 to 127 characters. */
static gboolean
client_error_code_is_well_formed (const gchar *code, gsize len)
{
  if (code == NULL || len == 0 || len > WYL_CLIENT_LAST_ERROR_CODE_MAX_LEN)
    return FALSE;
  for (gsize i = 0; i < len; i++)
    if (!g_ascii_islower ((guchar) code[i])
        && !g_ascii_isdigit ((guchar) code[i]) && code[i] != '_')
      return FALSE;
  return TRUE;
}

/* Drop a stored error code that echoes one of the client's own tokens. */
static void
client_scrub_last_error_code (WylClient *client)
{
  const gchar *secrets[] = {client->access_token, client->refresh_token,
                            client->session_token};
  for (guint i = 0; i < G_N_ELEMENTS (secrets); i++)
    if (client->last_error_code != NULL && secrets[i] != NULL
        && secrets[i][0] != '\0'
        && strstr (client->last_error_code, secrets[i]) != NULL)
      g_clear_pointer (&client->last_error_code, g_free);
}

gchar *
wyl_client_parse_remote_error_code (const gchar *data, gsize size)
{
  if (data == NULL || size == 0
      || size > WYL_CLIENT_ERROR_RESPONSE_SCAN_MAX_LEN)
    return NULL;

  const gchar *cursor = data;
  const gchar *limit = data + size;
#define SKIP_JSON_WS() \
  G_STMT_START { \
    while (cursor < limit && (*cursor == ' ' || *cursor == '\t' \
        || *cursor == '\r' || *cursor == '\n')) \
    cursor++; \
  } G_STMT_END

  SKIP_JSON_WS ();
  if (cursor >= limit || *cursor++ != '{')
    return NULL;
  SKIP_JSON_WS ();
  static const gchar member[] = "\"error\"";
  if ((gsize) (limit - cursor) < sizeof member - 1
      || memcmp (cursor, member, sizeof member - 1) != 0)
    return NULL;
  cursor += sizeof member - 1;
  SKIP_JSON_WS ();
  if (cursor >= limit || *cursor++ != ':')
    return NULL;
  SKIP_JSON_WS ();
  if (cursor >= limit || *cursor++ != '"')
    return NULL;
  const gchar *start = cursor;
  while (cursor < limit && *cursor != '"') {
    if ((gsize) (cursor - start) >= WYL_CLIENT_LAST_ERROR_CODE_MAX_LEN)
      return NULL;
    cursor++;
  }
  const gchar *code_end = cursor;
  if (cursor >= limit || *cursor++ != '"'
      || !client_error_code_is_well_formed (start,
      (gsize) (code_end - start)))
    return NULL;
  SKIP_JSON_WS ();
  if (cursor >= limit || *cursor++ != '}')
    return NULL;
  SKIP_JSON_WS ();
  if (cursor != limit)
    return NULL;

  gchar *code = g_strndup (start, (gsize) (code_end - start));
#undef SKIP_JSON_WS
  return code;
}

static void
client_store_remote_response (WylClient *client, guint status,
    GBytes *body)
{
  client->last_http_status = status;
  client->last_response_complete = body != NULL;
  g_clear_pointer (&client->last_error_code, g_free);
  if ((status >= 200 && status < 300) || body == NULL)
    return;
  gsize size = 0;
  const gchar *data = g_bytes_get_data (body, &size);
  client->last_error_code = wyl_client_parse_remote_error_code (data, size);
  client_scrub_last_error_code (client);
}

static wyrelog_error_t
client_send_service_management_message (WylClient *client,
    SoupMessage *message, GBytes **out_body, guint *out_status)
{
  if (out_body != NULL)
    g_clear_pointer (out_body, g_bytes_unref);
  if (out_status != NULL)
    *out_status = 0;

  g_autoptr (GBytes) body = NULL;
  guint collected_status = 0;
  wyrelog_error_t rc = client_send_message_collect (client, message, &body,
          &collected_status);
  guint status = soup_message_get_status (message);
  if (status == 0)
    status = collected_status;
  client_store_remote_response (client, status, body);
  if (out_status != NULL)
    *out_status = status;
  if (out_body != NULL)
    *out_body = g_steal_pointer (&body);
  return rc;
}

static wyrelog_error_t
client_service_management_request_for_tenant (WylClient *client,
    const gchar *target_tenant, const gchar *method,
    const gchar *path, const gchar *body, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk, GBytes **out_body,
    guint *out_status)
{
  if (out_body != NULL)
    g_clear_pointer (out_body, g_bytes_unref);
  if (out_status != NULL)
    *out_status = 0;
  if (client == NULL || !WYL_IS_CLIENT (client) || method == NULL
      || target_tenant == NULL
      || !wyl_policy_store_tenant_id_is_valid (target_tenant)
      || path == NULL || path[0] != '/' || guard_timestamp < 0
      || guard_loc_class == NULL || guard_risk < 0 || guard_risk > 100
      || !wyl_guard_loc_class_is_valid (guard_loc_class))
    return WYRELOG_E_INVALID;
  g_autofree gchar *base_url = wyl_client_dup_base_url (client);
  g_autofree gchar *auth_tenant = wyl_client_dup_tenant (client);
  g_autofree gchar *access_token = wyl_client_dup_access_token (client);
  if (base_url == NULL || g_strcmp0 (auth_tenant, WYL_TENANT_DEFAULT) != 0
      || access_token == NULL || access_token[0] == '\0')
    return WYRELOG_E_INVALID;
  while (base_url[0] != '\0' && g_str_has_suffix (base_url, "/"))
    base_url[strlen (base_url) - 1] = '\0';
  if (!wyl_client_secret_url_is_canonical_literal_loopback (base_url))
    return WYRELOG_E_INVALID;
  g_autofree gchar *escaped_tenant =
      g_uri_escape_string (target_tenant, NULL, TRUE);
  g_autofree gchar *escaped_loc =
      g_uri_escape_string (guard_loc_class, NULL, TRUE);
  g_autofree gchar *uri = g_strdup_printf
        ("%s%s?tenant=%s&guard_timestamp=%" G_GINT64_FORMAT
          "&guard_loc_class=%s&guard_risk=%" G_GINT64_FORMAT, base_url, path,
          escaped_tenant, guard_timestamp, escaped_loc, guard_risk);
  g_autoptr (SoupMessage) message = soup_message_new (method, uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  if (body != NULL) {
    GBytes *request_body = g_bytes_new (body, strlen (body));
    if (request_body == NULL)
      return WYRELOG_E_NOMEM;
    soup_message_set_request_body_from_bytes (message, "application/json",
        request_body);
    g_bytes_unref (request_body);
  }
  g_autofree gchar *authorization = g_strdup_printf ("Bearer %s",
          access_token);
  soup_message_headers_replace (soup_message_get_request_headers (message),
      "Authorization", authorization);
  g_autoptr (GBytes) response = NULL;
  guint status = 0;
  wyrelog_error_t rc = client_send_service_management_message (client,
          message, &response, &status);
  if (out_status != NULL)
    *out_status = status;
  if (rc != WYRELOG_E_OK)
    return rc;
  if (status < 200 || status >= 300) {
    if (status >= 300 && status < 400) {
      const gchar *location = soup_message_headers_get_one
            (soup_message_get_response_headers (message), "Location");
      g_autofree gchar *origin = location != NULL
          ? g_uri_to_string (soup_message_get_uri (message)) : NULL;
      if (origin == NULL
          || !wyl_client_secret_redirect_is_same_authority (origin, location))
        return WYRELOG_E_IO;
    }
    if (status == 400)
      return WYRELOG_E_INVALID;
    if (status == 401)
      return WYRELOG_E_AUTH;
    if (status == 403)
      return WYRELOG_E_POLICY;
    if (status == 409) {
      /*
       * #1061: unlike the policy ladder, these routes answer 409 from two
       * unrelated sources.  service_principal_exists,
       * service_principal_conflict and service_credential_conflict are
       * genuine conflicts.  The daemon also answers 409 tenant_sealed here,
       * because service_management_front_door resolves its bearer through
       * the shared set_auth_failure_error, and error.h scopes CONFLICT to an
       * idempotency key already bound to a different mutation -- whose
       * recovery, regenerate the key and resubmit, cannot succeed against a
       * sealed tenant.
       *
       * That second case is NOT reachable through this function today, and
       * the arm is deliberate rather than observed: the liveness check is on
       * the bearer's own tenant, this function refuses any client whose
       * tenant is not WYL_TENANT_DEFAULT (above), and sealing the default
       * tenant is refused by wyl_policy_store_set_tenant_sealed_full and
       * pinned by tests/test-policy-store.c.  A sealed *target* answers 404
       * through management_target_is_active, not 409.  The arm exists so the
       * mapping is already correct for a direct HTTP caller and if that
       * tenant restriction is ever lifted; do not cite it as a bug a client
       * can hit today.
       */
      gsize size = 0;
      const gchar *data = response != NULL
          ? g_bytes_get_data (response, &size) : NULL;
      g_autofree gchar *code =
          wyl_client_parse_remote_error_code (data, size);
      if (g_strcmp0 (code, "tenant_sealed") == 0)
        return WYRELOG_E_POLICY;
      return WYRELOG_E_CONFLICT;
    }
    if (status == 404)
      return WYRELOG_E_NOT_FOUND;
    return WYRELOG_E_IO;
  }
  if (out_body != NULL)
    *out_body = g_steal_pointer (&response);
  return WYRELOG_E_OK;
}

static wyrelog_error_t
client_service_management_request (WylClient *client, const gchar *method,
    const gchar *path, const gchar *body, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk, GBytes **out_body,
    guint *out_status)
{
  return client_service_management_request_for_tenant (client,
             WYL_TENANT_DEFAULT, method, path, body, guard_timestamp,
             guard_loc_class, guard_risk, out_body, out_status);
}

wyrelog_error_t
wyl_client_service_principal_create (WylClient *client,
    const gchar *subject_id, const gchar *display_name,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientServicePrincipal *out_principal)
{
  g_autoptr (GString) json = NULL;
  g_autoptr (GBytes) body = NULL;
  gsize body_size = 0;
  const gchar *body_data;
  if (!client_service_management_begin (client))
    return WYRELOG_E_INVALID;
  if (out_principal == NULL || !client_service_subject_is_valid (subject_id)
      || display_name == NULL || display_name[0] == '\0'
      || strlen (display_name) > 4096
      || !g_utf8_validate (display_name, -1, NULL)
      || strchr (display_name, '\n') != NULL
      || strchr (display_name, '\r') != NULL)
    return WYRELOG_E_INVALID;
  wyl_client_service_principal_clear (out_principal);
  json = g_string_new ("{\"subject_id\":");
  if (json == NULL)
    return WYRELOG_E_NOMEM;
  append_json_string (json, subject_id);
  g_string_append (json, ",\"display_name\":");
  append_json_string (json, display_name);
  g_string_append_c (json, '}');
  wyrelog_error_t rc = client_service_management_request (client, "POST",
          "/service-principals", json->str, guard_timestamp, guard_loc_class,
          guard_risk, &body, NULL);
  if (rc != WYRELOG_E_OK)
    return rc;
  body_data = g_bytes_get_data (body, &body_size);
  return wyl_client_service_principal_decode (body_data, body_size,
             out_principal);
}

wyrelog_error_t
wyl_client_service_principal_list (WylClient *client, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk,
    WylClientServicePrincipalList *out_principals)
{
  g_autoptr (GBytes) body = NULL;
  gsize body_size = 0;
  const gchar *body_data;
  if (!client_service_management_begin (client))
    return WYRELOG_E_INVALID;
  if (out_principals == NULL)
    return WYRELOG_E_INVALID;
  wyl_client_service_principal_list_clear (out_principals);
  wyrelog_error_t rc = client_service_management_request (client, "GET",
          "/service-principals", NULL, guard_timestamp, guard_loc_class,
          guard_risk, &body, NULL);
  if (rc != WYRELOG_E_OK)
    return rc;
  body_data = g_bytes_get_data (body, &body_size);
  return wyl_client_service_principal_list_decode (body_data, body_size,
             out_principals);
}

wyrelog_error_t
wyl_client_service_management_authority_arm (WylClient *client,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk)
{
  g_autoptr (GBytes) body = NULL;
  gsize body_size = 0;
  if (!client_service_management_begin (client))
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = client_service_management_request (client, "POST",
          "/service-management-authority/arm", NULL, guard_timestamp,
          guard_loc_class, guard_risk, &body, NULL);
  if (rc != WYRELOG_E_OK)
    return rc;
  const gchar *body_data = g_bytes_get_data (body, &body_size);
  gboolean ok = FALSE;
  if (!parse_simple_json_bool_member (body_data, body_size, "ok", &ok) || !ok)
    return WYRELOG_E_IO;
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_client_service_principal_disable_with_request_id (WylClient *client,
    const gchar *subject_id, const gchar *request_id, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk,
    WylClientServicePrincipal *out_principal)
{
  g_autofree gchar *escaped = NULL;
  g_autofree gchar *path = NULL;
  g_autoptr (GString) json = NULL;
  g_autoptr (GBytes) response = NULL;
  gsize response_size = 0;
  const gchar *response_data = NULL;
  if (!client_service_management_begin (client))
    return WYRELOG_E_INVALID;
  if (!client_service_subject_is_valid (subject_id)
      || !wyl_request_id_is_canonical (request_id) || out_principal == NULL)
    return WYRELOG_E_INVALID;
  wyl_client_service_principal_clear (out_principal);
  escaped = g_uri_escape_string (subject_id, NULL, TRUE);
  path = g_strdup_printf ("/service-principals/%s/disable", escaped);
  json = g_string_new ("{\"version\":\"1\",\"request_id\":");
  if (json == NULL)
    return WYRELOG_E_NOMEM;
  append_json_string (json, request_id);
  g_string_append_c (json, '}');
  wyrelog_error_t rc = client_service_management_request (client, "POST",
          path, json->str, guard_timestamp, guard_loc_class, guard_risk, &response,
          NULL);
  if (rc != WYRELOG_E_OK)
    return rc;
  response_data = g_bytes_get_data (response, &response_size);
  return wyl_client_service_principal_decode (response_data, response_size,
             out_principal);
}

wyrelog_error_t
wyl_client_service_principal_disable (WylClient *client,
    const gchar *subject_id, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk)
{
  if (!client_service_management_begin (client)
      || !client_service_subject_is_valid (subject_id))
    return WYRELOG_E_INVALID;
  gchar request_id[WYL_REQUEST_ID_STRING_BUF];
  wyrelog_error_t rc = wyl_request_id_new (request_id, sizeof request_id);
  if (rc != WYRELOG_E_OK)
    return rc;
  WylClientServicePrincipal principal = { 0 };
  rc = wyl_client_service_principal_disable_with_request_id (client,
          subject_id, request_id, guard_timestamp, guard_loc_class, guard_risk,
          &principal);
  wyl_client_service_principal_clear (&principal);
  return rc;
}

static gboolean
client_service_credential_id_is_valid (const gchar *credential_id)
{
  return credential_id != NULL
         && wyl_service_credential_id_is_canonical (credential_id,
             strlen (credential_id));
}

static gboolean
client_service_request_id_is_valid (const gchar *request_id)
{
  return wyl_request_id_is_canonical (request_id);
}

static gboolean
client_secret_transport_is_safe (WylClient *client)
{
  g_autofree gchar *base_url = NULL;
  if (client == NULL || !WYL_IS_CLIENT (client))
    return FALSE;
  base_url = wyl_client_dup_base_url (client);
  if (base_url == NULL)
    return FALSE;
  while (base_url[0] != '\0' && g_str_has_suffix (base_url, "/"))
    base_url[strlen (base_url) - 1] = '\0';
  return wyl_client_secret_url_is_canonical_literal_loopback (base_url);
}

static wyrelog_error_t
client_decode_handoff_receipt (GBytes *body,
    WylClientServiceCredentialHandoffReceipt *out_receipt)
{
  gsize body_size = 0;
  const guint8 *body_data =
      body != NULL ? g_bytes_get_data (body, &body_size) : NULL;
  if (body_data == NULL || body_size == 0)
    return WYRELOG_E_INVALID;
  return wyl_client_service_credential_handoff_receipt_decode
           ((const gchar *) body_data, body_size, out_receipt);
}

static wyrelog_error_t
client_decode_token_result (GBytes *body, WylClientServiceTokenResult *out)
{
  gsize body_size = 0;
  const guint8 *body_data =
      body != NULL ? g_bytes_get_data (body, &body_size) : NULL;
  guint8 *copy = NULL;
  wyrelog_error_t rc;
  if (body_data == NULL || body_size == 0)
    return WYRELOG_E_INVALID;
  copy = g_memdup2 (body_data, body_size);
  if (copy == NULL)
    return WYRELOG_E_NOMEM;
  rc = wyl_client_service_token_result_decode ((const gchar *) copy,
          body_size, out);
  sodium_memzero (copy, body_size);
  g_free (copy);
  return rc;
}

static gboolean
client_service_secret_is_valid (const WylClientSensitiveText *secret)
{
  static const gchar allowed[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  if (secret == NULL || secret->text == NULL
      || secret->len != WYL_SERVICE_CREDENTIAL_SECRET_TEXT_LEN)
    return FALSE;
  for (gsize i = 0; i < secret->len; i++)
    if (secret->text[i] == 0 || strchr (allowed, secret->text[i]) == NULL)
      return FALSE;
  return TRUE;
}

wyrelog_error_t
wyl_client_service_credential_get_for_tenant (WylClient *client,
    const gchar *credential_id, const gchar *target_tenant,
    gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk,
    WylClientServiceCredential *out_credential)
{
  g_autofree gchar *escaped = NULL;
  g_autofree gchar *path = NULL;
  g_autoptr (GBytes) body = NULL;
  gsize body_size = 0;
  const gchar *body_data;
  if (!client_service_management_begin (client))
    return WYRELOG_E_INVALID;
  if (out_credential == NULL
      || !client_service_credential_id_is_valid (credential_id))
    return WYRELOG_E_INVALID;
  wyl_client_service_credential_clear (out_credential);
  escaped = g_uri_escape_string (credential_id, NULL, TRUE);
  path = g_strdup_printf ("/service-credentials/%s", escaped);
  wyrelog_error_t rc = client_service_management_request_for_tenant (client,
          target_tenant, "GET", path, NULL, guard_timestamp, guard_loc_class,
          guard_risk, &body, NULL);
  if (rc != WYRELOG_E_OK)
    return rc;
  body_data = g_bytes_get_data (body, &body_size);
  return wyl_client_service_credential_decode (body_data, body_size,
             out_credential);
}

wyrelog_error_t
wyl_client_service_credential_get (WylClient *client,
    const gchar *credential_id, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk,
    WylClientServiceCredential *out_credential)
{
  return wyl_client_service_credential_get_for_tenant (client, credential_id,
             WYL_TENANT_DEFAULT, guard_timestamp, guard_loc_class, guard_risk,
             out_credential);
}

wyrelog_error_t
wyl_client_service_credential_list_for_tenant (WylClient *client,
    const gchar *subject_id, const gchar *target_tenant,
    gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk,
    WylClientServiceCredentialList *out_credentials)
{
  g_autofree gchar *escaped = NULL;
  g_autofree gchar *path = NULL;
  g_autoptr (GBytes) body = NULL;
  gsize body_size = 0;
  const gchar *body_data;
  if (!client_service_management_begin (client))
    return WYRELOG_E_INVALID;
  if (out_credentials == NULL || !client_service_subject_is_valid (subject_id))
    return WYRELOG_E_INVALID;
  wyl_client_service_credential_list_clear (out_credentials);
  escaped = g_uri_escape_string (subject_id, NULL, TRUE);
  path = g_strdup_printf ("/service-principals/%s/credentials", escaped);
  wyrelog_error_t rc = client_service_management_request_for_tenant (client,
          target_tenant, "GET", path, NULL, guard_timestamp, guard_loc_class,
          guard_risk, &body, NULL);
  if (rc != WYRELOG_E_OK)
    return rc;
  body_data = g_bytes_get_data (body, &body_size);
  return wyl_client_service_credential_list_decode (body_data, body_size,
             out_credentials);
}

wyrelog_error_t
wyl_client_service_credential_list (WylClient *client,
    const gchar *subject_id, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk,
    WylClientServiceCredentialList *out_credentials)
{
  return wyl_client_service_credential_list_for_tenant (client, subject_id,
             WYL_TENANT_DEFAULT, guard_timestamp, guard_loc_class, guard_risk,
             out_credentials);
}

wyrelog_error_t
wyl_client_service_credential_revoke_for_tenant (WylClient *client,
    const gchar *credential_id, const gchar *request_id,
    const gchar *target_tenant,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientServiceCredential *out_credential)
{
  g_autofree gchar *escaped = NULL;
  g_autofree gchar *path = NULL;
  g_autoptr (GString) json = NULL;
  g_autoptr (GBytes) body = NULL;
  gsize body_size = 0;
  const gchar *body_data;
  if (!client_service_management_begin (client))
    return WYRELOG_E_INVALID;
  if (out_credential == NULL || !client_service_credential_id_is_valid
        (credential_id) || !client_service_request_id_is_valid (request_id))
    return WYRELOG_E_INVALID;
  wyl_client_service_credential_clear (out_credential);
  escaped = g_uri_escape_string (credential_id, NULL, TRUE);
  path = g_strdup_printf ("/service-credentials/%s", escaped);
  json = g_string_new ("{\"version\":\"1\",\"request_id\":");
  if (json == NULL)
    return WYRELOG_E_NOMEM;
  append_json_string (json, request_id);
  g_string_append_c (json, '}');
  wyrelog_error_t rc = client_service_management_request_for_tenant (client,
          target_tenant, "DELETE", path, json->str, guard_timestamp,
          guard_loc_class, guard_risk, &body, NULL);
  if (rc != WYRELOG_E_OK)
    return rc;
  body_data = g_bytes_get_data (body, &body_size);
  return wyl_client_service_credential_decode (body_data, body_size,
             out_credential);
}

wyrelog_error_t
wyl_client_service_credential_revoke (WylClient *client,
    const gchar *credential_id, const gchar *request_id,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientServiceCredential *out_credential)
{
  return wyl_client_service_credential_revoke_for_tenant (client,
             credential_id, request_id, WYL_TENANT_DEFAULT, guard_timestamp,
             guard_loc_class, guard_risk, out_credential);
}

wyrelog_error_t
wyl_client_service_credential_issue (WylClient *client,
    const WylClientServiceCredentialIssueRequest *request,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientServiceCredentialHandoffReceipt *out_receipt)
{
  g_autofree gchar *escaped_subject = NULL;
  g_autoptr (GString) json = NULL;
  g_autofree gchar *path = NULL;
  g_autoptr (GBytes) body = NULL;
  if (!client_service_management_begin (client))
    return WYRELOG_E_INVALID;
  if (out_receipt == NULL || request == NULL
      || !client_service_subject_is_valid (request->subject_id)
      || request->tenant_id == NULL || request->tenant_id[0] == '\0'
      || !client_service_request_id_is_valid (request->request_id)
      || !wyl_service_credential_operation_destination_is_valid
        (request->destination)
      || request->expires_at_us <= 0
      /* The receipt is non-secret, but the daemon still enforces a
       * loopback-only transport for issue, so keep the client fail-fast. */
      || !client_secret_transport_is_safe (client))
    return WYRELOG_E_INVALID;
  wyl_client_service_credential_handoff_receipt_clear (out_receipt);
  escaped_subject = g_uri_escape_string (request->subject_id, NULL, TRUE);
  path = g_strdup_printf ("/service-principals/%s/credentials",
          escaped_subject);
  json = g_string_new ("{\"version\":\"1\",\"tenant\":");
  if (json == NULL)
    return WYRELOG_E_NOMEM;
  append_json_string (json, request->tenant_id);
  g_string_append (json, ",\"request_id\":");
  append_json_string (json, request->request_id);
  g_string_append (json, ",\"destination\":");
  append_json_string (json, request->destination);
  g_string_append_printf (json, ",\"expires_at_us\":\"%" G_GINT64_FORMAT "\"}",
      request->expires_at_us);
  wyrelog_error_t rc = client_service_management_request_for_tenant (client,
          request->tenant_id, "POST", path, json->str, guard_timestamp,
          guard_loc_class, guard_risk, &body, NULL);
  if (rc != WYRELOG_E_OK)
    return rc;
  return client_decode_handoff_receipt (body, out_receipt);
}

wyrelog_error_t
wyl_client_service_credential_rotate_for_tenant (WylClient *client,
    const gchar *credential_id, const gchar *request_id,
    const gchar *destination, gint64 expires_at_us,
    const gchar *target_tenant, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk,
    WylClientServiceCredentialHandoffReceipt *out_receipt)
{
  g_autofree gchar *escaped = NULL;
  g_autofree gchar *path = NULL;
  g_autoptr (GString) json = NULL;
  g_autoptr (GBytes) body = NULL;
  if (!client_service_management_begin (client))
    return WYRELOG_E_INVALID;
  if (out_receipt == NULL || !client_service_credential_id_is_valid
        (credential_id) || !client_service_request_id_is_valid (request_id)
      || !wyl_service_credential_operation_destination_is_valid (destination)
      || expires_at_us <= 0
      /* The receipt is non-secret, but the daemon still enforces a
       * loopback-only transport for rotate, so keep the client fail-fast. */
      || !client_secret_transport_is_safe (client))
    return WYRELOG_E_INVALID;
  wyl_client_service_credential_handoff_receipt_clear (out_receipt);
  escaped = g_uri_escape_string (credential_id, NULL, TRUE);
  path = g_strdup_printf ("/service-credentials/%s/rotate", escaped);
  json = g_string_new ("{\"version\":\"1\",\"request_id\":");
  if (json == NULL)
    return WYRELOG_E_NOMEM;
  append_json_string (json, request_id);
  g_string_append (json, ",\"destination\":");
  append_json_string (json, destination);
  g_string_append_printf (json, ",\"expires_at_us\":\"%" G_GINT64_FORMAT "\"}",
      expires_at_us);
  wyrelog_error_t rc = client_service_management_request_for_tenant (client,
          target_tenant, "POST", path, json->str, guard_timestamp,
          guard_loc_class, guard_risk, &body, NULL);
  if (rc != WYRELOG_E_OK)
    return rc;
  return client_decode_handoff_receipt (body, out_receipt);
}

wyrelog_error_t
wyl_client_service_credential_rotate (WylClient *client,
    const gchar *credential_id, const gchar *request_id,
    const gchar *destination, gint64 expires_at_us, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk,
    WylClientServiceCredentialHandoffReceipt *out_receipt)
{
  return wyl_client_service_credential_rotate_for_tenant (client,
             credential_id, request_id, destination, expires_at_us,
             WYL_TENANT_DEFAULT, guard_timestamp, guard_loc_class, guard_risk,
             out_receipt);
}

static wyrelog_error_t
client_token_exchange (WylClient *client, gboolean data_credential,
    const WylClientServiceTokenRequest *request,
    WylClientServiceTokenResult *out_result)
{
  if (client != NULL && WYL_IS_CLIENT (client))
    wyl_client_clear_last_http_error (client);
  g_autofree gchar *base_url = NULL;
  g_autofree gchar *uri = NULL;
  g_autoptr (SoupMessage) message = NULL;
  g_autoptr (GString) json = NULL;
  g_autoptr (GBytes) request_body = NULL;
  g_autoptr (GBytes) response = NULL;
  g_autofree gchar *secret_text = NULL;
  guint status = 0;
  if (out_result == NULL || request == NULL
      || request->credential_id == NULL
      || !(data_credential
      ? wyl_data_credential_id_is_canonical (request->credential_id, strlen (request->credential_id))
      : client_service_credential_id_is_valid (request->credential_id))
      || !client_service_secret_is_valid (request->credential_secret))
    return WYRELOG_E_INVALID;
  wyl_client_service_token_result_clear (out_result);
  if (client == NULL || !WYL_IS_CLIENT (client))
    return WYRELOG_E_INVALID;
  base_url = wyl_client_dup_base_url (client);
  if (base_url == NULL)
    return WYRELOG_E_INVALID;
  while (base_url[0] != '\0' && g_str_has_suffix (base_url, "/"))
    base_url[strlen (base_url) - 1] = '\0';
  if (!(data_credential ? wyl_client_human_url_is_allowed (base_url, client->allow_remote_http)
      : wyl_client_secret_url_is_canonical_literal_loopback (base_url)))
    return WYRELOG_E_INVALID;
  uri = g_strdup_printf ("%s/auth/service-token", base_url);
  if (uri == NULL)
    return WYRELOG_E_NOMEM;
  message = soup_message_new ("POST", uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  if (data_credential)
    g_object_set_data (G_OBJECT (message), "wyl-data-operation", GINT_TO_POINTER (TRUE));
  json = g_string_new ("{\"credential_id\":");
  if (json == NULL)
    return WYRELOG_E_NOMEM;
  secret_text = g_strndup (request->credential_secret->text,
          request->credential_secret->len);
  if (secret_text == NULL) {
    g_string_free (g_steal_pointer (&json), TRUE);
    return WYRELOG_E_NOMEM;
  }
  secret_text[request->credential_secret->len] = '\0';
  append_json_string (json, request->credential_id);
  g_string_append (json, ",\"credential_secret\":");
  append_json_string (json, secret_text);
  g_string_append_c (json, '}');
  sodium_memzero (secret_text, request->credential_secret->len + 1);
  g_clear_pointer (&secret_text, g_free);
  gsize json_len = json->len;
  gpointer body_data = g_memdup2 (json->str, json_len);
  ClientSecretBytes *body_owner = NULL;
  if (body_data == NULL) {
    sodium_memzero (json->str, json->len);
    g_string_free (g_steal_pointer (&json), TRUE);
    return WYRELOG_E_NOMEM;
  }
  body_owner = g_new (ClientSecretBytes, 1);
  if (body_owner == NULL) {
    sodium_memzero (body_data, json_len);
    g_free (body_data);
    sodium_memzero (json->str, json->len);
    g_string_free (g_steal_pointer (&json), TRUE);
    return WYRELOG_E_NOMEM;
  }
  body_owner->data = body_data;
  body_owner->size = json_len;
  request_body = g_bytes_new_with_free_func (body_data, json_len,
          client_secret_bytes_free, body_owner);
  if (request_body == NULL) {
    client_secret_bytes_free (body_owner);
    sodium_memzero (json->str, json->len);
    g_string_free (g_steal_pointer (&json), TRUE);
    return WYRELOG_E_NOMEM;
  }
  soup_message_set_request_body_from_bytes (message, "application/json",
      request_body);
  sodium_memzero (json->str, json->len);
  g_string_free (g_steal_pointer (&json), TRUE);
  if (data_credential) {
    gchar *response_data = NULL;
    gsize response_size = 0;
    if (client_data_credential_send (client, message, 16 * 1024,
        &response_data, &response_size) != WYRELOG_E_OK)
      return WYRELOG_E_IO;
    status = client->last_http_status;
    if (response_data != NULL) {
      ClientSecretBytes *response_owner = g_new (ClientSecretBytes, 1);
      response_owner->data = response_data;
      response_owner->size = response_size + 1;
      response = g_bytes_new_with_free_func (response_data, response_size,
              client_secret_bytes_free, response_owner);
    }
    client_store_remote_response (client, status, response);
  } else if (client_send_message_collect (client, message, &response, &status) != WYRELOG_E_OK) {
    return WYRELOG_E_IO;
  }
  client->last_http_status = status;
  if (client->last_error_code != NULL) {
    gsize code_len = strlen (client->last_error_code);
    gsize secret_len = request->credential_secret->len;
    /* SensitiveText is length-delimited and need not be NUL-terminated. */
    for (gsize offset = 0; offset + secret_len <= code_len; offset++) {
      if (memcmp (client->last_error_code + offset,
          request->credential_secret->text, secret_len) == 0) {
        g_clear_pointer (&client->last_error_code, g_free);
        break;
      }
    }
  }
  if (status < 200 || status >= 300) {
    if (status >= 300 && status < 400) {
      const gchar *location = soup_message_headers_get_one
            (soup_message_get_response_headers (message), "Location");
      g_autofree gchar *origin = location != NULL
          ? g_uri_to_string (soup_message_get_uri (message)) : NULL;
      if (origin == NULL
          || !wyl_client_secret_redirect_is_same_authority (origin, location))
        return WYRELOG_E_IO;
    }
    if (status == 400)
      return WYRELOG_E_INVALID;
    if (status == 401 || status == 403)
      return WYRELOG_E_AUTH;
    if (status == 429)
      return WYRELOG_E_IO;
    return WYRELOG_E_IO;
  }
  return client_decode_token_result (response, out_result);
}

wyrelog_error_t
wyl_client_service_token_exchange (WylClient *client,
    const WylClientServiceTokenRequest *request, WylClientServiceTokenResult *out_result)
{
  return client_token_exchange (client, FALSE, request, out_result);
}

wyrelog_error_t
wyl_client_data_token_exchange (WylClient *client,
    const WylClientServiceTokenRequest *request, WylClientServiceTokenResult *out_result)
{
  return client_token_exchange (client, TRUE, request, out_result);
}

wyrelog_error_t
wyl_client_policy_permission_grant (WylClient *client, const gchar *subject,
    const gchar *perm, const gchar *scope, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk)
{
  return client_policy_mutation_request (client, "policy/permissions/grant",
             subject, "perm", perm, scope, NULL, guard_timestamp, guard_loc_class,
             guard_risk);
}

wyrelog_error_t
wyl_client_policy_permission_revoke (WylClient *client, const gchar *subject,
    const gchar *perm, const gchar *scope, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk)
{
  return client_policy_mutation_request (client, "policy/permissions/revoke",
             subject, "perm", perm, scope, NULL, guard_timestamp, guard_loc_class,
             guard_risk);
}

wyrelog_error_t
wyl_client_policy_permission_transition (WylClient *client,
    const gchar *subject, const gchar *perm, const gchar *scope,
    const gchar *event, gint64 guard_timestamp, const gchar *guard_loc_class,
    gint64 guard_risk)
{
  if (event == NULL) {
    /* Refused before the shared helper, which would clear diagnostics. */
    if (client != NULL && WYL_IS_CLIENT (client))
      wyl_client_clear_last_http_error (client);
    return WYRELOG_E_INVALID;
  }
  return client_policy_mutation_request (client,
             "policy/permissions/transition", subject, "perm", perm, scope, event,
             guard_timestamp, guard_loc_class, guard_risk);
}

wyrelog_error_t
wyl_client_policy_role_grant (WylClient *client, const gchar *subject,
    const gchar *role, const gchar *scope, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk)
{
  return client_policy_mutation_request (client, "policy/roles/grant",
             subject, "role", role, scope, NULL, guard_timestamp, guard_loc_class,
             guard_risk);
}

wyrelog_error_t
wyl_client_policy_role_revoke (WylClient *client, const gchar *subject,
    const gchar *role, const gchar *scope, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk)
{
  return client_policy_mutation_request (client, "policy/roles/revoke",
             subject, "role", role, scope, NULL, guard_timestamp, guard_loc_class,
             guard_risk);
}

static gchar *
parse_simple_json_string_member (const gchar *data, gsize size,
    const gchar *member)
{
  if (data == NULL || member == NULL)
    return NULL;
  g_autofree gchar *needle = g_strdup_printf ("\"%s\":\"", member);
  const gchar *start = g_strstr_len (data, (gssize) size, needle);
  if (start == NULL)
    return NULL;
  start += strlen (needle);
  const gchar *end = start;
  const gchar *limit = data + size;
  while (end < limit && *end != '"') {
    if (*end == '\\')
      return NULL;
    end++;
  }
  if (end >= limit)
    return NULL;
  return g_strndup (start, (gsize) (end - start));
}

static gboolean
parse_simple_json_bool_member (const gchar *data, gsize size,
    const gchar *member, gboolean *out_value)
{
  if (data == NULL || member == NULL || out_value == NULL)
    return FALSE;
  g_autofree gchar *needle = g_strdup_printf ("\"%s\":", member);
  const gchar *start = g_strstr_len (data, (gssize) size, needle);
  if (start == NULL)
    return FALSE;
  start += strlen (needle);
  gsize remaining = (gsize) (data + size - start);
  if (remaining >= strlen ("true") && strncmp (start, "true",
      strlen ("true")) == 0) {
    *out_value = TRUE;
    return TRUE;
  }
  if (remaining >= strlen ("false") && strncmp (start, "false",
      strlen ("false")) == 0) {
    *out_value = FALSE;
    return TRUE;
  }
  return FALSE;
}

/*
 * #1331: the fact paths read "error" with the lenient member scan, because
 * a fact forget 500 carries purge fields beside it.  Hold the code to the
 * same rules as client_store_remote_response so that wyctl never prints
 * control characters, an unbounded string or a credential; a code that
 * fails is dropped and the caller falls back to its own wording.
 */
static void
client_store_fact_error_code (WylClient *client, const gchar *data,
    gsize size)
{
  g_clear_pointer (&client->last_error_code, g_free);
  g_autofree gchar *code = parse_simple_json_string_member (data, size,
          "error");
  if (code == NULL || !client_error_code_is_well_formed (code, strlen (code)))
    return;
  client->last_error_code = g_steal_pointer (&code);
  client_scrub_last_error_code (client);
}

/* As client_send_fact_message(), and on an error status also hands the
 * response body to @out_error_body when it is not NULL. */
static wyrelog_error_t
client_send_fact_message_full (WylClient *client, SoupMessage *message,
    GBytes **out_body, GBytes **out_error_body)
{
  if (out_body != NULL)
    g_clear_pointer (out_body, g_bytes_unref);
  if (out_error_body != NULL)
    g_clear_pointer (out_error_body, g_bytes_unref);
  if (client == NULL || !WYL_IS_CLIENT (client) || message == NULL)
    return WYRELOG_E_INVALID;
  wyl_client_clear_last_http_error (client);

  g_autoptr (GError) error = NULL;
  GBytes *body = client_session_send_and_read (client, message, &error);
  if (body == NULL)
    return WYRELOG_E_IO;

  guint status = soup_message_get_status (message);
  client->last_http_status = status;
  if (status >= 200 && status < 300) {
    if (out_body != NULL)
      *out_body = body;
    else
      g_bytes_unref (body);
    return WYRELOG_E_OK;
  }

  gsize size = 0;
  const gchar *data = g_bytes_get_data (body, &size);
  client_store_fact_error_code (client, data, size);
  if (out_error_body != NULL)
    *out_error_body = body;
  else
    g_bytes_unref (body);
  if (status == 400)
    return WYRELOG_E_INVALID;
  if (status == 401)
    return WYRELOG_E_AUTH;
  if (status == 403 || status == 409)
    return WYRELOG_E_POLICY;
  return WYRELOG_E_IO;
}

static wyrelog_error_t
client_send_fact_message (WylClient *client, SoupMessage *message,
    GBytes **out_body)
{
  return client_send_fact_message_full (client, message, out_body, NULL);
}

static wyrelog_error_t client_fact_prepare (WylClient *client,
    const gchar *tenant, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk, gchar **out_base_url,
    gchar **out_access_token, gchar **out_session_token);
static void client_fact_attach_auth (SoupMessage *message,
    const gchar *access_token);
static gchar *client_fact_guard_query (const gchar *tenant,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    const gchar *session_token);
static gboolean client_guard_args_are_valid (gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk);

static gboolean
parse_simple_json_uint64_member (const gchar *data, gsize size,
    const gchar *member, guint64 *out_value)
{
  if (data == NULL || member == NULL || out_value == NULL)
    return FALSE;
  g_autofree gchar *needle = g_strdup_printf ("\"%s\":", member);
  const gchar *start = g_strstr_len (data, (gssize) size, needle);
  if (start == NULL)
    return FALSE;
  start += strlen (needle);
  const gchar *limit = data + size;
  while (start < limit && g_ascii_isspace (*start))
    start++;
  if (start == limit || !g_ascii_isdigit (*start))
    return FALSE;
  g_autofree gchar *number = g_strndup (start, (gsize) (limit - start));
  errno = 0;
  gchar *end = NULL;
  guint64 value = g_ascii_strtoull (number, &end, 10);
  if (errno != 0 || end == number ||
      (*end != ',' && *end != '}' && !g_ascii_isspace (*end)))
    return FALSE;
  *out_value = value;
  return TRUE;
}

static gboolean
parse_simple_json_int64_member (const gchar *data, gsize size,
    const gchar *member, gint64 *out_value)
{
  if (data == NULL || member == NULL || out_value == NULL)
    return FALSE;
  g_autofree gchar *needle = g_strdup_printf ("\"%s\":", member);
  const gchar *start = g_strstr_len (data, (gssize) size, needle);
  if (start == NULL)
    return FALSE;
  start += strlen (needle);
  const gchar *limit = data + size;
  while (start < limit && g_ascii_isspace (*start))
    start++;
  if (start == limit)
    return FALSE;
  g_autofree gchar *number = g_strndup (start, (gsize) (limit - start));
  errno = 0;
  gchar *end = NULL;
  gint64 value = g_ascii_strtoll (number, &end, 10);
  if (errno != 0 || end == number
      || (*end != ',' && *end != '}' && !g_ascii_isspace (*end)))
    return FALSE;
  *out_value = value;
  return TRUE;
}

void
wyl_client_fact_quota_status_clear (WylClientFactQuotaStatus *status)
{
  if (status == NULL)
    return;
  g_clear_pointer (&status->tenant_id, g_free);
  *status = (WylClientFactQuotaStatus) { 0 };
}

static wyrelog_error_t
client_fact_quota_decode (const gchar *data, gsize size,
    const gchar *expected_tenant, WylClientFactQuotaStatus *out_status)
{
  g_autofree gchar *tenant = parse_simple_json_string_member (data, size,
          "tenant_id");
  g_autofree gchar *dimension = parse_simple_json_string_member (data, size,
          "dimension");
  guint64 committed = 0, pending = 0, hard_limit = 0;
  if (g_strcmp0 (tenant, expected_tenant) != 0 ||
      g_strcmp0 (dimension, "graph_count") != 0 ||
      !parse_simple_json_uint64_member (data, size, "committed", &committed) ||
      !parse_simple_json_uint64_member (data, size, "pending", &pending))
    return WYRELOG_E_IO;
  g_autofree gchar *limit_needle = g_strdup ("\"limit\":");
  const gchar *limit = g_strstr_len (data, (gssize) size, limit_needle);
  if (limit == NULL)
    return WYRELOG_E_IO;
  limit += strlen (limit_needle);
  if ((gsize) (data + size - limit) >= strlen ("null") &&
      strncmp (limit, "null", strlen ("null")) == 0) {
    out_status->has_limit = FALSE;
  } else {
    if (!parse_simple_json_uint64_member (data, size, "limit", &hard_limit))
      return WYRELOG_E_IO;
    out_status->has_limit = TRUE;
    out_status->hard_limit = hard_limit;
  }
  out_status->tenant_id = g_steal_pointer (&tenant);
  out_status->committed = committed;
  out_status->pending = pending;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
client_fact_quota_request (WylClient *client, const gchar *tenant,
    gboolean configure, guint64 hard_limit, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk,
    WylClientFactQuotaStatus *out_status)
{
  if (out_status == NULL || (configure && hard_limit > G_MAXINT64))
    return WYRELOG_E_INVALID;
  wyl_client_fact_quota_status_clear (out_status);
  g_autofree gchar *base_url = NULL;
  g_autofree gchar *access_token = NULL;
  g_autofree gchar *session_token = NULL;
  wyrelog_error_t rc = client_fact_prepare (client, tenant, guard_timestamp,
          guard_loc_class, guard_risk, &base_url, &access_token,
          &session_token);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *guard_query = client_fact_guard_query (tenant,
          guard_timestamp, guard_loc_class, guard_risk,
          access_token != NULL && access_token[0] != '\0' ? NULL : session_token);
  g_autofree gchar *uri = configure
      ? g_strdup_printf ("%s/facts/quota?%s&limit=%" G_GUINT64_FORMAT,
          base_url, guard_query, hard_limit)
      : g_strdup_printf ("%s/facts/quota?%s", base_url, guard_query);
  g_autoptr (SoupMessage) message = soup_message_new (configure ? "POST" : "GET",
          uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  client_fact_attach_auth (message, access_token);
  g_autoptr (GBytes) body = NULL;
  rc = client_send_fact_message (client, message, &body);
  if (rc != WYRELOG_E_OK) {
    if (rc == WYRELOG_E_POLICY && client->last_http_status == 409
        && g_strcmp0 (client->last_error_code,
        "fact_quota_limit_below_usage") == 0)
      return WYRELOG_E_CONFLICT;
    if (client->last_http_status == 429)
      return WYRELOG_E_BUSY;
    return rc;
  }
  gsize size = 0;
  const gchar *data = g_bytes_get_data (body, &size);
  return client_fact_quota_decode (data, size, tenant, out_status);
}

wyrelog_error_t
wyl_client_fact_quota_status (WylClient *client, const gchar *tenant,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientFactQuotaStatus *out_status)
{
  return client_fact_quota_request (client, tenant, FALSE, 0,
             guard_timestamp, guard_loc_class, guard_risk, out_status);
}

wyrelog_error_t
wyl_client_fact_quota_configure (WylClient *client, const gchar *tenant,
    guint64 hard_limit, gint64 guard_timestamp, const gchar *guard_loc_class,
    gint64 guard_risk, WylClientFactQuotaStatus *out_status)
{
  return client_fact_quota_request (client, tenant, TRUE, hard_limit,
             guard_timestamp, guard_loc_class, guard_risk, out_status);
}

void
wyl_client_fact_restore_result_clear (WylClientFactRestoreResult *result)
{
  if (result == NULL)
    return;
  g_clear_pointer (&result->tenant_id, g_free);
  g_clear_pointer (&result->graph_id, g_free);
  g_clear_pointer (&result->operation_uuid, g_free);
  g_clear_pointer (&result->state_name, g_free);
  g_clear_pointer (&result->failure_code, g_free);
  *result = (WylClientFactRestoreResult) { 0 };
}

static wyrelog_error_t
client_fact_restore_request (WylClient *client,
    const WylClientFactRestoreRequest *request, const gchar *operation,
    gboolean mutation, WylClientFactRestoreResult *out_result)
{
  if (out_result == NULL || request == NULL)
    return WYRELOG_E_INVALID;
  wyl_client_fact_restore_result_clear (out_result);
  gboolean graph_scope = request->scope == WYL_CLIENT_FACT_RESTORE_SCOPE_GRAPH;
  if ((!graph_scope && request->scope != WYL_CLIENT_FACT_RESTORE_SCOPE_TENANT)
      || request->tenant_id == NULL || request->tenant_id[0] == '\0'
      || (graph_scope ? request->graph_id == NULL || request->graph_id[0] == '\0'
          : request->graph_id != NULL)
      || !client_guard_args_are_valid (request->guard_timestamp,
      request->guard_loc_class, request->guard_risk))
    return WYRELOG_E_INVALID;
  gboolean needs_op = g_strcmp0 (operation, "dry-run") != 0;
  gboolean force_clear = g_strcmp0 (operation, "force-clear") == 0;
  gboolean bundle_op = g_strcmp0 (operation, "status") != 0
      && g_strcmp0 (operation, "abort") != 0
      && g_strcmp0 (operation, "resume") != 0 && !force_clear;
  wyl_id_t parsed_id = WYL_ID_NIL;
  if ((needs_op && (request->operation_uuid == NULL
      || strlen (request->operation_uuid) != WYL_ID_STRING_LEN
      || wyl_id_parse (request->operation_uuid, &parsed_id) != WYRELOG_E_OK))
      || (bundle_op && (request->bundle_path == NULL
      || request->bundle_path[0] == '\0'
      || request->trusted_manifest_sha256 == NULL
      || strlen (request->trusted_manifest_sha256) != 64))
      || ((g_strcmp0 (operation, "prepare") == 0
      || g_strcmp0 (operation, "commit") == 0
      || g_strcmp0 (operation, "resume") == 0
      || g_strcmp0 (operation, "abort") == 0 || force_clear)
      && request->expected_revision == 0)
      || (force_clear && (graph_scope || !request->confirmed)))
    return WYRELOG_E_INVALID;
  if (bundle_op)
    for (const gchar *p = request->trusted_manifest_sha256; *p != '\0'; p++)
      if (!g_ascii_isxdigit (*p))
        return WYRELOG_E_INVALID;
  const gchar *auth_tenant = "__wr_default";
  g_autofree gchar *base_url = NULL, *access_token = NULL, *session_token = NULL;
  wyrelog_error_t rc = client_fact_prepare (client, auth_tenant,
          request->guard_timestamp, request->guard_loc_class, request->guard_risk,
          &base_url, &access_token, &session_token);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *guard = client_fact_guard_query (auth_tenant,
          request->guard_timestamp, request->guard_loc_class, request->guard_risk,
          access_token != NULL && access_token[0] != '\0' ? NULL : session_token);
  g_autofree gchar *uri = g_strdup_printf ("%s/facts/restore/%s?%s",
          base_url, operation, guard);
  g_autoptr (SoupMessage) message = soup_message_new ("POST", uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  client_fact_attach_auth (message, access_token);
  GString *json = g_string_new ("{");
  g_string_append (json, "\"scope\":");
  append_json_string (json, graph_scope ? "graph" : "tenant");
  g_string_append (json, ",\"tenant_id\":"); append_json_string (json, request->tenant_id);
  g_string_append (json, ",\"graph_id\":");
  append_json_string (json, request->graph_id != NULL ? request->graph_id : "");
  g_string_append (json, ",\"bundle_path\":");
  append_json_string (json, bundle_op ? request->bundle_path : "");
  g_string_append (json, ",\"trusted_manifest_sha256\":");
  append_json_string (json, bundle_op ? request->trusted_manifest_sha256 : "");
  g_string_append (json, ",\"operation_uuid\":");
  append_json_string (json, needs_op ? request->operation_uuid : "");
  g_string_append (json, ",\"expected_revision\":");
  g_autofree gchar *revision_text = g_strdup_printf ("%" G_GUINT64_FORMAT,
          request->expected_revision);
  append_json_string (json, revision_text);
  g_string_append (json, ",\"confirmed\":");
  append_json_string (json, request->confirmed ? "true" : "false");
  g_string_append_c (json, '}');
  gsize request_len = json->len;
  g_autoptr (GBytes) request_body = g_bytes_new_take (g_string_free (json, FALSE),
          request_len);
  soup_message_set_request_body_from_bytes (message, "application/json", request_body);
  g_autoptr (GBytes) response = NULL;
  rc = client_send_fact_message (client, message, &response);
  if (rc != WYRELOG_E_OK) {
    const gchar *code = client->last_error_code;
    if (out_result != NULL && mutation && rc == WYRELOG_E_IO) {
      out_result->outcome = WYL_CLIENT_FACT_RESTORE_OUTCOME_UNKNOWN;
      out_result->operation_uuid = g_strdup (request->operation_uuid);
      out_result->revision = request->expected_revision;
    }
    if (g_strcmp0 (code, "restore_conflict") == 0
        || g_strcmp0 (code, "restore_stale_revision") == 0) {
      out_result->outcome = WYL_CLIENT_FACT_RESTORE_OUTCOME_CONFLICT;
      return WYRELOG_E_CONFLICT;
    }
    if (g_strcmp0 (code, "restore_in_progress") == 0) {
      out_result->outcome = WYL_CLIENT_FACT_RESTORE_OUTCOME_IN_PROGRESS;
      return WYRELOG_E_BUSY;
    }
    if (g_strcmp0 (code, "restore_cancelled") == 0) {
      out_result->outcome = WYL_CLIENT_FACT_RESTORE_OUTCOME_CANCELLED;
      return WYRELOG_E_CANCELLED;
    }
    if (g_strcmp0 (code, "restore_refused") == 0) {
      out_result->outcome = WYL_CLIENT_FACT_RESTORE_OUTCOME_REFUSED;
      return WYRELOG_E_POLICY;
    }
    if (g_strcmp0 (code, "restore_not_found") == 0)
      return WYRELOG_E_NOT_FOUND;
    return rc;
  }
  gsize response_len = 0;
  const gchar *data = g_bytes_get_data (response, &response_len);
  rc = wyl_client_fact_restore_result_decode (data, response_len, out_result);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (out_result->scope != request->scope
      || g_strcmp0 (out_result->tenant_id, request->tenant_id) != 0
      || g_strcmp0 (out_result->graph_id, request->graph_id) != 0
      || (needs_op && g_strcmp0 (out_result->operation_uuid,
      request->operation_uuid) != 0)) {
    wyl_client_fact_restore_result_clear (out_result);
    return WYRELOG_E_IO;
  }
  if (graph_scope && g_strcmp0 (operation, "status") == 0
      && out_result->state == WYL_CLIENT_FACT_RESTORE_STATE_PREPARED
      && g_strcmp0 (soup_message_headers_get_one
        (soup_message_get_response_headers (message),
      "X-Wyrelog-Restore-Replacement"), "reserved") == 0) {
    out_result->state = WYL_CLIENT_FACT_RESTORE_STATE_PREPARED_RESERVED;
    g_free (out_result->state_name);
    out_result->state_name = g_strdup ("prepared_reserved");
  }
  if (!graph_scope && (force_clear || g_strcmp0 (operation, "status") == 0
      || g_strcmp0 (operation, "resume") == 0)
      && out_result->state == WYL_CLIENT_FACT_RESTORE_STATE_COMMITTED
      && g_strcmp0 (soup_message_headers_get_one
        (soup_message_get_response_headers (message),
      "X-Wyrelog-Restore-Terminal-Proof"), "forced") == 0) {
    out_result->state = WYL_CLIENT_FACT_RESTORE_STATE_COMMITTED_FORCED;
    g_free (out_result->state_name);
    out_result->state_name = g_strdup ("committed_forced");
  }
  if (out_result->state == WYL_CLIENT_FACT_RESTORE_STATE_PREPARING
      || out_result->state == WYL_CLIENT_FACT_RESTORE_STATE_COMMITTING
      || out_result->state == WYL_CLIENT_FACT_RESTORE_STATE_ABORTING)
    out_result->outcome = WYL_CLIENT_FACT_RESTORE_OUTCOME_IN_PROGRESS;
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_client_fact_restore_dry_run (WylClient *client,
    const WylClientFactRestoreRequest *request,
    WylClientFactRestoreResult *out_result)
{
  return client_fact_restore_request (client, request, "dry-run", FALSE,
             out_result);
}

wyrelog_error_t
wyl_client_fact_restore_begin (WylClient *client,
    const WylClientFactRestoreRequest *request,
    WylClientFactRestoreResult *out_result)
{
  return client_fact_restore_request (client, request, "begin", TRUE,
             out_result);
}

wyrelog_error_t
wyl_client_fact_restore_prepare (WylClient *client,
    const WylClientFactRestoreRequest *request,
    WylClientFactRestoreResult *out_result)
{
  return client_fact_restore_request (client, request, "prepare", TRUE,
             out_result);
}

wyrelog_error_t
wyl_client_fact_restore_commit (WylClient *client,
    const WylClientFactRestoreRequest *request,
    WylClientFactRestoreResult *out_result)
{
  return client_fact_restore_request (client, request, "commit", TRUE,
             out_result);
}

wyrelog_error_t
wyl_client_fact_restore_resume (WylClient *client,
    const WylClientFactRestoreRequest *request,
    WylClientFactRestoreResult *out_result)
{
  return client_fact_restore_request (client, request, "resume", TRUE,
             out_result);
}

wyrelog_error_t
wyl_client_fact_restore_abort (WylClient *client,
    const WylClientFactRestoreRequest *request,
    WylClientFactRestoreResult *out_result)
{
  return client_fact_restore_request (client, request, "abort", TRUE,
             out_result);
}

wyrelog_error_t
wyl_client_fact_restore_force_clear (WylClient *client,
    const WylClientFactRestoreRequest *request,
    WylClientFactRestoreResult *out_result)
{
  return client_fact_restore_request (client, request, "force-clear", TRUE,
             out_result);
}

wyrelog_error_t
wyl_client_fact_restore_status (WylClient *client,
    const WylClientFactRestoreRequest *request,
    WylClientFactRestoreResult *out_result)
{
  return client_fact_restore_request (client, request, "status", FALSE,
             out_result);
}

void
wyl_client_fact_logical_quota_status_clear
  (WylClientFactLogicalQuotaStatus *status)
{
  if (status == NULL)
    return;
  g_clear_pointer (&status->tenant_id, g_free);
  *status = (WylClientFactLogicalQuotaStatus) { 0 };
}

static wyrelog_error_t
client_fact_logical_quota_decode (const gchar *data, gsize size,
    const gchar *expected_tenant, WylClientFactLogicalQuotaStatus *out_status)
{
  g_autofree gchar *tenant = parse_simple_json_string_member (data, size,
          "tenant_id");
  g_autofree gchar *dimension = parse_simple_json_string_member (data, size,
          "dimension");
  guint64 row_limit = 0, byte_limit = 0;
  if (g_strcmp0 (tenant, expected_tenant) != 0
      || g_strcmp0 (dimension, "logical_bytes") != 0
      || !parse_simple_json_uint64_member (data, size, "committed_rows",
      &out_status->committed_rows)
      || !parse_simple_json_uint64_member (data, size, "committed_bytes",
      &out_status->committed_bytes)
      || !parse_simple_json_uint64_member (data, size, "pending_rows",
      &out_status->pending_rows)
      || !parse_simple_json_uint64_member (data, size, "pending_bytes",
      &out_status->pending_bytes))
    return WYRELOG_E_IO;
  const gchar *row_limit_start = g_strstr_len (data, (gssize) size,
          "\"row_limit\":");
  const gchar *byte_limit_start = g_strstr_len (data, (gssize) size,
          "\"limit\":");
  if (row_limit_start == NULL || byte_limit_start == NULL)
    return WYRELOG_E_IO;
  row_limit_start += strlen ("\"row_limit\":");
  byte_limit_start += strlen ("\"limit\":");
  if (strncmp (row_limit_start, "null", strlen ("null")) == 0
      || strncmp (byte_limit_start, "null", strlen ("null")) == 0) {
    out_status->has_limit = FALSE;
  } else if (!parse_simple_json_uint64_member (data, size, "row_limit",
      &row_limit)
      || !parse_simple_json_uint64_member (data, size, "limit", &byte_limit)) {
    return WYRELOG_E_IO;
  } else {
    out_status->has_limit = TRUE;
    out_status->logical_row_limit = row_limit;
    out_status->logical_byte_limit = byte_limit;
  }
  out_status->tenant_id = g_steal_pointer (&tenant);
  return WYRELOG_E_OK;
}

static wyrelog_error_t
client_fact_logical_quota_request
  (WylClient *client, const gchar *tenant, gboolean configure,
    guint64 logical_row_limit, guint64 logical_byte_limit,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientFactLogicalQuotaStatus *out_status)
{
  if (out_status == NULL || (configure
      && (logical_row_limit > G_MAXINT64 || logical_byte_limit > G_MAXINT64)))
    return WYRELOG_E_INVALID;
  wyl_client_fact_logical_quota_status_clear (out_status);
  g_autofree gchar *base_url = NULL;
  g_autofree gchar *access_token = NULL;
  g_autofree gchar *session_token = NULL;
  wyrelog_error_t rc = client_fact_prepare (client, tenant, guard_timestamp,
          guard_loc_class, guard_risk, &base_url, &access_token,
          &session_token);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *guard_query = client_fact_guard_query (tenant,
          guard_timestamp, guard_loc_class, guard_risk,
          access_token != NULL && access_token[0] != '\0' ? NULL : session_token);
  g_autofree gchar *uri = configure
      ? g_strdup_printf ("%s/facts/quota?%s&dimension=logical_bytes"
          "&row_limit=%" G_GUINT64_FORMAT "&limit=%" G_GUINT64_FORMAT,
          base_url, guard_query, logical_row_limit, logical_byte_limit)
      : g_strdup_printf ("%s/facts/quota?%s&dimension=logical_bytes",
          base_url, guard_query);
  g_autoptr (SoupMessage) message = soup_message_new
        (configure ? "POST" : "GET", uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  client_fact_attach_auth (message, access_token);
  g_autoptr (GBytes) body = NULL;
  rc = client_send_fact_message (client, message, &body);
  if (rc != WYRELOG_E_OK) {
    if (rc == WYRELOG_E_POLICY && client->last_http_status == 409
        && g_strcmp0 (client->last_error_code,
        "fact_quota_limit_below_usage") == 0)
      return WYRELOG_E_CONFLICT;
    if (client->last_http_status == 429)
      return WYRELOG_E_BUSY;
    return rc;
  }
  gsize size = 0;
  const gchar *data = g_bytes_get_data (body, &size);
  return client_fact_logical_quota_decode (data, size, tenant, out_status);
}

wyrelog_error_t
wyl_client_fact_logical_quota_status (WylClient *client, const gchar *tenant,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientFactLogicalQuotaStatus *out_status)
{
  return client_fact_logical_quota_request (client, tenant, FALSE, 0, 0,
             guard_timestamp, guard_loc_class, guard_risk, out_status);
}

wyrelog_error_t
wyl_client_fact_logical_quota_configure
  (WylClient *client, const gchar *tenant, guint64 logical_row_limit,
    guint64 logical_byte_limit, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk,
    WylClientFactLogicalQuotaStatus *out_status)
{
  return client_fact_logical_quota_request (client, tenant, TRUE,
             logical_row_limit, logical_byte_limit, guard_timestamp, guard_loc_class,
             guard_risk, out_status);
}

void
wyl_client_fact_logical_operation_status_clear
  (WylClientFactLogicalOperationStatus *status)
{
  if (status == NULL)
    return;
  g_clear_pointer (&status->tenant_id, g_free);
  g_clear_pointer (&status->graph_id, g_free);
  g_clear_pointer (&status->batch_id, g_free);
  g_clear_pointer (&status->operation_id, g_free);
  *status = (WylClientFactLogicalOperationStatus) { 0 };
}

static gboolean
client_fact_logical_operation_state (const gchar *state,
    WylClientFactLogicalOperationState *out_state)
{
  if (g_strcmp0 (state, "pending") == 0)
    *out_state = WYL_CLIENT_FACT_LOGICAL_OPERATION_PENDING;
  else if (g_strcmp0 (state, "settled") == 0)
    *out_state = WYL_CLIENT_FACT_LOGICAL_OPERATION_SETTLED;
  else if (g_strcmp0 (state, "reconciling") == 0)
    *out_state = WYL_CLIENT_FACT_LOGICAL_OPERATION_RECONCILING;
  else if (g_strcmp0 (state, "cancelled") == 0)
    *out_state = WYL_CLIENT_FACT_LOGICAL_OPERATION_CANCELLED;
  else
    return FALSE;
  return TRUE;
}

static wyrelog_error_t
client_fact_logical_operation_decode (const gchar *data, gsize size,
    const gchar *expected_tenant, const gchar *expected_graph,
    const gchar *expected_batch, const gchar *expected_operation,
    WylClientFactLogicalOperationStatus *out_status)
{
  g_autofree gchar *tenant = parse_simple_json_string_member (data, size,
          "tenant_id");
  g_autofree gchar *graph = parse_simple_json_string_member (data, size,
          "graph_id");
  g_autofree gchar *batch = parse_simple_json_string_member (data, size,
          "batch_id");
  g_autofree gchar *operation = parse_simple_json_string_member (data, size,
          "operation_id");
  g_autofree gchar *state = parse_simple_json_string_member (data, size,
          "state");
  if (g_strcmp0 (tenant, expected_tenant) != 0
      || g_strcmp0 (graph, expected_graph) != 0
      || g_strcmp0 (batch, expected_batch) != 0
      || g_strcmp0 (operation, expected_operation) != 0
      || !client_fact_logical_operation_state (state, &out_status->state)
      || !parse_simple_json_bool_member (data, size, "replay",
      &out_status->replay)
      || !parse_simple_json_uint64_member (data, size, "requested_rows",
      &out_status->requested_rows)
      || !parse_simple_json_uint64_member (data, size, "requested_bytes",
      &out_status->requested_bytes)
      || !parse_simple_json_uint64_member (data, size, "applied_rows",
      &out_status->applied_rows)
      || !parse_simple_json_int64_member (data, size, "applied_bytes",
      &out_status->applied_bytes))
    return WYRELOG_E_IO;
  out_status->tenant_id = g_steal_pointer (&tenant);
  out_status->graph_id = g_steal_pointer (&graph);
  out_status->batch_id = g_steal_pointer (&batch);
  out_status->operation_id = g_steal_pointer (&operation);
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_client_fact_logical_operation_status
  (WylClient *client, const gchar *tenant, const gchar *graph,
    const gchar *batch_id, const gchar *operation_id,
    const gchar *payload_digest, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk,
    WylClientFactLogicalOperationStatus *out_status)
{
  if (out_status == NULL || graph == NULL || graph[0] == '\0'
      || batch_id == NULL || batch_id[0] == '\0'
      || operation_id == NULL || operation_id[0] == '\0'
      || payload_digest == NULL || strlen (payload_digest) != 64)
    return WYRELOG_E_INVALID;
  for (const gchar *p = payload_digest; *p != '\0'; p++) {
    if (!g_ascii_isxdigit (*p))
      return WYRELOG_E_INVALID;
  }
  wyl_client_fact_logical_operation_status_clear (out_status);
  g_autofree gchar *base_url = NULL;
  g_autofree gchar *access_token = NULL;
  g_autofree gchar *session_token = NULL;
  wyrelog_error_t rc = client_fact_prepare (client, tenant, guard_timestamp,
          guard_loc_class, guard_risk, &base_url, &access_token,
          &session_token);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *guard_query = client_fact_guard_query (tenant,
          guard_timestamp, guard_loc_class, guard_risk,
          access_token != NULL && access_token[0] != '\0' ? NULL : session_token);
  g_autofree gchar *escaped_graph = g_uri_escape_string (graph, NULL, FALSE);
  g_autofree gchar *escaped_batch = g_uri_escape_string (batch_id, NULL, FALSE);
  g_autofree gchar *escaped_operation = g_uri_escape_string (operation_id,
          NULL, FALSE);
  g_autofree gchar *uri = g_strdup_printf
        ("%s/facts/quota/operation-status?%s&graph=%s&batch_id=%s"
          "&operation_id=%s&payload_digest=%s", base_url, guard_query,
          escaped_graph, escaped_batch, escaped_operation, payload_digest);
  g_autoptr (SoupMessage) message = soup_message_new ("GET", uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  client_fact_attach_auth (message, access_token);
  g_autoptr (GBytes) body = NULL;
  rc = client_send_fact_message (client, message, &body);
  if (rc != WYRELOG_E_OK) {
    if (client->last_http_status == 404)
      return WYRELOG_E_NOT_FOUND;
    if (client->last_http_status == 409)
      return WYRELOG_E_CONFLICT;
    return rc;
  }
  gsize size = 0;
  const gchar *data = g_bytes_get_data (body, &size);
  return client_fact_logical_operation_decode (data, size, tenant, graph,
             batch_id, operation_id, out_status);
}

void
wyl_client_fact_schema_quota_status_clear
  (WylClientFactSchemaQuotaStatus *status)
{
  if (status == NULL)
    return;
  g_clear_pointer (&status->tenant_id, g_free);
  *status = (WylClientFactSchemaQuotaStatus) { 0 };
}

static wyrelog_error_t
client_fact_schema_quota_request (WylClient *client, const gchar *tenant,
    gboolean configure, guint64 hard_limit, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk,
    WylClientFactSchemaQuotaStatus *out_status)
{
  if (out_status == NULL || (configure && hard_limit > G_MAXINT64))
    return WYRELOG_E_INVALID;
  wyl_client_fact_schema_quota_status_clear (out_status);
  g_autofree gchar *base_url = NULL;
  g_autofree gchar *access_token = NULL;
  g_autofree gchar *session_token = NULL;
  wyrelog_error_t rc = client_fact_prepare (client, tenant, guard_timestamp,
          guard_loc_class, guard_risk, &base_url, &access_token,
          &session_token);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *guard_query = client_fact_guard_query (tenant,
          guard_timestamp, guard_loc_class, guard_risk,
          access_token != NULL && access_token[0] != '\0' ? NULL : session_token);
  g_autofree gchar *uri = configure
      ? g_strdup_printf ("%s/facts/quota?%s&dimension=schema_count&limit=%" G_GUINT64_FORMAT,
          base_url, guard_query, hard_limit)
      : g_strdup_printf ("%s/facts/quota?%s&dimension=schema_count",
          base_url, guard_query);
  g_autoptr (SoupMessage) message = soup_message_new (configure ? "POST" : "GET",
          uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  client_fact_attach_auth (message, access_token);
  g_autoptr (GBytes) body = NULL;
  rc = client_send_fact_message (client, message, &body);
  if (rc != WYRELOG_E_OK) {
    if (rc == WYRELOG_E_POLICY && client->last_http_status == 409
        && g_strcmp0 (client->last_error_code,
        "fact_quota_limit_below_usage") == 0)
      return WYRELOG_E_CONFLICT;
    return rc;
  }
  gsize size = 0;
  const gchar *data = g_bytes_get_data (body, &size);
  g_autofree gchar *response_tenant = parse_simple_json_string_member
        (data, size, "tenant_id");
  g_autofree gchar *dimension = parse_simple_json_string_member
        (data, size, "dimension");
  guint64 limit = 0, registered = 0;
  if (g_strcmp0 (response_tenant, tenant) != 0
      || g_strcmp0 (dimension, "schema_count") != 0
      || !parse_simple_json_uint64_member (data, size, "registered", &registered))
    return WYRELOG_E_IO;
  const gchar *limit_start = g_strstr_len (data, (gssize) size, "\"limit\":");
  if (limit_start == NULL)
    return WYRELOG_E_IO;
  limit_start += strlen ("\"limit\":");
  if ((gsize) (data + size - limit_start) >= strlen ("null")
      && strncmp (limit_start, "null", strlen ("null")) == 0)
    out_status->has_limit = FALSE;
  else if (!parse_simple_json_uint64_member (data, size, "limit", &limit))
    return WYRELOG_E_IO;
  else {
    out_status->has_limit = TRUE;
    out_status->hard_limit = limit;
  }
  out_status->tenant_id = g_steal_pointer (&response_tenant);
  out_status->registered = registered;
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_client_fact_schema_quota_status (WylClient *client, const gchar *tenant,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientFactSchemaQuotaStatus *out_status)
{
  return client_fact_schema_quota_request (client, tenant, FALSE, 0,
             guard_timestamp, guard_loc_class, guard_risk, out_status);
}

wyrelog_error_t
wyl_client_fact_schema_quota_configure (WylClient *client, const gchar *tenant,
    guint64 hard_limit, gint64 guard_timestamp, const gchar *guard_loc_class,
    gint64 guard_risk, WylClientFactSchemaQuotaStatus *out_status)
{
  return client_fact_schema_quota_request (client, tenant, TRUE, hard_limit,
             guard_timestamp, guard_loc_class, guard_risk, out_status);
}

void
wyl_client_fact_concurrent_open_quota_status_clear
  (WylClientFactConcurrentOpenQuotaStatus *status)
{
  if (status == NULL)
    return;
  g_clear_pointer (&status->tenant_id, g_free);
  *status = (WylClientFactConcurrentOpenQuotaStatus) { 0 };
}

static wyrelog_error_t
client_fact_concurrent_open_quota_request (WylClient *client,
    const gchar *tenant, gboolean configure, guint64 hard_limit,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientFactConcurrentOpenQuotaStatus *out_status)
{
  if (out_status == NULL || (configure && hard_limit > G_MAXINT64))
    return WYRELOG_E_INVALID;
  wyl_client_fact_concurrent_open_quota_status_clear (out_status);
  g_autofree gchar *base_url = NULL;
  g_autofree gchar *access_token = NULL;
  g_autofree gchar *session_token = NULL;
  wyrelog_error_t rc = client_fact_prepare (client, tenant, guard_timestamp,
          guard_loc_class, guard_risk, &base_url, &access_token, &session_token);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *guard_query = client_fact_guard_query (tenant,
          guard_timestamp, guard_loc_class, guard_risk,
          access_token != NULL && access_token[0] != '\0' ? NULL : session_token);
  g_autofree gchar *uri = configure
      ? g_strdup_printf ("%s/facts/quota?%s&dimension=concurrent_opens&limit=%"
          G_GUINT64_FORMAT, base_url, guard_query, hard_limit)
      : g_strdup_printf ("%s/facts/quota?%s&dimension=concurrent_opens",
          base_url, guard_query);
  g_autoptr (SoupMessage) message = soup_message_new (configure ? "POST" : "GET",
          uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  client_fact_attach_auth (message, access_token);
  g_autoptr (GBytes) body = NULL;
  rc = client_send_fact_message (client, message, &body);
  if (rc != WYRELOG_E_OK)
    return rc;
  gsize size = 0;
  const gchar *data = g_bytes_get_data (body, &size);
  g_autofree gchar *response_tenant = parse_simple_json_string_member
        (data, size, "tenant_id");
  g_autofree gchar *dimension = parse_simple_json_string_member
        (data, size, "dimension");
  const gchar *names[] = { "pending", "active", "acquiring",
                           "cleanup_pending", "charged" };
  guint64 values[G_N_ELEMENTS (names)] = { 0 };
  if (g_strcmp0 (response_tenant, tenant) != 0
      || g_strcmp0 (dimension, "concurrent_opens") != 0)
    return WYRELOG_E_IO;
  for (guint i = 0; i < G_N_ELEMENTS (values); i++)
    if (!parse_simple_json_uint64_member (data, size, names[i], &values[i]))
      return WYRELOG_E_IO;
  const gchar *limit_start = g_strstr_len (data, (gssize) size, "\"limit\":");
  if (limit_start == NULL)
    return WYRELOG_E_IO;
  limit_start += strlen ("\"limit\":");
  if ((gsize) (data + size - limit_start) >= strlen ("null")
      && strncmp (limit_start, "null", strlen ("null")) == 0)
    out_status->has_limit = FALSE;
  else if (!parse_simple_json_uint64_member (data, size, "limit",
      &out_status->hard_limit))
    return WYRELOG_E_IO;
  else
    out_status->has_limit = TRUE;
  out_status->tenant_id = g_steal_pointer (&response_tenant);
  out_status->pending = values[0];
  out_status->active = values[1];
  out_status->acquiring = values[2];
  out_status->cleanup_pending = values[3];
  out_status->charged = values[4];
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_client_fact_concurrent_open_quota_status (WylClient *client,
    const gchar *tenant, gint64 guard_timestamp, const gchar *guard_loc_class,
    gint64 guard_risk, WylClientFactConcurrentOpenQuotaStatus *out_status)
{
  return client_fact_concurrent_open_quota_request (client, tenant, FALSE, 0,
             guard_timestamp, guard_loc_class, guard_risk, out_status);
}

wyrelog_error_t
wyl_client_fact_concurrent_open_quota_configure (WylClient *client,
    const gchar *tenant, guint64 hard_limit, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk,
    WylClientFactConcurrentOpenQuotaStatus *out_status)
{
  return client_fact_concurrent_open_quota_request (client, tenant, TRUE,
             hard_limit, guard_timestamp, guard_loc_class, guard_risk, out_status);
}

void
wyl_client_fact_physical_quota_recompute_result_clear
  (WylClientFactPhysicalQuotaRecomputeResult *result)
{
  if (result == NULL) return;
  g_free (result->tenant_id);
  g_free (result->graph_id);
  *result = (WylClientFactPhysicalQuotaRecomputeResult) { 0 };
}

wyrelog_error_t
wyl_client_fact_physical_quota_recompute (WylClient *client, const gchar *tenant,
    const gchar *graph, gint64 guard_timestamp, const gchar *guard_loc_class,
    gint64 guard_risk, WylClientFactPhysicalQuotaRecomputeResult *out_result)
{
  if (out_result == NULL) return WYRELOG_E_INVALID;
  wyl_client_fact_physical_quota_recompute_result_clear (out_result);
  if (graph == NULL || *graph == '\0') return WYRELOG_E_INVALID;
  g_autofree gchar *base_url = NULL, *access_token = NULL, *session_token = NULL;
  wyrelog_error_t rc = client_fact_prepare (client, tenant, guard_timestamp,
          guard_loc_class, guard_risk, &base_url, &access_token, &session_token);
  if (rc != WYRELOG_E_OK) return rc;
  g_autofree gchar *guard = client_fact_guard_query (tenant, guard_timestamp,
          guard_loc_class, guard_risk, access_token != NULL && *access_token != '\0' ?
          NULL : session_token);
  g_autofree gchar *encoded_graph = g_uri_escape_string (graph, NULL, FALSE);
  g_autofree gchar *uri = g_strdup_printf ("%s/facts/quota/physical/recompute?%s&graph=%s",
          base_url, guard, encoded_graph);
  g_autoptr (SoupMessage) message = soup_message_new ("POST", uri);
  if (message == NULL) return WYRELOG_E_INVALID;
  client_fact_attach_auth (message, access_token);
  g_autoptr (GBytes) body = NULL;
  g_autoptr (GBytes) error_body = NULL;
  rc = client_send_fact_message_full (client, message, &body, &error_body);
  if (body == NULL) body = g_steal_pointer (&error_body);
  /* An error after COMMIT must still carry its authoritative result. */
  if (body == NULL) return rc == WYRELOG_E_OK ? WYRELOG_E_IO : rc;
  gsize size = 0;
  const gchar *data = g_bytes_get_data (body, &size);
  g_autofree gchar *rt = parse_simple_json_string_member (data, size, "tenant_id");
  g_autofree gchar *rg = parse_simple_json_string_member (data, size, "graph_id");
  WylClientFactPhysicalQuotaRecomputeResult result = { 0 };
  if (g_strcmp0 (rt, tenant) != 0 || g_strcmp0 (rg, graph) != 0
      || !parse_simple_json_bool_member (data, size, "committed", &result.committed)
      || !parse_simple_json_bool_member (data, size, "outcome_unknown", &result.outcome_unknown)
      || (result.committed == result.outcome_unknown)
      || !parse_simple_json_uint64_member (data, size, "old_charged_bytes", &result.old_charged_bytes)
      || !parse_simple_json_uint64_member (data, size, "new_charged_bytes", &result.new_charged_bytes)
      || !parse_simple_json_uint64_member (data, size, "old_committed_bytes", &result.old_committed_bytes)
      || !parse_simple_json_uint64_member (data, size, "new_committed_bytes", &result.new_committed_bytes)
      || result.old_committed_bytes > G_MAXINT64 || result.new_committed_bytes > G_MAXINT64
      || result.old_charged_bytes > result.old_committed_bytes
      || result.new_charged_bytes > result.new_committed_bytes
      || result.old_committed_bytes - result.old_charged_bytes !=
      result.new_committed_bytes - result.new_charged_bytes)
    return rc == WYRELOG_E_OK ? WYRELOG_E_IO : rc;
  if (rc == WYRELOG_E_OK && !result.committed) return WYRELOG_E_IO;
  result.tenant_id = g_steal_pointer (&rt);
  result.graph_id = g_steal_pointer (&rg);
  *out_result = result;
  return rc;
}

void
wyl_client_fact_physical_quota_status_clear
  (WylClientFactPhysicalQuotaStatus *status)
{
  if (status == NULL)
    return;
  g_clear_pointer (&status->tenant_id, g_free);
  *status = (WylClientFactPhysicalQuotaStatus) { 0 };
}

static wyrelog_error_t
client_fact_physical_quota_request (WylClient *client, const gchar *tenant,
    gboolean configure, guint64 hard_limit, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk,
    WylClientFactPhysicalQuotaStatus *out_status)
{
  if (out_status == NULL || (configure && hard_limit > G_MAXINT64))
    return WYRELOG_E_INVALID;
  wyl_client_fact_physical_quota_status_clear (out_status);
  g_autofree gchar *base_url = NULL;
  g_autofree gchar *access_token = NULL;
  g_autofree gchar *session_token = NULL;
  wyrelog_error_t rc = client_fact_prepare (client, tenant, guard_timestamp,
          guard_loc_class, guard_risk, &base_url, &access_token,
          &session_token);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *guard_query = client_fact_guard_query (tenant,
          guard_timestamp, guard_loc_class, guard_risk,
          access_token != NULL && access_token[0] != '\0' ? NULL : session_token);
  g_autofree gchar *uri = configure
      ? g_strdup_printf ("%s/facts/quota?%s&dimension=physical_bytes&limit=%"
          G_GUINT64_FORMAT, base_url, guard_query, hard_limit)
      : g_strdup_printf ("%s/facts/quota?%s&dimension=physical_bytes",
          base_url, guard_query);
  g_autoptr (SoupMessage) message = soup_message_new (configure ? "POST" : "GET",
          uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  client_fact_attach_auth (message, access_token);
  g_autoptr (GBytes) body = NULL;
  rc = client_send_fact_message (client, message, &body);
  if (rc != WYRELOG_E_OK) {
    if (rc == WYRELOG_E_POLICY && client->last_http_status == 409
        && g_strcmp0 (client->last_error_code,
        "fact_quota_limit_below_usage") == 0)
      return WYRELOG_E_CONFLICT;
    return rc;
  }
  gsize size = 0;
  const gchar *data = g_bytes_get_data (body, &size);
  g_autofree gchar *response_tenant = parse_simple_json_string_member
        (data, size, "tenant_id");
  g_autofree gchar *dimension = parse_simple_json_string_member
        (data, size, "dimension");
  guint64 committed = 0, pending = 0, reconciling = 0, limit = 0;
  if (g_strcmp0 (response_tenant, tenant) != 0
      || g_strcmp0 (dimension, "physical_bytes") != 0
      || !parse_simple_json_uint64_member (data, size, "committed_bytes",
      &committed)
      || !parse_simple_json_uint64_member (data, size, "pending_bytes",
      &pending)
      || !parse_simple_json_uint64_member (data, size, "reconciling_bytes",
      &reconciling))
    return WYRELOG_E_IO;
  const gchar *limit_start = g_strstr_len (data, (gssize) size, "\"limit\":");
  if (limit_start == NULL)
    return WYRELOG_E_IO;
  limit_start += strlen ("\"limit\":");
  if ((gsize) (data + size - limit_start) >= strlen ("null")
      && strncmp (limit_start, "null", strlen ("null")) == 0)
    out_status->has_limit = FALSE;
  else if (!parse_simple_json_uint64_member (data, size, "limit", &limit))
    return WYRELOG_E_IO;
  else {
    out_status->has_limit = TRUE;
    out_status->hard_limit = limit;
  }
  out_status->tenant_id = g_steal_pointer (&response_tenant);
  out_status->committed_bytes = committed;
  out_status->pending_bytes = pending;
  out_status->reconciling_bytes = reconciling;
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_client_fact_physical_quota_status (WylClient *client, const gchar *tenant,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientFactPhysicalQuotaStatus *out_status)
{
  return client_fact_physical_quota_request (client, tenant, FALSE, 0,
             guard_timestamp, guard_loc_class, guard_risk, out_status);
}

wyrelog_error_t
wyl_client_fact_physical_quota_configure (WylClient *client,
    const gchar *tenant, guint64 hard_limit, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk,
    WylClientFactPhysicalQuotaStatus *out_status)
{
  return client_fact_physical_quota_request (client, tenant, TRUE, hard_limit,
             guard_timestamp, guard_loc_class, guard_risk, out_status);
}

void
wyl_client_fact_write_rate_quota_status_clear
  (WylClientFactWriteRateQuotaStatus *status)
{
  if (status == NULL)
    return;
  g_clear_pointer (&status->tenant_id, g_free);
  *status = (WylClientFactWriteRateQuotaStatus) { 0 };
}

static gboolean
client_fact_write_rate_nullable_uint64 (const gchar *data, gsize size,
    const gchar *member, gboolean *out_is_null, guint64 *out_value)
{
  g_autofree gchar *needle = g_strdup_printf ("\"%s\":", member);
  const gchar *start = g_strstr_len (data, (gssize) size, needle);
  if (start == NULL)
    return FALSE;
  start += strlen (needle);
  const gchar *limit = data + size;
  while (start < limit && g_ascii_isspace (*start))
    start++;
  if ((gsize) (limit - start) >= 4 && strncmp (start, "null", 4) == 0) {
    if (start + 4 < limit && start[4] != ',' && start[4] != '}'
        && !g_ascii_isspace (start[4]))
      return FALSE;
    if (out_is_null != NULL)
      *out_is_null = TRUE;
    return TRUE;
  }
  guint64 value = 0;
  if (!parse_simple_json_uint64_member (data, size, member, &value)
      || value > G_MAXINT64)
    return FALSE;
  if (out_is_null != NULL)
    *out_is_null = FALSE;
  if (out_value != NULL)
    *out_value = value;
  return TRUE;
}

static wyrelog_error_t
client_fact_write_rate_quota_decode (const gchar *data, gsize size,
    const gchar *expected_tenant,
    WylClientFactWriteRateQuotaStatus *out_status)
{
  g_autofree gchar *tenant = parse_simple_json_string_member (data, size,
          "tenant_id");
  g_autofree gchar *dimension = parse_simple_json_string_member (data, size,
          "dimension");
  gboolean rate_null = FALSE;
  gboolean burst_null = FALSE;
  guint64 rate = 0;
  guint64 burst = 0;
  if (g_strcmp0 (tenant, expected_tenant) != 0
      || g_strcmp0 (dimension, "write_rate") != 0
      || !client_fact_write_rate_nullable_uint64 (data, size,
      "rate_per_second", &rate_null, &rate)
      || !client_fact_write_rate_nullable_uint64 (data, size, "burst",
      &burst_null, &burst)
      || rate_null != burst_null)
    return WYRELOG_E_IO;
  if (!rate_null && (rate == 0 || burst == 0))
    return WYRELOG_E_IO;
  out_status->has_limit = !rate_null;
  out_status->rate_per_second = rate;
  out_status->burst = burst;
  out_status->tenant_id = g_steal_pointer (&tenant);
  return WYRELOG_E_OK;
}

static wyrelog_error_t
client_fact_write_rate_quota_request (WylClient *client,
    const gchar *tenant, gboolean configure, guint64 rate_per_second,
    guint64 burst, gint64 guard_timestamp, const gchar *guard_loc_class,
    gint64 guard_risk, WylClientFactWriteRateQuotaStatus *out_status)
{
  if (out_status == NULL || (configure && (rate_per_second == 0 || burst == 0
      || rate_per_second > G_MAXINT64 || burst > G_MAXINT64)))
    return WYRELOG_E_INVALID;
  wyl_client_fact_write_rate_quota_status_clear (out_status);
  g_autofree gchar *base_url = NULL;
  g_autofree gchar *access_token = NULL;
  g_autofree gchar *session_token = NULL;
  wyrelog_error_t rc = client_fact_prepare (client, tenant, guard_timestamp,
          guard_loc_class, guard_risk, &base_url, &access_token,
          &session_token);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *guard_query = client_fact_guard_query (tenant,
          guard_timestamp, guard_loc_class, guard_risk,
          access_token != NULL && access_token[0] != '\0' ? NULL : session_token);
  g_autofree gchar *uri = configure
      ? g_strdup_printf ("%s/facts/quota?%s&dimension=write_rate&"
          "rate_per_second=%" G_GUINT64_FORMAT "&burst=%" G_GUINT64_FORMAT,
          base_url, guard_query, rate_per_second, burst)
      : g_strdup_printf ("%s/facts/quota?%s&dimension=write_rate", base_url,
          guard_query);
  g_autoptr (SoupMessage) message = soup_message_new (configure ? "POST" : "GET",
          uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  client_fact_attach_auth (message, access_token);
  g_autoptr (GBytes) body = NULL;
  rc = client_send_fact_message (client, message, &body);
  if (rc != WYRELOG_E_OK)
    return rc == WYRELOG_E_POLICY && client->last_http_status == 409
        ? WYRELOG_E_CONFLICT : rc;
  gsize size = 0;
  const gchar *data = g_bytes_get_data (body, &size);
  return client_fact_write_rate_quota_decode (data, size, tenant, out_status);
}

wyrelog_error_t
wyl_client_fact_write_rate_quota_status (WylClient *client, const gchar *tenant,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientFactWriteRateQuotaStatus *out_status)
{
  return client_fact_write_rate_quota_request (client, tenant, FALSE, 0, 0,
             guard_timestamp, guard_loc_class, guard_risk, out_status);
}

wyrelog_error_t
wyl_client_fact_write_rate_quota_configure (WylClient *client,
    const gchar *tenant, guint64 rate_per_second, guint64 burst,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientFactWriteRateQuotaStatus *out_status)
{
  return client_fact_write_rate_quota_request (client, tenant, TRUE,
             rate_per_second, burst, guard_timestamp, guard_loc_class, guard_risk,
             out_status);
}

static gboolean
client_guard_args_are_valid (gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk)
{
  return guard_timestamp >= 0 && guard_loc_class != NULL &&
         wyl_guard_loc_class_is_valid (guard_loc_class) && guard_risk >= 0 &&
         guard_risk <= 100;
}

static wyrelog_error_t
client_fact_prepare (WylClient *client, const gchar *tenant,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    gchar **out_base_url, gchar **out_access_token, gchar **out_session_token)
{
  if (out_base_url == NULL || out_access_token == NULL ||
      out_session_token == NULL)
    return WYRELOG_E_INVALID;
  *out_base_url = NULL;
  *out_access_token = NULL;
  *out_session_token = NULL;
  if (client == NULL || !WYL_IS_CLIENT (client) || tenant == NULL ||
      tenant[0] == '\0' || !client_guard_args_are_valid (guard_timestamp,
      guard_loc_class, guard_risk))
    return WYRELOG_E_INVALID;
  g_autofree gchar *bound_tenant = wyl_client_dup_tenant (client);
  if (bound_tenant == NULL || g_strcmp0 (bound_tenant, tenant) != 0)
    return WYRELOG_E_INVALID;

  g_autofree gchar *base_url = wyl_client_dup_base_url (client);
  if (base_url == NULL)
    return WYRELOG_E_INVALID;
  while (base_url[0] != '\0' && g_str_has_suffix (base_url, "/"))
    base_url[strlen (base_url) - 1] = '\0';
  g_autofree gchar *access_token = wyl_client_dup_access_token (client);
  g_autofree gchar *session_token = wyl_client_dup_session_token (client);
  gboolean has_access = access_token != NULL && access_token[0] != '\0';
  gboolean has_session = session_token != NULL && session_token[0] != '\0';
  if (!has_access && !has_session)
    return WYRELOG_E_INVALID;
  *out_base_url = g_steal_pointer (&base_url);
  *out_access_token = g_steal_pointer (&access_token);
  *out_session_token = g_steal_pointer (&session_token);
  return WYRELOG_E_OK;
}

static void
client_fact_attach_auth (SoupMessage *message, const gchar *access_token)
{
  if (access_token != NULL && access_token[0] != '\0') {
    g_autofree gchar *authorization = g_strdup_printf ("Bearer %s",
            access_token);
    soup_message_headers_replace (soup_message_get_request_headers (message),
        "Authorization", authorization);
  }
}

static gchar *
client_fact_guard_query (const gchar *tenant, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk, const gchar *session_token)
{
  g_autofree gchar *escaped_tenant = g_uri_escape_string (tenant, NULL, TRUE);
  g_autofree gchar *escaped_loc = g_uri_escape_string (guard_loc_class, NULL,
          TRUE);
  if (session_token != NULL && session_token[0] != '\0') {
    g_autofree gchar *escaped_session =
        g_uri_escape_string (session_token, NULL, TRUE);
    return g_strdup_printf ("tenant=%s&session_token=%s&guard_timestamp=%"
               G_GINT64_FORMAT "&guard_loc_class=%s&guard_risk=%" G_GINT64_FORMAT,
               escaped_tenant, escaped_session, guard_timestamp, escaped_loc,
               guard_risk);
  }
  return g_strdup_printf ("tenant=%s&guard_timestamp=%" G_GINT64_FORMAT
             "&guard_loc_class=%s&guard_risk=%" G_GINT64_FORMAT, escaped_tenant,
             guard_timestamp, escaped_loc, guard_risk);
}

static wyrelog_error_t
client_fact_status_fetch (WylClient *client, const gchar *access_token,
    const gchar *tenant, GBytes **out_body)
{
  if (out_body == NULL)
    return WYRELOG_E_INVALID;
  *out_body = NULL;
  if (client == NULL || !WYL_IS_CLIENT (client))
    return WYRELOG_E_INVALID;
  /* A token without a tenant cannot be scoped, and a tenant without a token
   * cannot be authorized; either alone is a caller error rather than a
   * silent downgrade to the anonymous body (#1031).  Empty strings are
   * refused for the same reason and not merely as hygiene: an empty token is
   * dropped by client_fact_attach_auth, so accepting one would send the
   * tenant with no credential and answer OK with no graphs. */
  if ((access_token != NULL) != (tenant != NULL))
    return WYRELOG_E_INVALID;
  if (access_token != NULL && (access_token[0] == '\0' || tenant[0] == '\0'))
    return WYRELOG_E_INVALID;

  g_autofree gchar *base_url = wyl_client_dup_base_url (client);
  if (base_url == NULL
      || !wyl_client_human_url_is_allowed (base_url, client->allow_remote_http))
    return WYRELOG_E_INVALID;
  while (base_url[0] != '\0' && g_str_has_suffix (base_url, "/"))
    base_url[strlen (base_url) - 1] = '\0';
  g_autofree gchar *escaped_tenant = tenant != NULL
      ? g_uri_escape_string (tenant, NULL, FALSE) : NULL;
  g_autofree gchar *uri = escaped_tenant != NULL
      ? g_strconcat (base_url, "/facts/status?tenant=", escaped_tenant, NULL)
      : g_strconcat (base_url, "/facts/status", NULL);
  g_autoptr (SoupMessage) message = soup_message_new ("GET", uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  if (access_token != NULL)
    client_fact_attach_auth (message, access_token);

  wyl_client_clear_last_http_error (client);
  GBytes *body = NULL;
  guint status = 0;
  wyrelog_error_t rc = client_send_message_collect_bounded (client, message,
          WYL_CLIENT_FACT_STATUS_MAX_DOCUMENT, &body, &status);
  if (rc != WYRELOG_E_OK)
    return rc;
  client->last_http_status = status;
  if (status != 200) {
    if (status == 401)
      rc = WYRELOG_E_AUTH;
    else if (status == 403)
      rc = WYRELOG_E_POLICY;
    else if (status == 404)
      rc = WYRELOG_E_NOT_FOUND;
    else if (status == 503)
      rc = WYRELOG_E_BUSY;
    else
      rc = WYRELOG_E_IO;
    g_bytes_unref (body);
    return rc;
  }

  *out_body = body;
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_client_fact_status (WylClient *client, const gchar *access_token,
    const gchar *tenant, WylClientFactStatus *out_status)
{
  if (out_status == NULL)
    return WYRELOG_E_INVALID;
  wyl_client_fact_status_clear (out_status);
  g_autoptr (GBytes) body = NULL;
  wyrelog_error_t rc = client_fact_status_fetch (client, access_token, tenant,
          &body);
  if (rc != WYRELOG_E_OK)
    return rc;

  gsize size = 0;
  const gchar *data = g_bytes_get_data (body, &size);
  rc = wyl_client_fact_status_decode (data, size, out_status);
  return rc == WYRELOG_E_OK ? WYRELOG_E_OK : WYRELOG_E_IO;
}

wyrelog_error_t
wyl_client_fact_replay_resources (WylClient *client,
    const gchar *access_token, const gchar *tenant,
    WylClientFactReplayResources *out_resources, gsize result_size)
{
  const gsize minimum_size = G_STRUCT_OFFSET (WylClientFactReplayResources,
          active) + sizeof out_resources->active;
  if (out_resources == NULL
      || result_size < minimum_size
      || out_resources->version != WYL_CLIENT_FACT_REPLAY_RESOURCES_VERSION)
    return WYRELOG_E_INVALID;
  const guint32 requested_version = out_resources->version;

  g_autoptr (GBytes) body = NULL;
  wyrelog_error_t rc = client_fact_status_fetch (client, access_token, tenant,
          &body);
  if (rc != WYRELOG_E_OK)
    return rc;
  gsize size = 0;
  const gchar *data = g_bytes_get_data (body, &size);
  WylClientFactStatus status = { 0 };
  WylClientFactReplayResources parsed =
      WYL_CLIENT_FACT_REPLAY_RESOURCES_INIT;
  gboolean has_resources = FALSE;
  rc = wyl_client_fact_status_decode_with_replay_resources (data, size,
          &status, &parsed, &has_resources);
  wyl_client_fact_status_clear (&status);
  if (rc != WYRELOG_E_OK || !has_resources)
    return WYRELOG_E_IO;
  out_resources->version = requested_version;
  return wyl_client_fact_replay_resources_copy (&parsed, out_resources,
             result_size);
}

void
wyl_client_fact_graph_verification_clear
  (WylClientFactGraphVerification *verification)
{
  if (verification == NULL)
    return;
  g_clear_pointer (&verification->tenant_id, g_free);
  g_clear_pointer (&verification->graph_id, g_free);
  *verification = (WylClientFactGraphVerification) { 0 };
}

wyrelog_error_t
wyl_client_fact_graph_verify (WylClient *client, const gchar *tenant,
    const gchar *graph, gint64 guard_timestamp, const gchar *guard_loc_class,
    gint64 guard_risk, WylClientFactGraphVerification *out_verification)
{
  if (out_verification == NULL || graph == NULL || graph[0] == '\0')
    return WYRELOG_E_INVALID;
  wyl_client_fact_graph_verification_clear (out_verification);

  g_autofree gchar *base_url = NULL;
  g_autofree gchar *access_token = NULL;
  g_autofree gchar *session_token = NULL;
  wyrelog_error_t rc = client_fact_prepare (client, tenant, guard_timestamp,
          guard_loc_class, guard_risk, &base_url, &access_token,
          &session_token);
  if (rc != WYRELOG_E_OK)
    return rc;

  g_autofree gchar *guard_query = client_fact_guard_query (tenant,
          guard_timestamp, guard_loc_class, guard_risk,
          access_token != NULL && access_token[0] != '\0' ? NULL : session_token);
  g_autofree gchar *escaped_graph = g_uri_escape_string (graph, NULL, TRUE);
  g_autofree gchar *uri = g_strdup_printf ("%s/facts/verify?%s&graph=%s",
          base_url, guard_query, escaped_graph);
  g_autoptr (SoupMessage) message = soup_message_new ("GET", uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  client_fact_attach_auth (message, access_token);

  g_autoptr (GBytes) body = NULL;
  rc = client_send_fact_message (client, message, &body);
  if (rc != WYRELOG_E_OK) {
    if (client->last_http_status == 404)
      return WYRELOG_E_NOT_FOUND;
    if (client->last_http_status == 503)
      return WYRELOG_E_BUSY;
    return rc;
  }

  gsize size = 0;
  const gchar *data = g_bytes_get_data (body, &size);
  gboolean ok = FALSE;
  gboolean verified = FALSE;
  g_autofree gchar *response_tenant = parse_simple_json_string_member
        (data, size, "tenant_id");
  g_autofree gchar *response_graph = parse_simple_json_string_member
        (data, size, "graph_id");
  guint64 orphan_batches = 0;
  guint64 orphan_rows = 0;
  if (!parse_simple_json_bool_member (data, size, "ok", &ok)
      || !parse_simple_json_bool_member (data, size, "verified", &verified)
      || !ok || !verified || g_strcmp0 (response_tenant, tenant) != 0
      || g_strcmp0 (response_graph, graph) != 0
      || !parse_simple_json_uint64_member (data, size,
      "orphan_repair_candidate_batches", &orphan_batches)
      || !parse_simple_json_uint64_member (data, size,
      "orphan_repair_candidate_rows", &orphan_rows))
    return WYRELOG_E_IO;
  out_verification->tenant_id = g_steal_pointer (&response_tenant);
  out_verification->graph_id = g_steal_pointer (&response_graph);
  out_verification->verified = verified;
  out_verification->orphan_repair_candidate_batches = orphan_batches;
  out_verification->orphan_repair_candidate_rows = orphan_rows;
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_client_graph_create (WylClient *client, const gchar *tenant,
    const gchar *graph, gint64 guard_timestamp, const gchar *guard_loc_class,
    gint64 guard_risk)
{
  if (graph == NULL || graph[0] == '\0')
    return WYRELOG_E_INVALID;
  g_autofree gchar *base_url = NULL;
  g_autofree gchar *access_token = NULL;
  g_autofree gchar *session_token = NULL;
  wyrelog_error_t rc = client_fact_prepare (client, tenant, guard_timestamp,
          guard_loc_class, guard_risk, &base_url, &access_token, &session_token);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *guard_query = client_fact_guard_query (tenant,
          guard_timestamp, guard_loc_class, guard_risk,
          access_token != NULL && access_token[0] != '\0' ? NULL : session_token);
  g_autofree gchar *escaped_graph = g_uri_escape_string (graph, NULL, TRUE);
  g_autofree gchar *uri = g_strdup_printf ("%s/graphs/create?%s&graph=%s",
          base_url, guard_query, escaped_graph);
  g_autoptr (SoupMessage) message = soup_message_new ("POST", uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  client_fact_attach_auth (message, access_token);
  rc = client_send_fact_message (client, message, NULL);
  if (rc != WYRELOG_E_OK && client->last_http_status == 429)
    return WYRELOG_E_BUSY;
  return rc;
}

wyrelog_error_t
wyl_client_graph_list (WylClient *client, const gchar *tenant,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientGraphList *out_graphs)
{
  if (out_graphs == NULL)
    return WYRELOG_E_INVALID;
  wyl_client_graph_list_clear (out_graphs);
  g_autofree gchar *base_url = NULL;
  g_autofree gchar *access_token = NULL;
  g_autofree gchar *session_token = NULL;
  wyrelog_error_t rc = client_fact_prepare (client, tenant, guard_timestamp,
          guard_loc_class, guard_risk, &base_url, &access_token,
          &session_token);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *guard_query = client_fact_guard_query (tenant,
          guard_timestamp, guard_loc_class, guard_risk,
          access_token != NULL && access_token[0] != '\0' ? NULL :
          session_token);
  g_autofree gchar *uri = g_strdup_printf ("%s/graphs?%s", base_url,
          guard_query);
  g_autoptr (SoupMessage) message = soup_message_new ("GET", uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  client_fact_attach_auth (message, access_token);
  g_autoptr (GBytes) body = NULL;
  rc = client_send_fact_message (client, message, &body);
  if (rc != WYRELOG_E_OK)
    return rc;
  gsize size = 0;
  const gchar *data = g_bytes_get_data (body, &size);
  if (wyl_client_graph_list_decode (data, size, out_graphs) != WYRELOG_E_OK)
    return WYRELOG_E_IO;
  for (gsize i = 0; i < out_graphs->len; i++) {
    if (g_strcmp0 (out_graphs->items[i].tenant_id, tenant) != 0) {
      wyl_client_graph_list_clear (out_graphs);
      return WYRELOG_E_IO;
    }
  }
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_client_fact_schema_status (WylClient *client, const gchar *tenant,
    const gchar *graph, const gchar *namespace_id, const gchar *relation,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientFactSchemaStatus *out_status)
{
  if (out_status == NULL)
    return WYRELOG_E_INVALID;
  wyl_client_fact_schema_status_clear (out_status);
  if (graph == NULL || graph[0] == '\0' || namespace_id == NULL
      || namespace_id[0] == '\0' || relation == NULL || relation[0] == '\0')
    return WYRELOG_E_INVALID;
  g_autofree gchar *base_url = NULL;
  g_autofree gchar *access_token = NULL;
  g_autofree gchar *session_token = NULL;
  wyrelog_error_t rc = client_fact_prepare (client, tenant, guard_timestamp,
          guard_loc_class, guard_risk, &base_url, &access_token,
          &session_token);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *guard_query = client_fact_guard_query (tenant,
          guard_timestamp, guard_loc_class, guard_risk,
          access_token != NULL && access_token[0] != '\0' ? NULL :
          session_token);
  g_autofree gchar *escaped_graph = g_uri_escape_string (graph, NULL, TRUE);
  g_autofree gchar *escaped_namespace = g_uri_escape_string (namespace_id,
          NULL, TRUE);
  g_autofree gchar *escaped_relation = g_uri_escape_string (relation, NULL,
          TRUE);
  g_autofree gchar *uri = g_strdup_printf
        ("%s/facts/schema/status?%s&graph=%s&namespace=%s&relation=%s",
          base_url, guard_query, escaped_graph, escaped_namespace,
          escaped_relation);
  g_autoptr (SoupMessage) message = soup_message_new ("GET", uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  client_fact_attach_auth (message, access_token);
  g_autoptr (GBytes) body = NULL;
  rc = client_send_fact_message (client, message, &body);
  if (rc != WYRELOG_E_OK)
    return rc;
  gsize size = 0;
  const gchar *data = g_bytes_get_data (body, &size);
  if (wyl_client_fact_schema_status_decode (data, size, out_status)
      != WYRELOG_E_OK)
    return WYRELOG_E_IO;
  if (g_strcmp0 (out_status->tenant_id, tenant) != 0
      || g_strcmp0 (out_status->graph_id, graph) != 0
      || g_strcmp0 (out_status->namespace_id, namespace_id) != 0
      || g_strcmp0 (out_status->relation_name, relation) != 0) {
    wyl_client_fact_schema_status_clear (out_status);
    return WYRELOG_E_IO;
  }
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_client_graph_seal (WylClient *client, const gchar *tenant,
    const gchar *graph, gint64 guard_timestamp, const gchar *guard_loc_class,
    gint64 guard_risk)
{
  if (graph == NULL || graph[0] == '\0')
    return WYRELOG_E_INVALID;
  g_autofree gchar *base_url = NULL;
  g_autofree gchar *access_token = NULL;
  g_autofree gchar *session_token = NULL;
  wyrelog_error_t rc = client_fact_prepare (client, tenant, guard_timestamp,
          guard_loc_class, guard_risk, &base_url, &access_token,
          &session_token);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *guard_query = client_fact_guard_query (tenant,
          guard_timestamp, guard_loc_class, guard_risk,
          access_token != NULL && access_token[0] != '\0' ? NULL :
          session_token);
  g_autofree gchar *escaped_graph = g_uri_escape_string (graph, NULL, TRUE);
  g_autofree gchar *uri = g_strdup_printf ("%s/graphs/seal?%s&graph=%s",
          base_url, guard_query, escaped_graph);
  g_autoptr (SoupMessage) message = soup_message_new ("POST", uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  client_fact_attach_auth (message, access_token);
  g_autoptr (GBytes) body = NULL;
  rc = client_send_fact_message (client, message, &body);
  if (rc != WYRELOG_E_OK) {
    if (client->last_http_status == 404)
      return WYRELOG_E_NOT_FOUND;
    if (client->last_http_status == 503)
      return WYRELOG_E_BUSY;
    return rc;
  }
  gsize size = 0;
  const gchar *data = g_bytes_get_data (body, &size);
  gboolean ok = FALSE;
  gboolean sealed = FALSE;
  g_autofree gchar *response_tenant = parse_simple_json_string_member
        (data, size, "tenant_id");
  g_autofree gchar *response_graph = parse_simple_json_string_member
        (data, size, "graph_id");
  if (!parse_simple_json_bool_member (data, size, "ok", &ok)
      || !parse_simple_json_bool_member (data, size, "sealed", &sealed)
      || !ok || !sealed || g_strcmp0 (response_tenant, tenant) != 0
      || g_strcmp0 (response_graph, graph) != 0)
    return WYRELOG_E_IO;
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_client_graph_reconcile (WylClient *client, const gchar *tenant,
    const gchar *graph, gint64 guard_timestamp, const gchar *guard_loc_class,
    gint64 guard_risk)
{
  if (tenant == NULL || tenant[0] == '\0' || graph == NULL
      || graph[0] == '\0')
    return WYRELOG_E_INVALID;
  g_autofree gchar *base_url = NULL;
  g_autofree gchar *access_token = NULL;
  g_autofree gchar *session_token = NULL;
  wyrelog_error_t rc = client_fact_prepare (client, WYL_TENANT_DEFAULT,
          guard_timestamp, guard_loc_class, guard_risk, &base_url,
          &access_token, &session_token);
  if (rc != WYRELOG_E_OK)
    return rc;
  /* The daemon authenticates at __wr_default; tenant selects the graph. */
  g_autofree gchar *guard_query = client_fact_guard_query (tenant,
          guard_timestamp, guard_loc_class, guard_risk,
          access_token != NULL && access_token[0] != '\0' ? NULL :
          session_token);
  g_autofree gchar *escaped_graph = g_uri_escape_string (graph, NULL, TRUE);
  g_autofree gchar *uri = g_strdup_printf ("%s/graphs/reconcile?%s&graph=%s",
          base_url, guard_query, escaped_graph);
  g_autoptr (SoupMessage) message = soup_message_new ("POST", uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  client_fact_attach_auth (message, access_token);
  g_autoptr (GBytes) body = NULL;
  rc = client_send_fact_message (client, message, &body);
  if (rc != WYRELOG_E_OK) {
    const gchar *code = client->last_error_code;
    if (client->last_http_status == 404)
      return WYRELOG_E_NOT_FOUND;
    if (client->last_http_status == 409)
      return g_strcmp0 (code, "graph_restore_pending") == 0
             ? WYRELOG_E_CONFLICT : WYRELOG_E_POLICY;
    /* Only the graph's own unavailability is worth a retry; any other 503,
     * such as a daemon without a fact store, never changes. */
    if (client->last_http_status == 503)
      return g_strcmp0 (code, "graph_mutation_unavailable") == 0
             ? WYRELOG_E_BUSY : WYRELOG_E_POLICY;
    return rc;
  }
  gsize size = 0;
  const gchar *data = g_bytes_get_data (body, &size);
  gboolean ok = FALSE;
  gboolean sealed = FALSE;
  g_autofree gchar *response_tenant = parse_simple_json_string_member
        (data, size, "tenant_id");
  g_autofree gchar *response_graph = parse_simple_json_string_member
        (data, size, "graph_id");
  if (!parse_simple_json_bool_member (data, size, "ok", &ok)
      || !parse_simple_json_bool_member (data, size, "sealed", &sealed)
      || !ok || !sealed || g_strcmp0 (response_tenant, tenant) != 0
      || g_strcmp0 (response_graph, graph) != 0)
    return WYRELOG_E_IO;
  return WYRELOG_E_OK;
}

G_STATIC_ASSERT (WYL_CLIENT_REQUEST_ID_BUF == WYL_REQUEST_ID_STRING_BUF);

wyrelog_error_t
wyl_client_request_id_new (gchar *buf, gsize buf_len)
{
  return wyl_request_id_new (buf, buf_len);
}

gboolean
wyl_client_request_id_is_canonical (const gchar *request_id)
{
  return wyl_request_id_is_canonical (request_id);
}

/* Send one tenant management request as the __wr_default session: GET
 * /tenants, or POST /tenants/<action>?name=<name> with an optional JSON
 * body.  A 503 is WYRELOG_E_BUSY. */
static wyrelog_error_t
client_tenant_request_full (WylClient *client, const gchar *action,
    const gchar *name, const gchar *json_body, const gchar *extra_query, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk, GBytes **out_body, GBytes **out_error)
{
  g_autofree gchar *base_url = NULL;
  g_autofree gchar *access_token = NULL;
  g_autofree gchar *session_token = NULL;
  wyrelog_error_t rc = client_fact_prepare (client, WYL_TENANT_DEFAULT,
          guard_timestamp, guard_loc_class, guard_risk, &base_url,
          &access_token, &session_token);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *guard_query = client_fact_guard_query (WYL_TENANT_DEFAULT,
          guard_timestamp, guard_loc_class, guard_risk,
          access_token != NULL && access_token[0] != '\0' ? NULL :
          session_token);
  g_autofree gchar *uri = NULL;
  if (action == NULL) {
    uri = g_strdup_printf ("%s/tenants?%s", base_url, guard_query);
  } else {
    g_autofree gchar *escaped_name = g_uri_escape_string (name, NULL, TRUE);
    uri = g_strdup_printf ("%s/tenants/%s?%s&name=%s", base_url, action,
            guard_query, escaped_name);
    if (extra_query != NULL) {
      gchar *extended = g_strconcat (uri, "&", extra_query, NULL);
      g_free (uri);
      uri = extended;
    }
  }
  g_autoptr (SoupMessage) message = soup_message_new ((action == NULL || g_strcmp0 (action, "show") == 0) ? "GET"
      : "POST", uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  client_fact_attach_auth (message, access_token);
  if (json_body != NULL) {
    g_autoptr (GBytes) request = g_bytes_new (json_body, strlen (json_body));
    soup_message_set_request_body_from_bytes (message, "application/json",
        request);
  }
  rc = client_send_fact_message_full (client, message, out_body, out_error);
  if (rc != WYRELOG_E_OK && client->last_http_status == 503)
    return WYRELOG_E_BUSY;
  return rc;
}

static wyrelog_error_t
client_tenant_request (WylClient *client, const gchar *action,
    const gchar *name, const gchar *json_body, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk, GBytes **out_body)
{
  return client_tenant_request_full (client, action, name, json_body, NULL,
             guard_timestamp, guard_loc_class, guard_risk, out_body, NULL);
}

wyrelog_error_t
wyl_client_tenant_delete (WylClient *client, const gchar *name,
    const gchar *request_id, gint64 guard_timestamp, const gchar *guard_loc_class,
    gint64 guard_risk, gchar **out_holders)
{
  if (out_holders != NULL) *out_holders = NULL;
  if (name == NULL || !wyl_request_id_is_canonical (request_id)) return WYRELOG_E_INVALID;
  g_autofree gchar *extra = g_strdup_printf ("request_id=%s", request_id);
  g_autoptr (GBytes) body = NULL, error = NULL;
  wyrelog_error_t rc = client_tenant_request_full (client, "delete", name, NULL,
          extra, guard_timestamp, guard_loc_class, guard_risk, &body, &error);
  if (rc != WYRELOG_E_OK) {
    if (out_holders != NULL && error != NULL) {
      gsize size = 0; const gchar *data = g_bytes_get_data (error, &size);
      *out_holders = parse_simple_json_string_member (data, size, "holders");
    }
    return rc;
  }
  gsize size = 0; const gchar *data = g_bytes_get_data (body, &size);
  g_autofree gchar *returned_tenant = parse_simple_json_string_member (data, size, "tenant");
  g_autofree gchar *returned_request = parse_simple_json_string_member (data, size, "request_id");
  gboolean ok = FALSE, deleted = FALSE;
  return parse_simple_json_bool_member (data, size, "ok", &ok) && ok
         && parse_simple_json_bool_member (data, size, "deleted", &deleted) && deleted
         && g_strcmp0 (returned_tenant, name) == 0 && g_strcmp0 (returned_request, request_id) == 0
      ? WYRELOG_E_OK : WYRELOG_E_IO;
}

wyrelog_error_t
wyl_client_tenant_show (WylClient *client, const gchar *name,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientTenant *out_tenant)
{
  if (out_tenant == NULL || name == NULL || name[0] == '\0')
    return WYRELOG_E_INVALID;
  wyl_client_tenant_clear (out_tenant);
  g_autoptr (GBytes) body = NULL;
  wyrelog_error_t rc = client_tenant_request (client, "show", name, NULL,
          guard_timestamp, guard_loc_class, guard_risk, &body);
  if (rc != WYRELOG_E_OK)
    return rc;
  gsize size = 0;
  const gchar *data = g_bytes_get_data (body, &size);
  g_auto (WylClientTenantList) tenants = { 0 };
  if (wyl_client_tenant_list_decode (data, size, &tenants) != WYRELOG_E_OK
      || tenants.len != 1 || g_strcmp0 (tenants.items[0].tenant_id, name) != 0)
    return WYRELOG_E_IO;
  *out_tenant = tenants.items[0];
  memset (&tenants.items[0], 0, sizeof tenants.items[0]);
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_client_tenant_transfer_owner (WylClient *client, const gchar *name,
    const gchar *target, const gchar *request_id, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk, gboolean *out_changed)
{
  if (name == NULL || name[0] == '\0' || target == NULL || target[0] == '\0'
      || !wyl_request_id_is_canonical (request_id) || out_changed == NULL)
    return WYRELOG_E_INVALID;
  *out_changed = FALSE;
  g_autofree gchar *escaped = g_uri_escape_string (target, NULL, TRUE);
  g_autofree gchar *extra = g_strdup_printf ("to=%s&request_id=%s", escaped, request_id);
  g_autoptr (GBytes) body = NULL;
  wyrelog_error_t rc = client_tenant_request_full (client, "transfer-owner", name,
          NULL, extra, guard_timestamp, guard_loc_class, guard_risk, &body, NULL);
  if (rc != WYRELOG_E_OK)
    return rc;
  gsize size = 0;
  const gchar *data = g_bytes_get_data (body, &size);
  g_autofree gchar *tenant = parse_simple_json_string_member (data, size, "tenant");
  g_autofree gchar *owner = parse_simple_json_string_member (data, size, "owner");
  gboolean ok = FALSE;
  gboolean changed = FALSE;
  if (!parse_simple_json_bool_member (data, size, "ok", &ok) || !ok
      || !parse_simple_json_bool_member (data, size, "changed", &changed)
      || g_strcmp0 (tenant, name) != 0 || g_strcmp0 (owner, target) != 0)
    return WYRELOG_E_IO;
  *out_changed = changed;
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_client_tenant_list (WylClient *client, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk,
    WylClientTenantList *out_tenants)
{
  if (out_tenants == NULL)
    return WYRELOG_E_INVALID;
  wyl_client_tenant_list_clear (out_tenants);
  g_autoptr (GBytes) body = NULL;
  wyrelog_error_t rc = client_tenant_request (client, NULL, NULL, NULL,
          guard_timestamp, guard_loc_class, guard_risk, &body);
  if (rc != WYRELOG_E_OK)
    return rc;
  gsize size = 0;
  const gchar *data = g_bytes_get_data (body, &size);
  if (wyl_client_tenant_list_decode (data, size, out_tenants) != WYRELOG_E_OK)
    return WYRELOG_E_IO;
  return WYRELOG_E_OK;
}

static wyrelog_error_t
client_tenant_mutation (WylClient *client, const gchar *action,
    const gchar *name, const gchar *json_body, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk, gboolean *out_changed)
{
  if (out_changed == NULL || name == NULL || name[0] == '\0')
    return WYRELOG_E_INVALID;
  *out_changed = FALSE;
  g_autoptr (GBytes) body = NULL;
  wyrelog_error_t rc = client_tenant_request (client, action, name,
          json_body, guard_timestamp, guard_loc_class, guard_risk, &body);
  if (rc != WYRELOG_E_OK)
    return rc;
  gsize size = 0;
  const gchar *data = g_bytes_get_data (body, &size);
  gboolean ok = FALSE;
  gboolean changed = FALSE;
  g_autofree gchar *tenant = parse_simple_json_string_member (data, size,
          "tenant");
  if (!parse_simple_json_bool_member (data, size, "ok", &ok)
      || !parse_simple_json_bool_member (data, size, "changed", &changed)
      || !ok || g_strcmp0 (tenant, name) != 0)
    return WYRELOG_E_IO;
  *out_changed = changed;
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_client_tenant_create (WylClient *client, const gchar *name,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    gboolean *out_changed)
{
  return client_tenant_mutation (client, "create", name, NULL,
             guard_timestamp, guard_loc_class, guard_risk, out_changed);
}

wyrelog_error_t
wyl_client_tenant_unseal (WylClient *client, const gchar *name,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    gboolean *out_changed)
{
  return client_tenant_mutation (client, "unseal", name, NULL,
             guard_timestamp, guard_loc_class, guard_risk, out_changed);
}

wyrelog_error_t
wyl_client_tenant_seal (WylClient *client, const gchar *name,
    const gchar *request_id, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk, gboolean *out_changed)
{
  if (out_changed != NULL)
    *out_changed = FALSE;
  if (!wyl_request_id_is_canonical (request_id))
    return WYRELOG_E_INVALID;
  g_autoptr (GString) json =
      g_string_new ("{\"version\":\"1\",\"request_id\":");
  append_json_string (json, request_id);
  g_string_append_c (json, '}');
  return client_tenant_mutation (client, "seal", name, json->str,
             guard_timestamp, guard_loc_class, guard_risk, out_changed);
}

/* Owner-issued data credentials (#1477): /tenants/data-credentials as the
 * __wr_default session. */
static gboolean
client_data_credential_operations_are_valid (const gchar *operations)
{
  static const gchar *const names[] = {
    "query", "infer", "insert", "delete", "update",
  };
  guint seen = 0;
  if (operations == NULL)
    return FALSE;
  for (const gchar *p = operations;;) {
    const gchar *end = strchr (p, ',');
    gsize len = end != NULL ? (gsize) (end - p) : strlen (p);
    guint bit = G_N_ELEMENTS (names);
    for (guint i = 0; i < G_N_ELEMENTS (names); i++)
      if (strlen (names[i]) == len && memcmp (names[i], p, len) == 0)
        bit = i;
    if (bit == G_N_ELEMENTS (names) || (seen & (1u << bit)) != 0)
      return FALSE;
    seen |= 1u << bit;
    if (end == NULL)
      return TRUE;
    p = end + 1;
  }
}

/* The graphs field of an issue body: "*" for every graph, otherwise the
 * names joined by commas.  NULL when all_graphs disagrees with graphs or a
 * name is one the daemon refuses. */
static gchar *
client_data_credential_graphs_join (const gchar *const *graphs,
    gboolean all_graphs)
{
  gboolean empty = graphs == NULL || graphs[0] == NULL;
  if (all_graphs != empty)
    return NULL;
  if (all_graphs)
    return g_strdup ("*");
  for (guint i = 0; graphs[i] != NULL; i++) {
    gsize len = strlen (graphs[i]);
    if (i >= WYL_DATA_CREDENTIAL_MAX_GRAPHS || len == 0 || len > 255
        || strchr (graphs[i], ',') != NULL || g_str_equal (graphs[i], "*")
        || !g_utf8_validate (graphs[i], (gssize) len, NULL))
      return NULL;
    for (guint j = 0; j < i; j++)
      if (g_str_equal (graphs[i], graphs[j]))
        return NULL;
  }
  return g_strjoinv (",", (gchar **) graphs);
}

static wyrelog_error_t
client_data_credential_status_error (guint status)
{
  switch (status) {
    case 400:
      return WYRELOG_E_INVALID;
    case 401:
      return WYRELOG_E_AUTH;
    case 403:
    case 409:
      return WYRELOG_E_POLICY;
    case 404:
      return WYRELOG_E_NOT_FOUND;
    case 503:
      return WYRELOG_E_BUSY;
    default:
      return WYRELOG_E_IO;
  }
}

static void
client_data_credential_body_free (gchar *data, gsize len)
{
  if (data == NULL)
    return;
  sodium_memzero (data, len);
  g_free (data);
}

/* Reads the response into one zeroed buffer that is sized once and never
 * moved, so the body, and a secret in it, is never copied by a growing
 * buffer.  The buffer holds max_body bytes, or the Content-Length when the
 * response declares one; a body above max_body is refused.  An error status
 * whose body is above max_body still succeeds, with no body, so the caller
 * keeps the status but not the daemon's error code.  On success *out_data
 * holds *out_len bytes (or is NULL); the caller wipes and frees it with
 * client_data_credential_body_free(). */
static wyrelog_error_t
client_data_credential_send (WylClient *client, SoupMessage *message,
    gsize max_body, gchar **out_data, gsize *out_len)
{
  if (!client_prepare_transport (client, message))
    return WYRELOG_E_INVALID;
  g_autoptr (GError) error = NULL;
  WylClientTimeout timeout;
  wyrelog_error_t rc = WYRELOG_E_IO;
  client_timeout_begin (client, &timeout);
  g_autoptr (GInputStream) stream = soup_session_send (client->session,
          message, timeout.cancellable, &error);
  if (stream != NULL) {
    guint status = soup_message_get_status (message);
    gboolean success = status >= 200 && status < 300;
    client->last_http_status = status;
    SoupMessageHeaders *headers = soup_message_get_response_headers (message);
    /* libsoup reports 0, not -1, for a body without Content-Length. */
    gboolean declared = soup_message_headers_get_encoding (headers)
        == SOUP_ENCODING_CONTENT_LENGTH;
    goffset content_length = declared
        ? soup_message_headers_get_content_length (headers) : -1;
    if (content_length >= 0 && (guint64) content_length > max_body) {
      if (!success)
        rc = WYRELOG_E_OK;
    } else {
      gsize capacity = content_length >= 0 ? (gsize) content_length : max_body;
      gchar *data = g_malloc0 (capacity + 1);
      gsize len = 0;
      gboolean done = FALSE;
      while (len <= capacity) {
        gssize n_read = g_input_stream_read (stream, data + len,
                capacity + 1 - len, timeout.cancellable, &error);
        if (n_read < 0)
          break;
        if (n_read == 0) {
          done = TRUE;
          break;
        }
        len += (gsize) n_read;
      }
      if (done) {
        rc = WYRELOG_E_OK;
        client->last_response_complete = TRUE;
        *out_data = data;
        *out_len = len;
      } else {
        if (len > capacity && !success)
          rc = WYRELOG_E_OK;
        client_data_credential_body_free (data, capacity + 1);
      }
    }
    (void) g_input_stream_close (stream, timeout.cancellable, NULL);
  }
  if (client->data_only && g_error_matches (error, G_TLS_ERROR, G_TLS_ERROR_BAD_CERTIFICATE))
    client->last_error_code = g_strdup ("tls_certificate_verification_failed");
  client_timeout_end (&timeout);
  return rc;
}

/* GET /tenants/data-credentials, or POST /tenants/data-credentials/<action>,
 * for tenant.  On success *out_data is the 2xx body; on an error status the
 * daemon's error code is kept and the body is dropped. */
static wyrelog_error_t
client_data_credential_request (WylClient *client, const gchar *action,
    const gchar *tenant, const gchar *json_body, gboolean secret,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    gchar **out_data, gsize *out_len)
{
  g_autofree gchar *base_url = NULL;
  g_autofree gchar *access_token = NULL;
  g_autofree gchar *session_token = NULL;
  gchar *data = NULL;
  gsize len = 0;
  *out_data = NULL;
  *out_len = 0;
  if (client == NULL || !WYL_IS_CLIENT (client))
    return WYRELOG_E_INVALID;
  wyl_client_clear_last_http_error (client);
  if (!wyl_policy_store_tenant_id_is_valid (tenant))
    return WYRELOG_E_INVALID;
  wyrelog_error_t rc = client_fact_prepare (client, WYL_TENANT_DEFAULT,
          guard_timestamp, guard_loc_class, guard_risk, &base_url,
          &access_token, &session_token);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (secret && !wyl_client_secret_url_is_canonical_literal_loopback
        (base_url))
    return WYRELOG_E_INVALID;
  gboolean has_access = access_token != NULL && access_token[0] != '\0';
  g_autofree gchar *guard_query = client_fact_guard_query (WYL_TENANT_DEFAULT,
          guard_timestamp, guard_loc_class, guard_risk,
          has_access ? NULL : session_token);
  g_autofree gchar *escaped_tenant = g_uri_escape_string (tenant, NULL, TRUE);
  g_autofree gchar *uri = g_strdup_printf
        ("%s/tenants/data-credentials%s%s?%s&name=%s", base_url,
          action != NULL ? "/" : "", action != NULL ? action : "", guard_query,
          escaped_tenant);
  g_autoptr (SoupMessage) message = soup_message_new (action != NULL ? "POST"
      : "GET", uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  client_fact_attach_auth (message, access_token);
  if (json_body != NULL) {
    g_autoptr (GBytes) request = g_bytes_new (json_body, strlen (json_body));
    soup_message_set_request_body_from_bytes (message, "application/json",
        request);
  }
  rc = client_data_credential_send (client, message, secret ?
          WYL_CLIENT_DATA_CREDENTIAL_SECRET_MAX_DOCUMENT :
          WYL_CLIENT_DATA_CREDENTIAL_LIST_MAX_DOCUMENT, &data, &len);
  if (rc != WYRELOG_E_OK)
    return rc;
  guint status = client->last_http_status;
  if (status < 200 || status >= 300) {
    client_store_fact_error_code (client, data, len);
    client_data_credential_body_free (data, len);
    return client_data_credential_status_error (status);
  }
  *out_data = data;
  *out_len = len;
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_client_tenant_data_credential_list (WylClient *client,
    const gchar *tenant, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk,
    WylClientDataCredentialList *out_list)
{
  gchar *data = NULL;
  gsize len = 0;
  if (out_list == NULL)
    return WYRELOG_E_INVALID;
  wyl_client_data_credential_list_clear (out_list);
  wyrelog_error_t rc = client_data_credential_request (client, NULL, tenant,
          NULL, FALSE, guard_timestamp, guard_loc_class, guard_risk, &data,
          &len);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (wyl_client_data_credential_list_decode (data, len, tenant, out_list)
      != WYRELOG_E_OK)
    rc = WYRELOG_E_IO;
  client_data_credential_body_free (data, len);
  return rc;
}

/* Sends an issue or rotate and decodes its answer.  The body is wiped on
 * every path; a refused answer leaves nothing in out_result. */
static wyrelog_error_t
client_data_credential_secret_request (WylClient *client, const gchar *action,
    const gchar *tenant, const gchar *json_body, const gchar *rotated_from,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientDataCredentialSecretResult *out_result)
{
  gchar *data = NULL;
  gsize len = 0;
  wyrelog_error_t rc = client_data_credential_request (client, action, tenant,
          json_body, TRUE, guard_timestamp, guard_loc_class, guard_risk, &data,
          &len);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (wyl_client_data_credential_secret_result_decode (data, len, tenant,
      rotated_from, out_result) != WYRELOG_E_OK)
    rc = WYRELOG_E_IO;
  else if (out_result->replayed)
    rc = WYRELOG_E_CONFLICT;
  client_data_credential_body_free (data, len);
  return rc;
}

wyrelog_error_t
wyl_client_tenant_data_credential_issue (WylClient *client,
    const WylClientDataCredentialIssueRequest *request,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientDataCredentialSecretResult *out_result)
{
  if (client != NULL && WYL_IS_CLIENT (client))
    wyl_client_clear_last_http_error (client);
  if (out_result == NULL)
    return WYRELOG_E_INVALID;
  wyl_client_data_credential_secret_result_clear (out_result);
  if (request == NULL || !wyl_request_id_is_canonical (request->request_id)
      || !client_data_credential_operations_are_valid (request->operations)
      || request->expires_in_seconds < 1
      || request->expires_in_seconds > G_MAXINT64 / G_USEC_PER_SEC)
    return WYRELOG_E_INVALID;
  g_autofree gchar *graphs = client_data_credential_graphs_join
        (request->graphs, request->all_graphs);
  if (graphs == NULL)
    return WYRELOG_E_INVALID;
  g_autoptr (GString) json = g_string_new ("{\"request_id\":");
  append_json_string (json, request->request_id);
  g_string_append (json, ",\"operations\":");
  append_json_string (json, request->operations);
  g_string_append (json, ",\"graphs\":");
  append_json_string (json, graphs);
  g_string_append_printf (json, ",\"expires_in_seconds\":%" G_GINT64_FORMAT
      "}", request->expires_in_seconds);
  return client_data_credential_secret_request (client, "issue",
             request->tenant, json->str, NULL, guard_timestamp, guard_loc_class,
             guard_risk, out_result);
}

wyrelog_error_t
wyl_client_tenant_data_credential_rotate (WylClient *client,
    const gchar *tenant, const gchar *credential_id, const gchar *request_id,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientDataCredentialSecretResult *out_result)
{
  if (client != NULL && WYL_IS_CLIENT (client))
    wyl_client_clear_last_http_error (client);
  if (out_result == NULL)
    return WYRELOG_E_INVALID;
  wyl_client_data_credential_secret_result_clear (out_result);
  if (credential_id == NULL || !wyl_data_credential_id_is_canonical
        (credential_id, strlen (credential_id))
      || !wyl_request_id_is_canonical (request_id))
    return WYRELOG_E_INVALID;
  g_autoptr (GString) json = g_string_new ("{\"credential_id\":");
  append_json_string (json, credential_id);
  g_string_append (json, ",\"request_id\":");
  append_json_string (json, request_id);
  g_string_append_c (json, '}');
  return client_data_credential_secret_request (client, "rotate", tenant,
             json->str, credential_id, guard_timestamp, guard_loc_class,
             guard_risk, out_result);
}

wyrelog_error_t
wyl_client_tenant_data_credential_revoke (WylClient *client,
    const gchar *tenant, const gchar *credential_id, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk, gboolean *out_changed)
{
  gchar *data = NULL;
  gsize len = 0;
  if (client != NULL && WYL_IS_CLIENT (client))
    wyl_client_clear_last_http_error (client);
  if (out_changed == NULL)
    return WYRELOG_E_INVALID;
  *out_changed = FALSE;
  if (credential_id == NULL || !wyl_data_credential_id_is_canonical
        (credential_id, strlen (credential_id)))
    return WYRELOG_E_INVALID;
  g_autoptr (GString) json = g_string_new ("{\"credential_id\":");
  append_json_string (json, credential_id);
  g_string_append_c (json, '}');
  wyrelog_error_t rc = client_data_credential_request (client, "revoke",
          tenant, json->str, FALSE, guard_timestamp, guard_loc_class,
          guard_risk, &data, &len);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (wyl_client_data_credential_revoke_decode (data, len, tenant,
      credential_id, out_changed) != WYRELOG_E_OK)
    rc = WYRELOG_E_IO;
  client_data_credential_body_free (data, len);
  return rc;
}

void
wyl_client_fact_forget_result_clear (WylClientFactForgetResult *result)
{
  if (result == NULL)
    return;
  g_clear_pointer (&result->mutation_class, g_free);
  g_clear_pointer (&result->degraded_class, g_free);
  *result = (WylClientFactForgetResult) { 0 };
}

/* The daemon's forget body reader accepts no \u escape, so a control
 * character cannot be sent.  It also finds each key by its first quoted
 * occurrence, so a value that spells a later key makes the daemon refuse the
 * body with 400; the exact names are refused here instead, which gives the
 * caller a local error.  Other values containing a quoted key name still
 * reach the daemon and get its 400.  Neither case is ever misread. */
static gboolean
client_forget_field_is_valid (const gchar *value)
{
  if (value == NULL || value[0] == '\0')
    return FALSE;
  for (const guchar * p = (const guchar *) value; *p != '\0'; p++) {
    if (*p < 0x20 || *p == 0x7f)
      return FALSE;
  }
  return TRUE;
}

#define WYL_CLIENT_FACT_FORGET_MAX_BODY 4096

/* Forget and repair share one request and one receipt: a JSON body naming
 * the batch, the operator and the reason, sent with METHOD to the
 * relation's OP_SUFFIX route, and the forget outcome in the answer.  Only
 * the code the daemon gives a post-erase audit failure differs. */
static wyrelog_error_t
client_fact_erase_batch (WylClient *client, const gchar *tenant,
    const gchar *graph, const gchar *namespace_id, const gchar *relation,
    guint32 schema_version, const gchar *batch_id, const gchar *operator_id,
    const gchar *reason, gint64 guard_timestamp, const gchar *guard_loc_class,
    gint64 guard_risk, const gchar *op_suffix, const gchar *method,
    const gchar *audit_failed_code, WylClientFactForgetResult *out_result)
{
  if (out_result == NULL)
    return WYRELOG_E_INVALID;
  wyl_client_fact_forget_result_clear (out_result);
  if (graph == NULL || graph[0] == '\0' || namespace_id == NULL ||
      namespace_id[0] == '\0' || relation == NULL || relation[0] == '\0' ||
      schema_version == 0 || !client_forget_field_is_valid (batch_id) ||
      !client_forget_field_is_valid (operator_id) ||
      !client_forget_field_is_valid (reason) ||
      g_strcmp0 (batch_id, "operator") == 0 ||
      g_strcmp0 (batch_id, "reason") == 0 ||
      g_strcmp0 (operator_id, "reason") == 0)
    return WYRELOG_E_INVALID;

  g_autoptr (GString) request = g_string_new ("{\"batch_id\":");
  append_json_string (request, batch_id);
  g_string_append (request, ",\"operator\":");
  append_json_string (request, operator_id);
  g_string_append (request, ",\"reason\":");
  append_json_string (request, reason);
  g_string_append_c (request, '}');
  if (request->len > WYL_CLIENT_FACT_FORGET_MAX_BODY)
    return WYRELOG_E_INVALID;

  g_autofree gchar *base_url = NULL;
  g_autofree gchar *access_token = NULL;
  g_autofree gchar *session_token = NULL;
  wyrelog_error_t rc = client_fact_prepare (client, tenant, guard_timestamp,
          guard_loc_class, guard_risk, &base_url, &access_token, &session_token);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *guard_query = client_fact_guard_query (tenant,
          guard_timestamp, guard_loc_class, guard_risk,
          access_token != NULL && access_token[0] != '\0' ? NULL : session_token);
  g_autofree gchar *escaped_tenant = g_uri_escape_string (tenant, NULL, TRUE);
  g_autofree gchar *escaped_graph = g_uri_escape_string (graph, NULL, TRUE);
  g_autofree gchar *escaped_relation = g_uri_escape_string (relation, NULL,
          TRUE);
  g_autofree gchar *escaped_namespace = g_uri_escape_string (namespace_id,
          NULL, TRUE);
  g_autofree gchar *uri = g_strdup_printf
        ("%s/facts/%s/%s/%s%s?%s&namespace=%s&schema_version=%u",
          base_url, escaped_tenant, escaped_graph, escaped_relation, op_suffix,
          guard_query, escaped_namespace, schema_version);
  g_autoptr (SoupMessage) message = soup_message_new (method, uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  client_fact_attach_auth (message, access_token);
  g_autoptr (GBytes) request_body = g_bytes_new (request->str, request->len);
  soup_message_set_request_body_from_bytes (message, "application/json",
      request_body);

  wyl_client_clear_last_http_error (client);
  g_autoptr (GError) error = NULL;
  g_autoptr (GBytes) body = client_session_send_and_read (client, message,
          &error);
  if (body == NULL)
    return WYRELOG_E_IO;
  guint status = soup_message_get_status (message);
  client->last_http_status = status;
  gsize size = 0;
  const gchar *data = g_bytes_get_data (body, &size);

  if (status == 200) {
    gboolean ok = FALSE;
    gboolean committed = FALSE;
    if (!parse_simple_json_bool_member (data, size, "ok", &ok) || !ok
        || !parse_simple_json_bool_member (data, size, "committed",
        &committed) || !committed
        || !parse_simple_json_uint64_member (data, size, "rows_purged",
        &out_result->rows_purged)
        || !parse_simple_json_bool_member (data, size, "queryable",
        &out_result->queryable)
        || !parse_simple_json_bool_member (data, size, "reconcile",
        &out_result->reconcile)
        || !parse_simple_json_uint64_member (data, size, "engine_generation",
        &out_result->engine_generation)) {
      wyl_client_fact_forget_result_clear (out_result);
      return WYRELOG_E_IO;
    }
    out_result->mutation_class = parse_simple_json_string_member (data, size,
            "mutation_class");
    out_result->degraded_class = parse_simple_json_string_member (data, size,
            "degraded_class");
    if (out_result->mutation_class == NULL) {
      wyl_client_fact_forget_result_clear (out_result);
      return WYRELOG_E_IO;
    }
    out_result->purged = TRUE;
    out_result->audit_recorded = TRUE;
    return WYRELOG_E_OK;
  }

  client_store_fact_error_code (client, data, size);
  /* The rows are gone even though no audit event was recorded; report it so
   * the caller does not retry an erasure that already happened. */
  if (status == 500 && g_strcmp0 (client->last_error_code,
      audit_failed_code) == 0) {
    gboolean purged = FALSE;
    if (parse_simple_json_bool_member (data, size, "purged", &purged)
        && purged && parse_simple_json_uint64_member (data, size,
        "rows_purged", &out_result->rows_purged)) {
      out_result->mutation_class = parse_simple_json_string_member (data,
              size, "mutation_class");
      out_result->purged = TRUE;
      out_result->audit_recorded = FALSE;
    } else {
      wyl_client_fact_forget_result_clear (out_result);
    }
    return WYRELOG_E_IO;
  }
  if (status == 400)
    return WYRELOG_E_INVALID;
  if (status == 401)
    return WYRELOG_E_AUTH;
  if (status == 403 || status == 409)
    return WYRELOG_E_POLICY;
  if (status == 404)
    return WYRELOG_E_NOT_FOUND;
  if (status == 503)
    return WYRELOG_E_BUSY;
  return WYRELOG_E_IO;
}

wyrelog_error_t
wyl_client_fact_forget_batch (WylClient *client, const gchar *tenant,
    const gchar *graph, const gchar *namespace_id, const gchar *relation,
    guint32 schema_version, const gchar *batch_id, const gchar *operator_id,
    const gchar *reason, gint64 guard_timestamp, const gchar *guard_loc_class,
    gint64 guard_risk, WylClientFactForgetResult *out_result)
{
  return client_fact_erase_batch (client, tenant, graph, namespace_id,
             relation, schema_version, batch_id, operator_id, reason,
             guard_timestamp, guard_loc_class, guard_risk, ":forget", "DELETE",
             "fact_forget_audit_failed", out_result);
}

wyrelog_error_t
wyl_client_fact_repair_batch (WylClient *client, const gchar *tenant,
    const gchar *graph, const gchar *namespace_id, const gchar *relation,
    guint32 schema_version, const gchar *batch_id, const gchar *operator_id,
    const gchar *reason, gint64 guard_timestamp, const gchar *guard_loc_class,
    gint64 guard_risk, WylClientFactForgetResult *out_result)
{
  return client_fact_erase_batch (client, tenant, graph, namespace_id,
             relation, schema_version, batch_id, operator_id, reason,
             guard_timestamp, guard_loc_class, guard_risk, ":repair", "POST",
             "fact_orphan_repair_audit_failed", out_result);
}

wyrelog_error_t
wyl_client_fact_schema_register_with_max_rows_result (WylClient *client,
    const gchar *tenant,
    const gchar *graph, const gchar *namespace_id, const gchar *relation,
    guint32 schema_version, const WylClientFactColumn *columns,
    gsize n_columns, guint max_rows, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk,
    WylClientFactSchemaRegisterResult *out_result)
{
  wyl_client_fact_schema_register_result_clear (out_result);
  if (graph == NULL || graph[0] == '\0' || namespace_id == NULL ||
      namespace_id[0] == '\0' || relation == NULL || relation[0] == '\0' ||
      schema_version == 0 || columns == NULL || n_columns == 0)
    return WYRELOG_E_INVALID;
  g_autoptr (GString) tsv =
      g_string_new ("column_name\tcolumn_type\tnullable\tvisible\n");
  for (gsize i = 0; i < n_columns; i++) {
    if (columns[i].name == NULL || columns[i].name[0] == '\0' ||
        columns[i].type == NULL || columns[i].type[0] == '\0' ||
        strchr (columns[i].name, '\t') != NULL ||
        strchr (columns[i].type, '\t') != NULL)
      return WYRELOG_E_INVALID;
    g_string_append_printf (tsv, "%s\t%s\t%s\t%s\n", columns[i].name,
        columns[i].type, columns[i].nullable ? "true" : "false",
        columns[i].visible ? "true" : "false");
  }

  g_autofree gchar *base_url = NULL;
  g_autofree gchar *access_token = NULL;
  g_autofree gchar *session_token = NULL;
  wyrelog_error_t rc = client_fact_prepare (client, tenant, guard_timestamp,
          guard_loc_class, guard_risk, &base_url, &access_token, &session_token);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *guard_query = client_fact_guard_query (tenant,
          guard_timestamp, guard_loc_class, guard_risk,
          access_token != NULL && access_token[0] != '\0' ? NULL : session_token);
  g_autofree gchar *escaped_graph = g_uri_escape_string (graph, NULL, TRUE);
  g_autofree gchar *escaped_namespace = g_uri_escape_string (namespace_id,
          NULL, TRUE);
  g_autofree gchar *escaped_relation = g_uri_escape_string (relation, NULL,
          TRUE);
  g_autoptr (GString) uri = g_string_new (NULL);
  g_string_printf (uri,
      "%s/facts/schema/register?%s&graph=%s&namespace=%s&relation=%s"
      "&schema_version=%u", base_url, guard_query, escaped_graph,
      escaped_namespace, escaped_relation, schema_version);
  if (max_rows > 0)
    g_string_append_printf (uri, "&max_rows=%u", max_rows);
  g_autoptr (SoupMessage) message = soup_message_new ("POST", uri->str);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  client_fact_attach_auth (message, access_token);
  g_autoptr (GBytes) body = g_bytes_new (tsv->str, tsv->len);
  soup_message_set_request_body_from_bytes (message,
      "text/tab-separated-values", body);
  g_autoptr (GBytes) response = NULL;
  rc = client_send_fact_message (client, message,
          out_result != NULL ? &response : NULL);
  if (rc != WYRELOG_E_OK || out_result == NULL)
    return rc;
  gsize size = 0;
  const gchar *data = g_bytes_get_data (response, &size);
  if (wyl_client_fact_schema_register_result_decode (data, size, tenant,
      graph, namespace_id, relation, out_result) != WYRELOG_E_OK)
    return WYRELOG_E_IO;
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_client_fact_schema_register_with_max_rows (WylClient *client,
    const gchar *tenant, const gchar *graph, const gchar *namespace_id,
    const gchar *relation, guint32 schema_version,
    const WylClientFactColumn *columns, gsize n_columns, guint max_rows,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk)
{
  return wyl_client_fact_schema_register_with_max_rows_result (client, tenant,
             graph, namespace_id, relation, schema_version, columns,
             n_columns, max_rows, guard_timestamp, guard_loc_class, guard_risk,
             NULL);
}

wyrelog_error_t
wyl_client_fact_schema_register (WylClient *client, const gchar *tenant,
    const gchar *graph, const gchar *namespace_id, const gchar *relation,
    guint32 schema_version, const WylClientFactColumn *columns,
    gsize n_columns, gint64 guard_timestamp, const gchar *guard_loc_class,
    gint64 guard_risk)
{
  return wyl_client_fact_schema_register_with_max_rows (client, tenant, graph,
             namespace_id, relation, schema_version, columns, n_columns, 0,
             guard_timestamp, guard_loc_class, guard_risk);
}

void
wyl_client_fact_rule_pack_clear (WylClientFactRulePack *pack)
{
  if (pack == NULL)
    return;
  g_free (pack->tenant_id);
  g_free (pack->graph_id);
  g_free (pack->pack_digest);
  memset (pack, 0, sizeof *pack);
}

void
wyl_client_fact_rule_pack_rejection_clear (WylClientFactRulePackRejection *
    rejection)
{
  if (rejection == NULL)
    return;
  g_free (rejection->reason);
  g_free (rejection->cycle_rules);
  memset (rejection, 0, sizeof *rejection);
}

static gboolean
client_rule_pack_digest_is_well_formed (const gchar *digest)
{
  if (digest == NULL || strlen (digest) != 64)
    return FALSE;
  for (const gchar * p = digest; *p != '\0'; p++)
    if (!g_ascii_isdigit (*p) && (*p < 'a' || *p > 'f'))
      return FALSE;
  return TRUE;
}

static gboolean
client_parse_uint_member (const gchar *data, gsize size, const gchar *member,
    guint *out_value)
{
  guint64 value = 0;
  if (!parse_simple_json_uint64_member (data, size, member, &value)
      || value > G_MAXUINT)
    return FALSE;
  *out_value = (guint) value;
  return TRUE;
}

/* "cycle_rules":[n,...] of a rule_pack_cycle refusal; absent is empty. */
static gboolean
client_parse_cycle_rules (const gchar *data, gsize size,
    WylClientFactRulePackRejection *rejection)
{
  const gchar *needle = "\"cycle_rules\":[";
  const gchar *at = g_strstr_len (data, (gssize) size, needle);
  if (at == NULL)
    return TRUE;
  const gchar *p = at + strlen (needle);
  const gchar *limit = data + size;
  g_autoptr (GArray) rules = g_array_new (FALSE, FALSE, sizeof (guint));
  while (p < limit && *p != ']') {
    if (!g_ascii_isdigit (*p))
      return FALSE;
    guint64 value = 0;
    while (p < limit && g_ascii_isdigit (*p)) {
      value = value * 10 + (guint64) (*p - '0');
      if (value > G_MAXUINT)
        return FALSE;
      p++;
    }
    guint rule = (guint) value;
    g_array_append_val (rules, rule);
    if (p < limit && *p == ',')
      p++;
  }
  if (p >= limit || rules->len == 0)
    return FALSE;
  rejection->n_cycle_rules = rules->len;
  rejection->cycle_rules = (guint *) g_array_free (g_steal_pointer (&rules),
          FALSE);
  return TRUE;
}

wyrelog_error_t
wyl_client_fact_rule_pack_register (WylClient *client, const gchar *tenant,
    const gchar *graph, const gchar *pack, gsize pack_len,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientFactRulePack *out_pack,
    WylClientFactRulePackRejection *out_rejection)
{
  if (out_pack == NULL || out_rejection == NULL)
    return WYRELOG_E_INVALID;
  wyl_client_fact_rule_pack_clear (out_pack);
  wyl_client_fact_rule_pack_rejection_clear (out_rejection);
  if (graph == NULL || graph[0] == '\0' || pack == NULL)
    return WYRELOG_E_INVALID;
  g_autofree gchar *base_url = NULL;
  g_autofree gchar *access_token = NULL;
  g_autofree gchar *session_token = NULL;
  wyrelog_error_t rc = client_fact_prepare (client, tenant, guard_timestamp,
          guard_loc_class, guard_risk, &base_url, &access_token, &session_token);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *guard_query = client_fact_guard_query (tenant,
          guard_timestamp, guard_loc_class, guard_risk,
          access_token != NULL && access_token[0] != '\0' ? NULL :
          session_token);
  g_autofree gchar *escaped_graph = g_uri_escape_string (graph, NULL, TRUE);
  g_autofree gchar *uri = g_strdup_printf
        ("%s/facts/rule-pack/register?%s&graph=%s", base_url, guard_query,
          escaped_graph);
  g_autoptr (SoupMessage) message = soup_message_new ("POST", uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  client_fact_attach_auth (message, access_token);
  g_autoptr (GBytes) request = g_bytes_new (pack, pack_len);
  soup_message_set_request_body_from_bytes (message, "text/plain", request);

  g_autoptr (GBytes) body = NULL;
  g_autoptr (GBytes) error_body = NULL;
  rc = client_send_fact_message_full (client, message, &body, &error_body);
  gsize size = 0;
  if (rc != WYRELOG_E_OK) {
    g_autofree gchar *code = wyl_client_dup_last_error_code (client);
    if (rc == WYRELOG_E_INVALID && error_body != NULL
        && g_strcmp0 (code, "rule_pack_rejected") == 0) {
      const gchar *data = g_bytes_get_data (error_body, &size);
      out_rejection->reason = parse_simple_json_string_member (data, size,
              "reason");
      if (out_rejection->reason == NULL
          || !client_parse_uint_member (data, size, "rule_index",
          &out_rejection->rule_index)
          || !client_parse_uint_member (data, size, "atom_index",
          &out_rejection->atom_index)
          || !client_parse_cycle_rules (data, size, out_rejection)) {
        wyl_client_fact_rule_pack_rejection_clear (out_rejection);
        return WYRELOG_E_IO;
      }
    }
    return rc;
  }

  const gchar *data = g_bytes_get_data (body, &size);
  out_pack->tenant_id = parse_simple_json_string_member (data, size,
          "tenant_id");
  out_pack->graph_id = parse_simple_json_string_member (data, size,
          "graph_id");
  out_pack->pack_digest = parse_simple_json_string_member (data, size,
          "pack_digest");
  guint version = 0;
  if (g_strcmp0 (out_pack->tenant_id, tenant) != 0
      || g_strcmp0 (out_pack->graph_id, graph) != 0
      || !client_rule_pack_digest_is_well_formed (out_pack->pack_digest)
      || !client_parse_uint_member (data, size, "pack_version", &version)
      || version == 0 || version > G_MAXUINT32
      || !client_parse_uint_member (data, size, "rule_count",
      &out_pack->rule_count) || out_pack->rule_count == 0) {
    wyl_client_fact_rule_pack_clear (out_pack);
    return WYRELOG_E_IO;
  }
  out_pack->pack_version = (guint32) version;
  return WYRELOG_E_OK;
}

typedef enum
{
  WYL_CLIENT_FACT_MUTATION_APPEND,
  WYL_CLIENT_FACT_MUTATION_RETRACT,
  WYL_CLIENT_FACT_MUTATION_UPDATE,
  /* The graph-wide update (#1393): no relation or schema version in the
   * query, the graph's own :update route. */
  WYL_CLIENT_FACT_MUTATION_UPDATE_GRAPH,
} WylClientFactMutation;

static wyrelog_error_t
client_fact_mutate_batch (WylClient *client, const gchar *tenant,
    const gchar *graph, const gchar *namespace_id, const gchar *relation,
    guint32 schema_version, const gchar *batch_id,
    const gchar *idempotency_key, const guint8 *tsv_payload, gsize tsv_len,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientFactMutation mutation, WylClientFactAppendResult **out_result)
{
  if (out_result != NULL)
    g_clear_pointer (out_result, wyl_client_fact_append_result_free);
  const gboolean graph_level = mutation
      == WYL_CLIENT_FACT_MUTATION_UPDATE_GRAPH;
  if (graph == NULL || graph[0] == '\0' || namespace_id == NULL ||
      namespace_id[0] == '\0' || (!graph_level && (relation == NULL
      || relation[0] == '\0' || schema_version == 0))
      || batch_id == NULL || batch_id[0] == '\0' ||
      idempotency_key == NULL || idempotency_key[0] == '\0' ||
      tsv_payload == NULL || tsv_len == 0)
    return WYRELOG_E_INVALID;

  g_autofree gchar *base_url = NULL;
  g_autofree gchar *access_token = NULL;
  g_autofree gchar *session_token = NULL;
  wyrelog_error_t rc = client_fact_prepare (client, tenant, guard_timestamp,
          guard_loc_class, guard_risk, &base_url, &access_token, &session_token);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *guard_query = client_fact_guard_query (tenant,
          guard_timestamp, guard_loc_class, guard_risk,
          access_token != NULL && access_token[0] != '\0' ? NULL : session_token);
  g_autofree gchar *escaped_tenant = g_uri_escape_string (tenant, NULL, TRUE);
  g_autofree gchar *escaped_graph = g_uri_escape_string (graph, NULL, TRUE);
  g_autofree gchar *escaped_namespace = g_uri_escape_string (namespace_id,
          NULL, TRUE);
  g_autofree gchar *escaped_relation = graph_level ? NULL
      : g_uri_escape_string (relation, NULL, TRUE);
  g_autofree gchar *escaped_batch = g_uri_escape_string (batch_id, NULL, TRUE);
  g_autofree gchar *escaped_key = g_uri_escape_string (idempotency_key, NULL,
          TRUE);
  const gchar *operation = NULL;
  switch (mutation) {
    case WYL_CLIENT_FACT_MUTATION_APPEND:
      operation = "append";
      break;
    case WYL_CLIENT_FACT_MUTATION_RETRACT:
      operation = "retract";
      break;
    case WYL_CLIENT_FACT_MUTATION_UPDATE:
    case WYL_CLIENT_FACT_MUTATION_UPDATE_GRAPH:
      operation = "update";
      break;
    default:
      return WYRELOG_E_INVALID;
  }
  g_autofree gchar *uri = graph_level
      ? g_strdup_printf ("%s/facts/%s/%s:%s?%s&namespace=%s&batch_id=%s"
          "&idempotency_key=%s", base_url, escaped_tenant, escaped_graph,
          operation, guard_query, escaped_namespace, escaped_batch,
          escaped_key)
      : g_strdup_printf ("%s/facts/%s/%s/%s:%s?%s&namespace=%s"
          "&schema_version=%u&batch_id=%s&idempotency_key=%s", base_url,
          escaped_tenant, escaped_graph, escaped_relation, operation,
          guard_query, escaped_namespace, schema_version, escaped_batch,
          escaped_key);
  g_autoptr (SoupMessage) message = soup_message_new ("POST", uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  if (access_token != NULL && access_token[0] != '\0')
    g_object_set_data (G_OBJECT (message), "wyl-data-operation", GINT_TO_POINTER (TRUE));
  client_fact_attach_auth (message, access_token);
  g_autoptr (GBytes) request_body = g_bytes_new (tsv_payload, tsv_len);
  soup_message_set_request_body_from_bytes (message,
      "text/tab-separated-values", request_body);
  g_autoptr (GBytes) response_body = NULL;
  rc = client_send_fact_message (client, message, &response_body);
  if (rc != WYRELOG_E_OK)
    return rc;
  if (out_result != NULL) {
    gsize size = 0;
    const gchar *data = g_bytes_get_data (response_body, &size);
    gboolean inserted = FALSE;
    gboolean committed = TRUE;
    gboolean queryable = TRUE;
    gboolean reconcile = FALSE;
    g_autofree gchar *response_batch = parse_simple_json_string_member (data,
            size, "batch_id");
    if (!parse_simple_json_bool_member (data, size, "inserted", &inserted) ||
        response_batch == NULL)
      return WYRELOG_E_IO;
    const gboolean has_committed = g_strstr_len (data, (gssize) size,
            "\"committed\":") != NULL;
    const gboolean has_queryable = g_strstr_len (data, (gssize) size,
            "\"queryable\":") != NULL;
    const gboolean has_reconcile = g_strstr_len (data, (gssize) size,
            "\"reconcile\":") != NULL;
    if ((has_committed && !parse_simple_json_bool_member (data, size,
        "committed", &committed))
        || (has_queryable && !parse_simple_json_bool_member (data, size,
        "queryable", &queryable))
        || (has_reconcile && !parse_simple_json_bool_member (data, size,
        "reconcile", &reconcile)))
      return WYRELOG_E_IO;
    g_autofree gchar *operation_id = parse_simple_json_string_member (data,
            size, "operation_id");
    g_autofree gchar *payload_digest = parse_simple_json_string_member (data,
            size, "payload_digest");
    g_autofree gchar *mutation_class = parse_simple_json_string_member (data,
            size, "mutation_class");
    g_autofree gchar *degraded_class = parse_simple_json_string_member (data,
            size, "degraded_class");
    gint64 committed_row_delta = 0;
    gint64 logical_byte_delta = 0;
    guint64 engine_generation = 0;
    const gboolean has_row_delta = g_strstr_len (data, (gssize) size,
            "\"committed_row_delta\":") != NULL;
    const gboolean has_byte_delta = g_strstr_len (data, (gssize) size,
            "\"logical_byte_delta\":") != NULL;
    const gboolean has_engine_generation = g_strstr_len (data, (gssize) size,
            "\"engine_generation\":") != NULL;
    if ((has_row_delta && !parse_simple_json_int64_member (data, size,
        "committed_row_delta", &committed_row_delta))
        || (has_byte_delta && !parse_simple_json_int64_member (data, size,
        "logical_byte_delta", &logical_byte_delta))
        || (has_engine_generation && !parse_simple_json_uint64_member (data,
        size, "engine_generation", &engine_generation)))
      return WYRELOG_E_IO;
    WylClientFactAppendResult *result = g_new0 (WylClientFactAppendResult, 1);
    result->inserted = inserted;
    result->committed = committed;
    result->queryable = queryable;
    result->reconcile = reconcile;
    result->batch_id = g_steal_pointer (&response_batch);
    result->operation_id = g_steal_pointer (&operation_id);
    result->payload_digest = g_steal_pointer (&payload_digest);
    result->mutation_class = g_steal_pointer (&mutation_class);
    result->degraded_class = g_steal_pointer (&degraded_class);
    result->committed_row_delta = committed_row_delta;
    result->logical_byte_delta = logical_byte_delta;
    result->engine_generation = engine_generation;
    *out_result = result;
  }
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_client_fact_put_batch (WylClient *client, const gchar *tenant,
    const gchar *graph, const gchar *namespace_id, const gchar *relation,
    guint32 schema_version, const gchar *batch_id,
    const gchar *idempotency_key, const guint8 *tsv_payload, gsize tsv_len,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientFactAppendResult **out_result)
{
  return client_fact_mutate_batch (client, tenant, graph, namespace_id,
             relation, schema_version, batch_id, idempotency_key, tsv_payload, tsv_len,
             guard_timestamp, guard_loc_class, guard_risk,
             WYL_CLIENT_FACT_MUTATION_APPEND, out_result);
}

wyrelog_error_t
wyl_client_fact_retract_batch (WylClient *client, const gchar *tenant,
    const gchar *graph, const gchar *namespace_id, const gchar *relation,
    guint32 schema_version, const gchar *batch_id,
    const gchar *idempotency_key, const guint8 *tsv_payload, gsize tsv_len,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientFactAppendResult **out_result)
{
  return client_fact_mutate_batch (client, tenant, graph, namespace_id,
             relation, schema_version, batch_id, idempotency_key, tsv_payload, tsv_len,
             guard_timestamp, guard_loc_class, guard_risk,
             WYL_CLIENT_FACT_MUTATION_RETRACT, out_result);
}

wyrelog_error_t
wyl_client_fact_update_batch (WylClient *client, const gchar *tenant,
    const gchar *graph, const gchar *namespace_id, const gchar *relation,
    guint32 schema_version, const gchar *batch_id,
    const gchar *idempotency_key, const guint8 *tsv_payload, gsize tsv_len,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientFactAppendResult **out_result)
{
  return client_fact_mutate_batch (client, tenant, graph, namespace_id,
             relation, schema_version, batch_id, idempotency_key, tsv_payload,
             tsv_len, guard_timestamp, guard_loc_class, guard_risk,
             WYL_CLIENT_FACT_MUTATION_UPDATE, out_result);
}

wyrelog_error_t
wyl_client_fact_update_graph (WylClient *client, const gchar *tenant,
    const gchar *graph, const gchar *namespace_id, const gchar *batch_id,
    const gchar *idempotency_key, const guint8 *tsv_payload, gsize tsv_len,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientFactAppendResult **out_result)
{
  return client_fact_mutate_batch (client, tenant, graph, namespace_id, NULL,
             0, batch_id, idempotency_key, tsv_payload, tsv_len,
             guard_timestamp, guard_loc_class, guard_risk,
             WYL_CLIENT_FACT_MUTATION_UPDATE_GRAPH, out_result);
}

wyrelog_error_t
wyl_client_datalog_query_json (WylClient *client, const gchar *tenant,
    const gchar *graph, const gchar *query, guint limit,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    gchar **out_json)
{
  if (out_json != NULL)
    g_clear_pointer (out_json, g_free);
  if (graph == NULL || graph[0] == '\0' || query == NULL ||
      query[0] == '\0' || out_json == NULL)
    return WYRELOG_E_INVALID;

  g_autofree gchar *base_url = NULL;
  g_autofree gchar *access_token = NULL;
  g_autofree gchar *session_token = NULL;
  wyrelog_error_t rc = client_fact_prepare (client, tenant, guard_timestamp,
          guard_loc_class, guard_risk, &base_url, &access_token, &session_token);
  if (rc != WYRELOG_E_OK)
    return rc;
  g_autofree gchar *guard_query = client_fact_guard_query (tenant,
          guard_timestamp, guard_loc_class, guard_risk,
          access_token != NULL && access_token[0] != '\0' ? NULL : session_token);
  g_autofree gchar *escaped_tenant = g_uri_escape_string (tenant, NULL, TRUE);
  g_autofree gchar *escaped_graph = g_uri_escape_string (graph, NULL, TRUE);
  g_autofree gchar *uri = g_strdup_printf ("%s/datalog/%s/%s/query?%s",
          base_url, escaped_tenant, escaped_graph, guard_query);
  g_autoptr (SoupMessage) message = soup_message_new ("POST", uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  if (access_token != NULL && access_token[0] != '\0')
    g_object_set_data (G_OBJECT (message), "wyl-data-operation", GINT_TO_POINTER (TRUE));
  client_fact_attach_auth (message, access_token);

  g_autoptr (GString) json = g_string_new ("{\"query\":");
  append_json_string (json, query);
  g_string_append (json, ",\"output\":\"json\"");
  if (limit > 0)
    g_string_append_printf (json, ",\"limit\":%u", limit);
  g_string_append_c (json, '}');
  g_autoptr (GBytes) request_body = g_bytes_new (json->str, json->len);
  soup_message_set_request_body_from_bytes (message, "application/json",
      request_body);

  g_autoptr (GBytes) response_body = NULL;
  rc = client_send_fact_message (client, message, &response_body);
  if (rc != WYRELOG_E_OK)
    return rc;
  gsize size = 0;
  const gchar *data = g_bytes_get_data (response_body, &size);
  *out_json = g_strndup (data, size);
  return *out_json != NULL ? WYRELOG_E_OK : WYRELOG_E_NOMEM;
}

void
wyl_client_fact_append_result_free (WylClientFactAppendResult *result)
{
  if (result == NULL)
    return;
  g_free (result->batch_id);
  g_free (result->operation_id);
  g_free (result->payload_digest);
  g_free (result->mutation_class);
  g_free (result->degraded_class);
  g_free (result);
}

gboolean
wyl_client_fact_append_result_get_inserted
  (const WylClientFactAppendResult * result)
{
  return result != NULL && result->inserted;
}

const gchar *wyl_client_fact_append_result_get_batch_id
  (const WylClientFactAppendResult * result)
{
  return result != NULL ? result->batch_id : NULL;
}

gchar *wyl_client_fact_append_result_dup_batch_id
  (const WylClientFactAppendResult * result)
{
  return g_strdup (wyl_client_fact_append_result_get_batch_id (result));
}

gboolean
wyl_client_fact_append_result_get_committed
  (const WylClientFactAppendResult *result)
{
  return result != NULL && result->committed;
}

gboolean
wyl_client_fact_append_result_get_queryable
  (const WylClientFactAppendResult *result)
{
  return result != NULL && result->queryable;
}

gboolean
wyl_client_fact_append_result_get_reconcile
  (const WylClientFactAppendResult *result)
{
  return result != NULL && result->reconcile;
}

const gchar *
wyl_client_fact_append_result_get_operation_id
  (const WylClientFactAppendResult *result)
{
  return result != NULL ? result->operation_id : NULL;
}

const gchar *
wyl_client_fact_append_result_get_payload_digest
  (const WylClientFactAppendResult *result)
{
  return result != NULL ? result->payload_digest : NULL;
}

const gchar *
wyl_client_fact_append_result_get_mutation_class
  (const WylClientFactAppendResult *result)
{
  return result != NULL ? result->mutation_class : NULL;
}

const gchar *
wyl_client_fact_append_result_get_degraded_class
  (const WylClientFactAppendResult *result)
{
  return result != NULL ? result->degraded_class : NULL;
}

gint64
wyl_client_fact_append_result_get_committed_row_delta
  (const WylClientFactAppendResult *result)
{
  return result != NULL ? result->committed_row_delta : 0;
}

gint64
wyl_client_fact_append_result_get_logical_byte_delta
  (const WylClientFactAppendResult *result)
{
  return result != NULL ? result->logical_byte_delta : 0;
}

guint64
wyl_client_fact_append_result_get_engine_generation
  (const WylClientFactAppendResult *result)
{
  return result != NULL ? result->engine_generation : 0;
}

void wyl_client_service_credential_operation_reconcile_request_clear
  (WylClientServiceCredentialOperationReconcileRequest * request)
{
  if (request == NULL)
    return;
  memset (request, 0, sizeof (*request));
}

void wyl_client_service_credential_operation_reconcile_result_clear
  (WylClientServiceCredentialOperationReconcileResult * result)
{
  if (result == NULL)
    return;
  g_clear_pointer (&result->credential_id, g_free);
  memset (result, 0, sizeof (*result));
}

void wyl_client_service_credential_operation_status_entry_clear
  (WylClientServiceCredentialOperationStatusEntry * entry)
{
  if (entry == NULL)
    return;
  g_clear_pointer (&entry->request_id, g_free);
  g_clear_pointer (&entry->state, g_free);
  g_clear_pointer (&entry->destination, g_free);
  g_clear_pointer (&entry->successor_credential_id, g_free);
  g_clear_pointer (&entry->recovery, g_free);
  memset (entry, 0, sizeof (*entry));
}

void wyl_client_service_credential_operation_status_list_clear
  (WylClientServiceCredentialOperationStatusList * list)
{
  if (list == NULL)
    return;
  for (gsize i = 0; i < list->n_entries; i++)
    wyl_client_service_credential_operation_status_entry_clear
      (&list->entries[i]);
  g_clear_pointer (&list->entries, g_free);
  list->n_entries = 0;
}

static gboolean client_reconcile_request_is_valid
  (const WylClientServiceCredentialOperationReconcileRequest * request);
static gboolean parse_reconcile_response_json
  (const gchar * data, gsize size,
    const WylClientServiceCredentialOperationReconcileRequest * request,
    WylClientServiceCredentialOperationReconcileResult * out_result);
static wyrelog_error_t client_service_credential_operations_message_new
  (WylClient * client, const gchar * target_tenant, const gchar * suffix,
    const gchar * method, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk,
    SoupMessage ** out_message);

static gboolean
client_service_credential_operation_reconcile_build_body
  (const WylClientServiceCredentialOperationReconcileRequest * request,
    GString * json)
{
  if (!client_reconcile_request_is_valid (request) || json == NULL)
    return FALSE;

  g_string_append (json, "{\"version\":1,\"request_id\":");
  append_json_string (json, request->request_id);
  g_string_append (json, ",\"operation\":");
  append_json_string (json,
      request->operation ==
      WYL_CLIENT_SERVICE_CREDENTIAL_OPERATION_RECONCILE_ISSUE ? "issue" :
      "rotate");
  g_string_append (json, ",\"target\":{");
  if (request->operation ==
      WYL_CLIENT_SERVICE_CREDENTIAL_OPERATION_RECONCILE_ISSUE) {
    g_string_append (json, "\"subject\":");
    append_json_string (json, request->subject_id);
    g_string_append (json, ",\"tenant\":");
    append_json_string (json, request->tenant_id);
  } else {
    g_string_append (json, "\"old_credential_id\":");
    append_json_string (json, request->old_credential_id);
  }
  g_string_append_c (json, '}');
  g_string_append_c (json, '}');
  return TRUE;
}

wyrelog_error_t
wyl_client_service_credential_operation_reconcile_for_tenant
  (WylClient * client,
    const gchar * target_tenant,
    const WylClientServiceCredentialOperationReconcileRequest * request,
    gint64 guard_timestamp, const gchar * guard_loc_class, gint64 guard_risk,
    WylClientServiceCredentialOperationReconcileResult * out_result)
{
  if (!client_service_management_begin (client))
    return WYRELOG_E_INVALID;
  if (out_result != NULL)
    wyl_client_service_credential_operation_reconcile_result_clear (out_result);
  if (out_result == NULL || !client_reconcile_request_is_valid (request))
    return WYRELOG_E_INVALID;

  g_autoptr (SoupMessage) message = NULL;
  wyrelog_error_t rc = client_service_credential_operations_message_new
        (client, target_tenant, "/reconcile", "POST", guard_timestamp,
          guard_loc_class, guard_risk, &message);
  if (rc != WYRELOG_E_OK)
    return rc;

  g_autoptr (GString) json = g_string_new (NULL);
  if (!client_service_credential_operation_reconcile_build_body (request, json))
    return WYRELOG_E_INVALID;
  g_autoptr (GBytes) request_body = g_bytes_new (json->str, json->len);
  soup_message_set_request_body_from_bytes (message, "application/json",
      request_body);

  g_autoptr (GBytes) response_body = NULL;
  guint status = 0;
  rc = client_send_service_management_message (client, message,
          &response_body, &status);
  if (rc != WYRELOG_E_OK)
    return rc;

  gsize size = 0;
  const gchar *data = g_bytes_get_data (response_body, &size);
  if (status == 200) {
    if (!parse_reconcile_response_json (data, size, request, out_result))
      return WYRELOG_E_IO;
    return WYRELOG_E_OK;
  }
  if (status == 409) {
    if (g_strcmp0 (client->last_error_code, "operation_request_conflict") != 0)
      return WYRELOG_E_IO;
    out_result->kind =
        WYL_CLIENT_SERVICE_CREDENTIAL_OPERATION_RECONCILE_OPERATION_REQUEST_CONFLICT;
    out_result->credential_id = NULL;
    out_result->generation = 0;
    return WYRELOG_E_OK;
  }
  if (status == 400)
    return WYRELOG_E_INVALID;
  if (status == 401)
    return WYRELOG_E_AUTH;
  if (status == 403)
    return WYRELOG_E_POLICY;
  /*
   * #1073: without these two, both fell through to WYRELOG_E_IO.  That is
   * wrong in opposite directions.  503 is the only status this route emits
   * to mean "retry later" -- wyl_daemon_policy_write_acquire and the service
   * authority transaction both answer it on WYRELOG_E_BUSY -- and IO is the
   * class error.h documents as the non-retryable residue, so a caller that
   * should have backed off was told the transport had failed permanently.
   * 404 is merely opaque by comparison: the credential or target does not
   * exist and the caller could not tell.  Both siblings on this route family
   * have always mapped them.
   */
  if (status == 404)
    return WYRELOG_E_NOT_FOUND;
  if (status == 503)
    return WYRELOG_E_BUSY;
  return WYRELOG_E_IO;
}

wyrelog_error_t
wyl_client_service_credential_operation_reconcile
  (WylClient * client,
    const WylClientServiceCredentialOperationReconcileRequest * request,
    WylClientServiceCredentialOperationReconcileResult * out_result)
{
  if (!client_service_management_begin (client))
    return WYRELOG_E_INVALID;
  if (out_result != NULL)
    wyl_client_service_credential_operation_reconcile_result_clear (out_result);
  (void) request;
  /* The legacy ABI has no guard context and therefore cannot satisfy the
   * management envelope.  Fail locally instead of sending a weaker request. */
  return WYRELOG_E_INVALID;
}

typedef struct
{
  const gchar *data;
  gsize size;
  gsize pos;
} JsonCursor;

static void
json_skip_ws (JsonCursor *cursor)
{
  while (cursor->pos < cursor->size &&
      g_ascii_isspace (cursor->data[cursor->pos]))
    cursor->pos++;
}

static gboolean
json_consume (JsonCursor *cursor, gchar ch)
{
  json_skip_ws (cursor);
  if (cursor->pos >= cursor->size || cursor->data[cursor->pos] != ch)
    return FALSE;
  cursor->pos++;
  return TRUE;
}

static gboolean
json_hex_is_valid (gchar ch)
{
  return g_ascii_isxdigit (ch);
}

static gboolean
json_parse_string (JsonCursor *cursor, gchar **out_string)
{
  if (out_string == NULL)
    return FALSE;
  *out_string = NULL;
  if (!json_consume (cursor, '"'))
    return FALSE;

  g_autoptr (GString) value = g_string_new (NULL);
  while (cursor->pos < cursor->size) {
    guchar ch = (guchar) cursor->data[cursor->pos++];
    if (ch == '"') {
      *out_string = g_string_free (g_steal_pointer (&value), FALSE);
      return TRUE;
    }
    if (ch < 0x20)
      return FALSE;
    if (ch != '\\') {
      g_string_append_c (value, (gchar) ch);
      continue;
    }
    if (cursor->pos >= cursor->size)
      return FALSE;
    ch = (guchar) cursor->data[cursor->pos++];
    switch (ch) {
      case '"':
      case '\\':
      case '/':
        g_string_append_c (value, (gchar) ch);
        break;
      case 'b':
        g_string_append_c (value, '\b');
        break;
      case 'f':
        g_string_append_c (value, '\f');
        break;
      case 'n':
        g_string_append_c (value, '\n');
        break;
      case 'r':
        g_string_append_c (value, '\r');
        break;
      case 't':
        g_string_append_c (value, '\t');
        break;
      case 'u':
        if (cursor->pos + 4 > cursor->size)
          return FALSE;
        for (guint i = 0; i < 4; i++) {
          if (!json_hex_is_valid (cursor->data[cursor->pos++]))
            return FALSE;
        }
        g_string_append_c (value, '?');
        break;
      default:
        return FALSE;
    }
  }
  return FALSE;
}

static gboolean
json_parse_nullable_string_value (JsonCursor *cursor, gchar **out_value)
{
  if (out_value == NULL)
    return FALSE;
  *out_value = NULL;

  json_skip_ws (cursor);
  if (cursor->pos + 4 <= cursor->size &&
      memcmp (cursor->data + cursor->pos, "null", 4) == 0) {
    cursor->pos += 4;
    return TRUE;
  }

  return json_parse_string (cursor, out_value);
}

static gboolean
json_parse_decision (JsonCursor *cursor, gint *out_decision)
{
  if (out_decision == NULL)
    return FALSE;
  json_skip_ws (cursor);
  if (cursor->pos >= cursor->size)
    return FALSE;
  gchar ch = cursor->data[cursor->pos++];
  if (ch != '0' && ch != '1')
    return FALSE;
  if (cursor->pos < cursor->size && g_ascii_isdigit (cursor->data[cursor->pos]))
    return FALSE;
  *out_decision = ch == '1' ? WYL_DECISION_ALLOW : WYL_DECISION_DENY;
  return TRUE;
}

static gboolean
parse_decide_response_json (const gchar *data, gsize size,
    WylClientDecision **out_result)
{
  if (data == NULL || out_result == NULL)
    return FALSE;
  *out_result = NULL;

  JsonCursor cursor = { data, size, 0 };
  if (!json_consume (&cursor, '{'))
    return FALSE;

  gboolean have_decision = FALSE;
  gboolean have_deny_reason = FALSE;
  gboolean have_deny_origin = FALSE;
  gint decision = WYL_DECISION_DENY;
  g_autofree gchar *deny_reason = NULL;
  g_autofree gchar *deny_origin = NULL;
  json_skip_ws (&cursor);
  if (cursor.pos < cursor.size && cursor.data[cursor.pos] == '}')
    return FALSE;

  while (TRUE) {
    g_autofree gchar *key = NULL;
    if (!json_parse_string (&cursor, &key) || !json_consume (&cursor, ':'))
      return FALSE;

    if (g_strcmp0 (key, "decision") == 0) {
      if (have_decision || !json_parse_decision (&cursor, &decision))
        return FALSE;
      have_decision = TRUE;
    } else if (g_strcmp0 (key, "deny_reason") == 0 ||
        g_strcmp0 (key, "deny_origin") == 0) {
      gboolean *seen = g_strcmp0 (key, "deny_reason") == 0 ?
          &have_deny_reason : &have_deny_origin;
      gchar **target = g_strcmp0 (key, "deny_reason") == 0 ?
          &deny_reason : &deny_origin;
      if (*seen)
        return FALSE;
      if (!json_parse_nullable_string_value (&cursor, target))
        return FALSE;
      *seen = TRUE;
    } else {
      return FALSE;
    }

    json_skip_ws (&cursor);
    if (cursor.pos < cursor.size && cursor.data[cursor.pos] == ',') {
      cursor.pos++;
      continue;
    }
    if (cursor.pos < cursor.size && cursor.data[cursor.pos] == '}') {
      cursor.pos++;
      break;
    }
    return FALSE;
  }

  json_skip_ws (&cursor);
  if (!have_decision || !have_deny_reason || !have_deny_origin ||
      cursor.pos != cursor.size)
    return FALSE;

  WylClientDecision *result = g_new0 (WylClientDecision, 1);
  result->decision = decision;
  result->deny_reason = g_steal_pointer (&deny_reason);
  result->deny_origin = g_steal_pointer (&deny_origin);
  *out_result = result;
  return TRUE;
}

static gboolean
json_parse_uint64 (JsonCursor *cursor, guint64 *out_value)
{
  if (cursor == NULL || out_value == NULL)
    return FALSE;
  json_skip_ws (cursor);
  gsize start = cursor->pos;
  if (start >= cursor->size || !g_ascii_isdigit (cursor->data[start]))
    return FALSE;

  while (cursor->pos < cursor->size &&
      g_ascii_isdigit (cursor->data[cursor->pos]))
    cursor->pos++;
  g_autofree gchar *digits = g_strndup (cursor->data + start,
          cursor->pos - start);
  if (digits == NULL)
    return FALSE;
  errno = 0;
  gchar *end = NULL;
  guint64 value = g_ascii_strtoull (digits, &end, 10);
  if (errno != 0 || end == NULL || *end != '\0')
    return FALSE;
  *out_value = value;
  return TRUE;
}

static gboolean
client_reconcile_request_is_valid
  (const WylClientServiceCredentialOperationReconcileRequest * request)
{
  if (request == NULL || !wyl_request_id_is_canonical (request->request_id))
    return FALSE;
  switch (request->operation) {
    case WYL_CLIENT_SERVICE_CREDENTIAL_OPERATION_RECONCILE_ISSUE:
      return request->subject_id != NULL && request->subject_id[0] != '\0' &&
             request->tenant_id != NULL && request->tenant_id[0] != '\0' &&
             request->old_credential_id == NULL;
    case WYL_CLIENT_SERVICE_CREDENTIAL_OPERATION_RECONCILE_ROTATE:
      return request->old_credential_id != NULL &&
             request->old_credential_id[0] != '\0' &&
             request->subject_id == NULL && request->tenant_id == NULL;
    default:
      return FALSE;
  }
}

static gboolean
parse_reconcile_response_json
  (const gchar * data, gsize size,
    const WylClientServiceCredentialOperationReconcileRequest * request,
    WylClientServiceCredentialOperationReconcileResult * out_result)
{
  if (data == NULL || request == NULL || out_result == NULL)
    return FALSE;

  JsonCursor cursor = { data, size, 0 };
  if (!json_consume (&cursor, '{'))
    return FALSE;

  gboolean have_version = FALSE;
  gboolean have_request_id = FALSE;
  gboolean have_operation = FALSE;
  gboolean have_target = FALSE;
  gboolean have_status = FALSE;
  gboolean have_credential_id = FALSE;
  gboolean have_generation = FALSE;
  gchar *request_id = NULL;
  gchar *operation = NULL;
  gchar *status = NULL;
  gchar *subject = NULL;
  gchar *tenant = NULL;
  gchar *old_credential_id = NULL;
  guint64 generation = 0;
  g_autofree gchar *credential_id = NULL;

  json_skip_ws (&cursor);
  if (cursor.pos < cursor.size && cursor.data[cursor.pos] == '}')
    return FALSE;

  while (TRUE) {
    g_autofree gchar *key = NULL;
    if (!json_parse_string (&cursor, &key) || !json_consume (&cursor, ':'))
      goto fail;

    if (g_strcmp0 (key, "version") == 0) {
      guint64 parsed = 0;
      if (have_version || !json_parse_uint64 (&cursor, &parsed) || parsed != 1)
        goto fail;
      have_version = TRUE;
    } else if (g_strcmp0 (key, "request_id") == 0) {
      if (have_request_id || !json_parse_string (&cursor, &request_id) ||
          !wyl_request_id_is_canonical (request_id) ||
          g_strcmp0 (request_id, request->request_id) != 0)
        goto fail;
      have_request_id = TRUE;
    } else if (g_strcmp0 (key, "operation") == 0) {
      if (have_operation || !json_parse_string (&cursor, &operation))
        goto fail;
      if (g_strcmp0 (operation, "issue") != 0 &&
          g_strcmp0 (operation, "rotate") != 0)
        goto fail;
      if ((request->operation ==
          WYL_CLIENT_SERVICE_CREDENTIAL_OPERATION_RECONCILE_ISSUE &&
          g_strcmp0 (operation, "issue") != 0) ||
          (request->operation ==
          WYL_CLIENT_SERVICE_CREDENTIAL_OPERATION_RECONCILE_ROTATE &&
          g_strcmp0 (operation, "rotate") != 0))
        goto fail;
      have_operation = TRUE;
    } else if (g_strcmp0 (key, "target") == 0) {
      if (have_target || !json_consume (&cursor, '{'))
        goto fail;
      if (request->operation ==
          WYL_CLIENT_SERVICE_CREDENTIAL_OPERATION_RECONCILE_ISSUE) {
        g_autofree gchar *nested_key = NULL;
        gboolean have_subject = FALSE;
        gboolean have_tenant = FALSE;
        while (TRUE) {
          g_clear_pointer (&nested_key, g_free);
          if (!json_parse_string (&cursor, &nested_key) ||
              !json_consume (&cursor, ':'))
            goto fail;
          if (g_strcmp0 (nested_key, "subject") == 0) {
            if (have_subject || !json_parse_string (&cursor, &subject) ||
                g_strcmp0 (subject, request->subject_id) != 0)
              goto fail;
            have_subject = TRUE;
          } else if (g_strcmp0 (nested_key, "tenant") == 0) {
            if (have_tenant || !json_parse_string (&cursor, &tenant) ||
                g_strcmp0 (tenant, request->tenant_id) != 0)
              goto fail;
            have_tenant = TRUE;
          } else {
            goto fail;
          }
          json_skip_ws (&cursor);
          if (cursor.pos < cursor.size && cursor.data[cursor.pos] == ',') {
            cursor.pos++;
            continue;
          }
          if (cursor.pos < cursor.size && cursor.data[cursor.pos] == '}') {
            cursor.pos++;
            break;
          }
          goto fail;
        }
        if (!have_subject || !have_tenant)
          goto fail;
      } else {
        g_autofree gchar *nested_key = NULL;
        if (!json_parse_string (&cursor, &nested_key) ||
            !json_consume (&cursor, ':') ||
            g_strcmp0 (nested_key, "old_credential_id") != 0 ||
            !json_parse_string (&cursor, &old_credential_id) ||
            g_strcmp0 (old_credential_id, request->old_credential_id) != 0)
          goto fail;
        json_skip_ws (&cursor);
        if (cursor.pos < cursor.size && cursor.data[cursor.pos] == ',')
          goto fail;
        if (cursor.pos >= cursor.size || cursor.data[cursor.pos] != '}')
          goto fail;
        cursor.pos++;
      }
      have_target = TRUE;
    } else if (g_strcmp0 (key, "status") == 0) {
      if (have_status || !json_parse_string (&cursor, &status))
        goto fail;
      if (g_strcmp0 (status, "committed") != 0 &&
          g_strcmp0 (status, "not_committed_terminal") != 0 &&
          g_strcmp0 (status, "conflict") != 0)
        goto fail;
      have_status = TRUE;
    } else if (g_strcmp0 (key, "credential_id") == 0) {
      if (have_credential_id || !json_parse_string (&cursor, &credential_id))
        goto fail;
      have_credential_id = TRUE;
    } else if (g_strcmp0 (key, "generation") == 0) {
      if (have_generation || !json_parse_uint64 (&cursor, &generation))
        goto fail;
      have_generation = TRUE;
    } else {
      goto fail;
    }

    json_skip_ws (&cursor);
    if (cursor.pos < cursor.size && cursor.data[cursor.pos] == ',') {
      cursor.pos++;
      continue;
    }
    if (cursor.pos < cursor.size && cursor.data[cursor.pos] == '}') {
      cursor.pos++;
      break;
    }
    goto fail;
  }

  json_skip_ws (&cursor);
  if (!have_version || !have_request_id || !have_operation ||
      !have_target || !have_status || cursor.pos != cursor.size)
    goto fail;

  if (g_strcmp0 (status, "committed") == 0) {
    if (!have_credential_id || !have_generation ||
        credential_id == NULL || credential_id[0] == '\0' ||
        !wyl_service_credential_id_is_canonical (credential_id,
        strlen (credential_id)) || generation == 0)
      goto fail;
    out_result->kind =
        WYL_CLIENT_SERVICE_CREDENTIAL_OPERATION_RECONCILE_COMMITTED;
    out_result->credential_id = g_steal_pointer (&credential_id);
    out_result->generation = generation;
  } else if (g_strcmp0 (status, "not_committed_terminal") == 0) {
    if (have_credential_id || have_generation)
      goto fail;
    out_result->kind =
        WYL_CLIENT_SERVICE_CREDENTIAL_OPERATION_RECONCILE_NOT_COMMITTED_TERMINAL;
    out_result->generation = 0;
  } else if (g_strcmp0 (status, "conflict") == 0) {
    if (have_credential_id || have_generation)
      goto fail;
    out_result->kind =
        WYL_CLIENT_SERVICE_CREDENTIAL_OPERATION_RECONCILE_OPERATION_REQUEST_CONFLICT;
    out_result->generation = 0;
  } else {
    goto fail;
  }

  g_free (request_id);
  g_free (operation);
  g_free (status);
  g_free (subject);
  g_free (tenant);
  g_free (old_credential_id);
  return TRUE;

fail:
  g_free (request_id);
  g_free (operation);
  g_free (status);
  g_free (subject);
  g_free (tenant);
  g_free (old_credential_id);
  g_clear_pointer (&credential_id, g_free);
  return FALSE;
}

static gboolean
json_parse_int64 (JsonCursor *cursor, gint64 *out_value)
{
  if (cursor == NULL || out_value == NULL)
    return FALSE;
  json_skip_ws (cursor);
  gsize start = cursor->pos;
  if (start < cursor->size && cursor->data[start] == '-')
    cursor->pos++;
  if (cursor->pos >= cursor->size ||
      !g_ascii_isdigit (cursor->data[cursor->pos]))
    return FALSE;
  while (cursor->pos < cursor->size &&
      g_ascii_isdigit (cursor->data[cursor->pos]))
    cursor->pos++;
  g_autofree gchar *digits = g_strndup (cursor->data + start,
          cursor->pos - start);
  if (digits == NULL)
    return FALSE;
  errno = 0;
  gchar *end = NULL;
  gint64 value = g_ascii_strtoll (digits, &end, 10);
  if (errno != 0 || end == NULL || *end != '\0')
    return FALSE;
  *out_value = value;
  return TRUE;
}

static gboolean
client_operation_kind_from_string (const gchar *operation,
    WylClientServiceCredentialOperationReconcileOperation *out_operation)
{
  if (g_strcmp0 (operation, "issue") == 0)
    *out_operation = WYL_CLIENT_SERVICE_CREDENTIAL_OPERATION_RECONCILE_ISSUE;
  else if (g_strcmp0 (operation, "rotate") == 0)
    *out_operation = WYL_CLIENT_SERVICE_CREDENTIAL_OPERATION_RECONCILE_ROTATE;
  else
    return FALSE;
  return TRUE;
}

/* Parses one operation object from the strict daemon allow-list.  When
 * |expect_recovery| is TRUE the "recovery" classification member is required
 * and validated; otherwise it must be absent.  On failure |out_entry| may hold
 * partially-owned strings, so the caller clears it. */
static gboolean
parse_operation_object (JsonCursor *cursor, gboolean expect_recovery,
    WylClientServiceCredentialOperationStatusEntry *out_entry)
{
  if (cursor == NULL || out_entry == NULL)
    return FALSE;
  wyl_client_service_credential_operation_status_entry_clear (out_entry);
  if (!json_consume (cursor, '{'))
    return FALSE;

  gboolean have_request_id = FALSE;
  gboolean have_operation = FALSE;
  gboolean have_state = FALSE;
  gboolean have_destination = FALSE;
  gboolean have_successor = FALSE;
  gboolean have_expected_generation = FALSE;
  gboolean have_successor_generation = FALSE;
  gboolean have_created = FALSE;
  gboolean have_updated = FALSE;
  gboolean have_expires = FALSE;
  gboolean have_recovery = FALSE;

  json_skip_ws (cursor);
  if (cursor->pos < cursor->size && cursor->data[cursor->pos] == '}')
    return FALSE;

  while (TRUE) {
    g_autofree gchar *key = NULL;
    if (!json_parse_string (cursor, &key) || !json_consume (cursor, ':'))
      return FALSE;

    if (g_strcmp0 (key, "request_id") == 0) {
      if (have_request_id ||
          !json_parse_string (cursor, &out_entry->request_id))
        return FALSE;
      have_request_id = TRUE;
    } else if (g_strcmp0 (key, "operation") == 0) {
      g_autofree gchar *operation = NULL;
      if (have_operation || !json_parse_string (cursor, &operation) ||
          !client_operation_kind_from_string (operation, &out_entry->operation))
        return FALSE;
      have_operation = TRUE;
    } else if (g_strcmp0 (key, "state") == 0) {
      if (have_state || !json_parse_string (cursor, &out_entry->state))
        return FALSE;
      have_state = TRUE;
    } else if (g_strcmp0 (key, "destination") == 0) {
      if (have_destination ||
          !json_parse_nullable_string_value (cursor, &out_entry->destination))
        return FALSE;
      have_destination = TRUE;
    } else if (g_strcmp0 (key, "successor_credential_id") == 0) {
      if (have_successor ||
          !json_parse_nullable_string_value (cursor,
          &out_entry->successor_credential_id))
        return FALSE;
      have_successor = TRUE;
    } else if (g_strcmp0 (key, "expected_generation") == 0) {
      if (have_expected_generation ||
          !json_parse_uint64 (cursor, &out_entry->expected_generation))
        return FALSE;
      have_expected_generation = TRUE;
    } else if (g_strcmp0 (key, "successor_generation") == 0) {
      if (have_successor_generation ||
          !json_parse_uint64 (cursor, &out_entry->successor_generation))
        return FALSE;
      have_successor_generation = TRUE;
    } else if (g_strcmp0 (key, "created_at_us") == 0) {
      if (have_created || !json_parse_int64 (cursor, &out_entry->created_at_us))
        return FALSE;
      have_created = TRUE;
    } else if (g_strcmp0 (key, "updated_at_us") == 0) {
      if (have_updated || !json_parse_int64 (cursor, &out_entry->updated_at_us))
        return FALSE;
      have_updated = TRUE;
    } else if (g_strcmp0 (key, "expires_at_us") == 0) {
      if (have_expires || !json_parse_int64 (cursor, &out_entry->expires_at_us))
        return FALSE;
      have_expires = TRUE;
    } else if (expect_recovery && g_strcmp0 (key, "recovery") == 0) {
      if (have_recovery || !json_parse_string (cursor, &out_entry->recovery))
        return FALSE;
      if (g_strcmp0 (out_entry->recovery, "pending") != 0 &&
          g_strcmp0 (out_entry->recovery, "terminal_no_commit") != 0 &&
          g_strcmp0 (out_entry->recovery, "conflict") != 0 &&
          g_strcmp0 (out_entry->recovery, "server_committed") != 0 &&
          g_strcmp0 (out_entry->recovery, "server_committed_replay") != 0)
        return FALSE;
      have_recovery = TRUE;
    } else {
      return FALSE;
    }

    json_skip_ws (cursor);
    if (cursor->pos < cursor->size && cursor->data[cursor->pos] == ',') {
      cursor->pos++;
      continue;
    }
    if (cursor->pos < cursor->size && cursor->data[cursor->pos] == '}') {
      cursor->pos++;
      break;
    }
    return FALSE;
  }

  if (!have_request_id || !have_operation || !have_state ||
      !have_destination || !have_successor || !have_expected_generation ||
      !have_successor_generation || !have_created || !have_updated ||
      !have_expires || (expect_recovery && !have_recovery))
    return FALSE;
  return TRUE;
}

static gboolean
parse_status_list_response_json (const gchar *data, gsize size,
    WylClientServiceCredentialOperationStatusList *out_list)
{
  if (data == NULL || out_list == NULL)
    return FALSE;
  wyl_client_service_credential_operation_status_list_clear (out_list);

  JsonCursor cursor = { data, size, 0 };
  if (!json_consume (&cursor, '{'))
    return FALSE;

  gboolean have_version = FALSE;
  gboolean have_operations = FALSE;
  GArray *entries = g_array_new (FALSE, TRUE,
          sizeof (WylClientServiceCredentialOperationStatusEntry));
  g_array_set_clear_func (entries, (GDestroyNotify)
      wyl_client_service_credential_operation_status_entry_clear);

  json_skip_ws (&cursor);
  if (cursor.pos < cursor.size && cursor.data[cursor.pos] == '}')
    goto fail;

  while (TRUE) {
    g_autofree gchar *key = NULL;
    if (!json_parse_string (&cursor, &key) || !json_consume (&cursor, ':'))
      goto fail;

    if (g_strcmp0 (key, "version") == 0) {
      guint64 parsed = 0;
      if (have_version || !json_parse_uint64 (&cursor, &parsed) || parsed != 1)
        goto fail;
      have_version = TRUE;
    } else if (g_strcmp0 (key, "operations") == 0) {
      if (have_operations || !json_consume (&cursor, '['))
        goto fail;
      json_skip_ws (&cursor);
      if (cursor.pos < cursor.size && cursor.data[cursor.pos] == ']') {
        cursor.pos++;
      } else {
        while (TRUE) {
          WylClientServiceCredentialOperationStatusEntry entry = { 0 };
          if (!parse_operation_object (&cursor, FALSE, &entry)) {
            wyl_client_service_credential_operation_status_entry_clear (&entry);
            goto fail;
          }
          g_array_append_val (entries, entry);
          json_skip_ws (&cursor);
          if (cursor.pos < cursor.size && cursor.data[cursor.pos] == ',') {
            cursor.pos++;
            continue;
          }
          if (cursor.pos < cursor.size && cursor.data[cursor.pos] == ']') {
            cursor.pos++;
            break;
          }
          goto fail;
        }
      }
      have_operations = TRUE;
    } else {
      goto fail;
    }

    json_skip_ws (&cursor);
    if (cursor.pos < cursor.size && cursor.data[cursor.pos] == ',') {
      cursor.pos++;
      continue;
    }
    if (cursor.pos < cursor.size && cursor.data[cursor.pos] == '}') {
      cursor.pos++;
      break;
    }
    goto fail;
  }

  json_skip_ws (&cursor);
  if (!have_version || !have_operations || cursor.pos != cursor.size)
    goto fail;

  out_list->n_entries = entries->len;
  out_list->entries = (WylClientServiceCredentialOperationStatusEntry *)
      g_array_free (entries, FALSE);
  return TRUE;

fail:
  g_array_free (entries, TRUE);
  wyl_client_service_credential_operation_status_list_clear (out_list);
  return FALSE;
}

static gboolean
parse_recover_response_json (const gchar *data, gsize size,
    WylClientServiceCredentialOperationStatusEntry *out_entry)
{
  if (data == NULL || out_entry == NULL)
    return FALSE;
  JsonCursor cursor = { data, size, 0 };
  if (!parse_operation_object (&cursor, TRUE, out_entry))
    goto fail;
  json_skip_ws (&cursor);
  if (cursor.pos != cursor.size)
    goto fail;
  return TRUE;

fail:
  wyl_client_service_credential_operation_status_entry_clear (out_entry);
  return FALSE;
}

/* Builds a guarded service-credential-operations request that mirrors the
 * reconcile transport: same explicit target tenant, same Bearer-only
 * authorization, same URI shape.  |suffix| is "" for the collection or
 * "/recover" for the recovery action.  The guarded-session context is
 * validated by the public callers and appended to the query so the daemon's
 * guarded-session authorization accepts the request. */
static wyrelog_error_t
client_service_credential_operations_message_new (WylClient *client,
    const gchar *target_tenant, const gchar *suffix, const gchar *method,
    gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk, SoupMessage **out_message)
{
  if (out_message == NULL)
    return WYRELOG_E_INVALID;
  *out_message = NULL;

  if (guard_timestamp < 0 || guard_loc_class == NULL || guard_risk < 0 ||
      guard_risk > 100 || !wyl_guard_loc_class_is_valid (guard_loc_class))
    return WYRELOG_E_INVALID;

  g_autofree gchar *base_url = wyl_client_dup_base_url (client);
  if (base_url == NULL)
    return WYRELOG_E_INVALID;
  while (base_url[0] != '\0' && g_str_has_suffix (base_url, "/"))
    base_url[strlen (base_url) - 1] = '\0';

  if (target_tenant == NULL
      || !wyl_policy_store_tenant_id_is_valid (target_tenant))
    return WYRELOG_E_INVALID;

  g_autofree gchar *auth_tenant = wyl_client_dup_tenant (client);
  g_autofree gchar *access_token = wyl_client_dup_access_token (client);
  gboolean has_access = access_token != NULL && access_token[0] != '\0';
  if (g_strcmp0 (auth_tenant, WYL_TENANT_DEFAULT) != 0 || !has_access
      || !wyl_client_secret_url_is_canonical_literal_loopback (base_url))
    return WYRELOG_E_INVALID;

  g_autofree gchar *escaped_tenant =
      g_uri_escape_string (target_tenant, NULL, TRUE);
  g_autofree gchar *escaped_loc =
      g_uri_escape_string (guard_loc_class, NULL, TRUE);
  g_autofree gchar *uri = g_strdup_printf
        ("%s/service-credential-operations%s?tenant=%s"
          "&guard_timestamp=%" G_GINT64_FORMAT
          "&guard_loc_class=%s&guard_risk=%" G_GINT64_FORMAT,
          base_url, suffix, escaped_tenant, guard_timestamp, escaped_loc,
          guard_risk);

  g_autoptr (SoupMessage) message = soup_message_new (method, uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  g_autofree gchar *authorization = g_strdup_printf ("Bearer %s",
          access_token);
  soup_message_headers_replace (soup_message_get_request_headers (message),
      "Authorization", authorization);
  *out_message = g_steal_pointer (&message);
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_client_service_credential_operation_status_list_for_tenant
  (WylClient * client, const gchar * target_tenant, gint64 guard_timestamp,
    const gchar * guard_loc_class, gint64 guard_risk,
    WylClientServiceCredentialOperationStatusList * out_list)
{
  if (!client_service_management_begin (client))
    return WYRELOG_E_INVALID;
  if (out_list != NULL)
    wyl_client_service_credential_operation_status_list_clear (out_list);
  if (out_list == NULL ||
      guard_timestamp < 0 || guard_loc_class == NULL || guard_risk < 0 ||
      guard_risk > 100 || !wyl_guard_loc_class_is_valid (guard_loc_class))
    return WYRELOG_E_INVALID;

  g_autoptr (SoupMessage) message = NULL;
  wyrelog_error_t rc = client_service_credential_operations_message_new
        (client, target_tenant, "", "GET", guard_timestamp, guard_loc_class,
          guard_risk, &message);
  if (rc != WYRELOG_E_OK)
    return rc;

  g_autoptr (GBytes) response_body = NULL;
  guint status = 0;
  rc = client_send_service_management_message (client, message,
          &response_body, &status);
  if (rc != WYRELOG_E_OK)
    return rc;

  gsize size = 0;
  const gchar *data = g_bytes_get_data (response_body, &size);
  if (status == 200) {
    if (!parse_status_list_response_json (data, size, out_list))
      return WYRELOG_E_IO;
    return WYRELOG_E_OK;
  }
  if (status == 400)
    return WYRELOG_E_INVALID;
  if (status == 401)
    return WYRELOG_E_AUTH;
  if (status == 403)
    return WYRELOG_E_POLICY;
  if (status == 404)
    return WYRELOG_E_NOT_FOUND;
  if (status == 503)
    return WYRELOG_E_BUSY;
  return WYRELOG_E_IO;
}

wyrelog_error_t
wyl_client_service_credential_operation_status_list (WylClient *client,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientServiceCredentialOperationStatusList *out_list)
{
  return wyl_client_service_credential_operation_status_list_for_tenant
           (client, WYL_TENANT_DEFAULT, guard_timestamp, guard_loc_class,
             guard_risk, out_list);
}

wyrelog_error_t
wyl_client_service_credential_operation_recover_for_tenant (WylClient *client,
    const gchar *target_tenant, const gchar *request_id, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk,
    WylClientServiceCredentialOperationStatusEntry *out_entry)
{
  if (!client_service_management_begin (client))
    return WYRELOG_E_INVALID;
  if (out_entry != NULL)
    wyl_client_service_credential_operation_status_entry_clear (out_entry);
  if (out_entry == NULL ||
      !wyl_request_id_is_canonical (request_id) ||
      guard_timestamp < 0 || guard_loc_class == NULL || guard_risk < 0 ||
      guard_risk > 100 || !wyl_guard_loc_class_is_valid (guard_loc_class))
    return WYRELOG_E_INVALID;

  g_autoptr (SoupMessage) message = NULL;
  wyrelog_error_t rc = client_service_credential_operations_message_new
        (client, target_tenant, "/recover", "POST", guard_timestamp,
          guard_loc_class, guard_risk, &message);
  if (rc != WYRELOG_E_OK)
    return rc;

  g_autoptr (GString) json =
      g_string_new ("{\"version\":\"1\",\"request_id\":");
  append_json_string (json, request_id);
  g_string_append_c (json, '}');
  g_autoptr (GBytes) request_body = g_bytes_new (json->str, json->len);
  soup_message_set_request_body_from_bytes (message, "application/json",
      request_body);

  g_autoptr (GBytes) response_body = NULL;
  guint status = 0;
  rc = client_send_service_management_message (client, message,
          &response_body, &status);
  if (rc != WYRELOG_E_OK)
    return rc;

  gsize size = 0;
  const gchar *data = g_bytes_get_data (response_body, &size);
  if (status == 200) {
    if (!parse_recover_response_json (data, size, out_entry))
      return WYRELOG_E_IO;
    return WYRELOG_E_OK;
  }
  if (status == 400)
    return WYRELOG_E_INVALID;
  if (status == 401)
    return WYRELOG_E_AUTH;
  if (status == 403)
    return WYRELOG_E_POLICY;
  if (status == 404)
    return WYRELOG_E_NOT_FOUND;
  if (status == 503)
    return WYRELOG_E_BUSY;
  return WYRELOG_E_IO;
}

wyrelog_error_t
wyl_client_service_credential_operation_recover (WylClient *client,
    const gchar *request_id, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk,
    WylClientServiceCredentialOperationStatusEntry *out_entry)
{
  return wyl_client_service_credential_operation_recover_for_tenant (client,
             WYL_TENANT_DEFAULT, request_id, guard_timestamp, guard_loc_class,
             guard_risk, out_entry);
}

void
wyl_client_decision_free (WylClientDecision *result)
{
  if (result == NULL)
    return;

  g_free (result->deny_reason);
  g_free (result->deny_origin);
  g_free (result);
}

gint
wyl_client_decision_get_decision (const WylClientDecision *result)
{
  return result != NULL ? result->decision : WYL_DECISION_DENY;
}

const gchar *
wyl_client_decision_get_deny_reason (const WylClientDecision *result)
{
  return result != NULL ? result->deny_reason : NULL;
}

const gchar *
wyl_client_decision_get_deny_origin (const WylClientDecision *result)
{
  return result != NULL ? result->deny_origin : NULL;
}

gchar *
wyl_client_decision_dup_deny_reason (const WylClientDecision *result)
{
  return g_strdup (wyl_client_decision_get_deny_reason (result));
}

gchar *
wyl_client_decision_dup_deny_origin (const WylClientDecision *result)
{
  return g_strdup (wyl_client_decision_get_deny_origin (result));
}

static gboolean
parse_login_response_json (const gchar *data, gsize size,
    gboolean require_session_token,
    gchar **out_session_token, gchar **out_access_token,
    gchar **out_refresh_token, gchar **out_username, gchar **out_tenant,
    gchar **out_principal_state, gchar **out_session_state)
{
  if (data == NULL || out_session_token == NULL || out_username == NULL ||
      out_access_token == NULL || out_refresh_token == NULL ||
      out_tenant == NULL ||
      out_principal_state == NULL || out_session_state == NULL)
    return FALSE;
  *out_session_token = NULL;
  *out_access_token = NULL;
  *out_refresh_token = NULL;
  *out_username = NULL;
  *out_tenant = NULL;
  *out_principal_state = NULL;
  *out_session_state = NULL;

  JsonCursor cursor = { data, size, 0 };
  if (!json_consume (&cursor, '{'))
    return FALSE;

  gboolean have_session_token = FALSE;
  gboolean have_access_token = FALSE;
  gboolean have_refresh_token = FALSE;
  gboolean have_username = FALSE;
  gboolean have_tenant = FALSE;
  gboolean have_principal_state = FALSE;
  gboolean have_session_state = FALSE;
  json_skip_ws (&cursor);
  if (cursor.pos < cursor.size && cursor.data[cursor.pos] == '}')
    return FALSE;

  while (TRUE) {
    g_autofree gchar *key = NULL;
    if (!json_parse_string (&cursor, &key) || !json_consume (&cursor, ':'))
      return FALSE;

    if (g_strcmp0 (key, "session_token") == 0) {
      g_autofree gchar *value = NULL;
      if (!json_parse_string (&cursor, &value))
        return FALSE;
      if (have_session_token || value[0] == '\0')
        return FALSE;
      have_session_token = TRUE;
      *out_session_token = g_steal_pointer (&value);
    } else if (g_strcmp0 (key, "access_token") == 0) {
      g_autofree gchar *value = NULL;
      if (!json_parse_string (&cursor, &value))
        return FALSE;
      if (have_access_token || value[0] == '\0')
        return FALSE;
      have_access_token = TRUE;
      *out_access_token = g_steal_pointer (&value);
    } else if (g_strcmp0 (key, "refresh_token") == 0) {
      g_autofree gchar *value = NULL;
      if (!json_parse_string (&cursor, &value))
        return FALSE;
      if (have_refresh_token || value[0] == '\0')
        return FALSE;
      have_refresh_token = TRUE;
      *out_refresh_token = g_steal_pointer (&value);
    } else if (g_strcmp0 (key, "username") == 0) {
      g_autofree gchar *value = NULL;
      if (!json_parse_string (&cursor, &value))
        return FALSE;
      if (have_username || value[0] == '\0')
        return FALSE;
      have_username = TRUE;
      *out_username = g_steal_pointer (&value);
    } else if (g_strcmp0 (key, "tenant") == 0) {
      g_autofree gchar *value = NULL;
      if (!json_parse_string (&cursor, &value))
        return FALSE;
      if (have_tenant || value[0] == '\0')
        return FALSE;
      have_tenant = TRUE;
      *out_tenant = g_steal_pointer (&value);
    } else if (g_strcmp0 (key, "principal_state") == 0) {
      g_autofree gchar *value = NULL;
      if (!json_parse_string (&cursor, &value))
        return FALSE;
      if (have_principal_state ||
          (g_strcmp0 (value, "mfa_required") != 0 &&
          g_strcmp0 (value, "authenticated") != 0))
        return FALSE;
      have_principal_state = TRUE;
      *out_principal_state = g_steal_pointer (&value);
    } else if (g_strcmp0 (key, "session_state") == 0) {
      g_autofree gchar *value = NULL;
      if (!json_parse_string (&cursor, &value))
        return FALSE;
      if (have_session_state || g_strcmp0 (value, "active") != 0)
        return FALSE;
      have_session_state = TRUE;
      *out_session_state = g_steal_pointer (&value);
    } else if (g_strcmp0 (key, "expires_in") == 0
        || g_strcmp0 (key, "refresh_expires_in") == 0) {
      /*
       * #1030: the daemon reports token lifetimes here.  This parser rejects
       * unknown keys outright, so it has to consume them or every login and
       * refresh fails.  Parsed and discarded rather than surfaced: exposing
       * them is a separate API change, and a client that ignores them is no
       * worse off than before.  Duplicates are not rejected -- the strictness
       * elsewhere guards fields this parser returns, and these it does not.
       */
      guint64 seconds = 0;
      if (!json_parse_uint64 (&cursor, &seconds))
        return FALSE;
    } else {
      return FALSE;
    }

    json_skip_ws (&cursor);
    if (cursor.pos < cursor.size && cursor.data[cursor.pos] == ',') {
      cursor.pos++;
      continue;
    }
    if (cursor.pos < cursor.size && cursor.data[cursor.pos] == '}') {
      cursor.pos++;
      break;
    }
    return FALSE;
  }

  json_skip_ws (&cursor);
  if ((require_session_token && !have_session_token)
      || !have_username || !have_tenant ||
      !have_principal_state || !have_session_state ||
      cursor.pos != cursor.size) {
    g_clear_pointer (out_session_token, g_free);
    g_clear_pointer (out_access_token, g_free);
    g_clear_pointer (out_refresh_token, g_free);
    g_clear_pointer (out_username, g_free);
    g_clear_pointer (out_tenant, g_free);
    g_clear_pointer (out_principal_state, g_free);
    g_clear_pointer (out_session_state, g_free);
    return FALSE;
  }
  return TRUE;
}

static wyrelog_error_t
client_decide_request (WylClient *client, const gchar *user, const gchar *perm,
    const gchar *session_token, gboolean has_guard_context,
    gint64 guard_timestamp, const gchar *guard_loc_class, gint64 guard_risk,
    WylClientDecision **out_result)
{
  if (client != NULL && WYL_IS_CLIENT (client))
    wyl_client_clear_last_http_error (client);
  if (out_result == NULL)
    return WYRELOG_E_INVALID;
  g_clear_pointer (out_result, wyl_client_decision_free);
  if (client == NULL || !WYL_IS_CLIENT (client) || user == NULL ||
      perm == NULL || session_token == NULL)
    return WYRELOG_E_INVALID;
  if (has_guard_context &&
      (guard_loc_class == NULL || guard_timestamp < 0 || guard_risk < 0 ||
      guard_risk > 100 || !wyl_guard_loc_class_is_valid (guard_loc_class)))
    return WYRELOG_E_INVALID;
  g_autofree gchar *access_token = wyl_client_dup_access_token (client);
  if (access_token == NULL || access_token[0] == '\0')
    return WYRELOG_E_INVALID;
  g_autofree gchar *tenant = wyl_client_dup_tenant (client);
  if (tenant == NULL || tenant[0] == '\0')
    return WYRELOG_E_INVALID;

  g_autofree gchar *base_url = wyl_client_dup_base_url (client);
  if (base_url == NULL)
    return WYRELOG_E_INVALID;
  while (base_url[0] != '\0' && g_str_has_suffix (base_url, "/"))
    base_url[strlen (base_url) - 1] = '\0';

  g_autofree gchar *escaped_user = g_uri_escape_string (user, NULL, TRUE);
  g_autofree gchar *escaped_perm = g_uri_escape_string (perm, NULL, TRUE);
  g_autofree gchar *escaped_session_token =
      g_uri_escape_string (session_token, NULL, TRUE);
  g_autofree gchar *escaped_tenant = g_uri_escape_string (tenant, NULL, TRUE);
  g_autofree gchar *escaped_guard_loc_class =
      has_guard_context ? g_uri_escape_string (guard_loc_class, NULL,
          TRUE) : NULL;
  g_autofree gchar *uri = NULL;
  if (has_guard_context) {
    uri = g_strdup_printf ("%s/decide?user=%s&perm=%s&session_token=%s"
            "&tenant=%s&guard_timestamp=%" G_GINT64_FORMAT
            "&guard_loc_class=%s&guard_risk=%" G_GINT64_FORMAT, base_url,
            escaped_user, escaped_perm, escaped_session_token, escaped_tenant,
            guard_timestamp, escaped_guard_loc_class, guard_risk);
  } else {
    uri = g_strdup_printf ("%s/decide?user=%s&perm=%s&session_token=%s"
            "&tenant=%s", base_url, escaped_user, escaped_perm,
            escaped_session_token, escaped_tenant);
  }

  g_autoptr (SoupMessage) message = soup_message_new ("POST", uri);
  if (message == NULL)
    return WYRELOG_E_INVALID;
  g_autofree gchar *authorization = g_strdup_printf ("Bearer %s",
          access_token);
  soup_message_headers_replace (soup_message_get_request_headers (message),
      "Authorization", authorization);

  g_autoptr (GBytes) body = NULL;
  wyrelog_error_t rc = wyl_client_send_message (client, message, &body);
  if (rc != WYRELOG_E_OK)
    return rc;

  gsize body_size = 0;
  const gchar *body_data = g_bytes_get_data (body, &body_size);
  g_autoptr (WylClientDecision) result = NULL;
  if (!parse_decide_response_json (body_data, body_size, &result))
    return WYRELOG_E_IO;

  *out_result = g_steal_pointer (&result);
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_client_decide_ex (WylClient *client, const gchar *user, const gchar *perm,
    const gchar *session_token, WylClientDecision **out_result)
{
  return client_decide_request (client, user, perm, session_token, FALSE, 0,
             NULL, 0, out_result);
}

wyrelog_error_t
wyl_client_decide (WylClient *client, const gchar *user, const gchar *perm,
    const gchar *session_token, gint *out_decision)
{
  if (out_decision == NULL)
    return WYRELOG_E_INVALID;
  *out_decision = WYL_DECISION_DENY;

  g_autoptr (WylClientDecision) result = NULL;
  wyrelog_error_t rc =
      wyl_client_decide_ex (client, user, perm, session_token, &result);
  if (rc != WYRELOG_E_OK)
    return rc;

  *out_decision = wyl_client_decision_get_decision (result);
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_client_decide_with_guard_context_ex (WylClient *client, const gchar *user,
    const gchar *perm, const gchar *session_token, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk,
    WylClientDecision **out_result)
{
  return client_decide_request (client, user, perm, session_token, TRUE,
             guard_timestamp, guard_loc_class, guard_risk, out_result);
}

wyrelog_error_t
wyl_client_decide_with_guard_context (WylClient *client, const gchar *user,
    const gchar *perm, const gchar *session_token, gint64 guard_timestamp,
    const gchar *guard_loc_class, gint64 guard_risk, gint *out_decision)
{
  if (out_decision == NULL)
    return WYRELOG_E_INVALID;
  *out_decision = WYL_DECISION_DENY;

  g_autoptr (WylClientDecision) result = NULL;
  wyrelog_error_t rc =
      wyl_client_decide_with_guard_context_ex (client, user, perm,
          session_token, guard_timestamp, guard_loc_class, guard_risk, &result);
  if (rc != WYRELOG_E_OK)
    return rc;

  *out_decision = wyl_client_decision_get_decision (result);
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_client_tenant_select (WylClient *client, const gchar *tenant)
{
  if (client == NULL || !WYL_IS_CLIENT (client) || tenant == NULL ||
      tenant[0] == '\0')
    return WYRELOG_E_INVALID;
  if (client->tenant == NULL || g_strcmp0 (client->tenant, tenant) != 0)
    return WYRELOG_E_INVALID;

  g_free (client->selected_tenant);
  client->selected_tenant = g_strdup (tenant);
  return WYRELOG_E_OK;
}

wyrelog_error_t
wyl_client_event_emit (WylClient *client, const gchar *event_kind,
    const gchar *event_payload_json)
{
  (void) client;
  (void) event_kind;
  (void) event_payload_json;
  return WYRELOG_E_INTERNAL;
}

const gchar *
wyrelog_client_version_string (void)
{
  return "0.1.0";
}

static wyrelog_error_t
client_user_request (WylClient *client, const gchar *action, const gchar *subject,
    const gchar *request_id, const gchar *fingerprint, gint64 timestamp,
    const gchar *loc, gint64 risk, GBytes **out)
{
  gboolean list = g_str_equal (action, "list");
  gboolean create = g_str_equal (action, "create");
  gboolean preview = g_str_equal (action, "delete-preview");
  if (!list && !wyl_policy_human_subject_is_valid (subject)) return WYRELOG_E_INVALID;
  if (!list && !preview && !wyl_request_id_is_canonical (request_id)) return WYRELOG_E_INVALID;
  if (g_str_equal (action, "delete")) {
    if (fingerprint == NULL || strlen (fingerprint) != 64) return WYRELOG_E_INVALID;
    for (const gchar *p = fingerprint; *p; p++) if (!g_ascii_isxdigit (*p)) return WYRELOG_E_INVALID;
  }
  g_autofree gchar *base = NULL, *access = NULL, *session = NULL;
  wyrelog_error_t rc = client_fact_prepare (client, WYL_TENANT_DEFAULT, timestamp, loc, risk, &base, &access, &session);
  if (rc != WYRELOG_E_OK) return rc;
  g_autofree gchar *query = client_fact_guard_query (WYL_TENANT_DEFAULT, timestamp, loc, risk, access != NULL && *access ? NULL : session);
  g_autofree gchar *escaped = subject != NULL ? g_uri_escape_string (subject, NULL, FALSE) : NULL;
  g_autofree gchar *uri = list || create ? g_strdup_printf ("%s/users?%s", base, query)
      : g_strdup_printf ("%s/users/%s/%s?%s", base, escaped, action, query);
  if (preview && request_id != NULL) {
    if (!wyl_request_id_is_canonical (request_id)) return WYRELOG_E_INVALID;
    gchar *extended = g_strdup_printf ("%s&request_id=%s",uri,request_id);
    g_free (uri); uri = extended;
  }
  g_autoptr (SoupMessage) message = soup_message_new (list ? "GET" : "POST", uri);
  if (message == NULL) return WYRELOG_E_INVALID;
  client_fact_attach_auth (message, access);
  g_autofree gchar *json = NULL;
  /* Subject grammar and canonical IDs contain no JSON metacharacters. */
  if (create) json = g_strdup_printf ("{\"subject\":\"%s\",\"request_id\":\"%s\"}", subject, request_id);
  else if (g_str_equal (action, "delete")) json = g_strdup_printf ("{\"request_id\":\"%s\",\"fingerprint\":\"%s\",\"confirmation\":\"delete\"}", request_id, fingerprint);
  else if (!list && !preview) json = g_strdup_printf ("{\"request_id\":\"%s\"}", request_id);
  if (json != NULL) {
    g_autoptr (GBytes) body = g_bytes_new (json, strlen (json));
    soup_message_set_request_body_from_bytes (message, "application/json", body);
  }
  return client_send_fact_message_full (client, message, out, NULL);
}

static wyrelog_error_t
client_user_mutate (WylClient *client, const gchar *action, const gchar *subject,
    const gchar *request_id, const gchar *fingerprint, gint64 timestamp, const gchar *loc, gint64 risk)
{
  g_autoptr (GBytes) body = NULL;
  wyrelog_error_t rc = client_user_request (client, action, subject, request_id, fingerprint, timestamp, loc, risk, &body);
  if (rc != WYRELOG_E_OK) return rc;
  gsize size = 0; const gchar *data = g_bytes_get_data (body, &size);
  gboolean ok = FALSE;
  g_autofree gchar *actual_subject = parse_simple_json_string_member (data, size, "subject");
  g_autofree gchar *actual_action = parse_simple_json_string_member (data, size, "action");
  g_autofree gchar *actual_request = parse_simple_json_string_member (data, size, "request_id");
  return parse_simple_json_bool_member (data,size,"ok",&ok) && ok && !g_strcmp0 (subject,actual_subject)
         && !g_strcmp0 (action,actual_action) && !g_strcmp0 (request_id,actual_request) ? WYRELOG_E_OK : WYRELOG_E_IO;
}

wyrelog_error_t
wyl_client_user_create (WylClient *client, const gchar *subject, const gchar *request_id,
    gint64 timestamp, const gchar *loc, gint64 risk)
{
  return client_user_mutate (client,"create",subject,request_id,NULL,timestamp,loc,risk);
}
wyrelog_error_t
wyl_client_user_disable (WylClient *client, const gchar *subject, const gchar *request_id,
    gint64 timestamp, const gchar *loc, gint64 risk)
{
  return client_user_mutate (client,"disable",subject,request_id,NULL,timestamp,loc,risk);
}
wyrelog_error_t
wyl_client_user_delete (WylClient *client, const gchar *subject, const gchar *request_id,
    const gchar *fingerprint, gint64 timestamp, const gchar *loc, gint64 risk)
{
  return client_user_mutate (client,"delete",subject,request_id,fingerprint,timestamp,loc,risk);
}
wyrelog_error_t
wyl_client_user_list (WylClient *client, gint64 timestamp, const gchar *loc, gint64 risk, WylClientUserList *out)
{
  if (out == NULL) return WYRELOG_E_INVALID;
  g_autoptr (GBytes) body = NULL;
  wyrelog_error_t rc = client_user_request (client,"list",NULL,NULL,NULL,timestamp,loc,risk,&body);
  if (rc != WYRELOG_E_OK) return rc;
  gsize size = 0; const gchar *data = g_bytes_get_data (body,&size);
  return wyl_client_user_list_decode (data,size,out);
}
wyrelog_error_t
wyl_client_user_delete_preview (WylClient *client, const gchar *subject, const gchar *request_id,
    gint64 timestamp, const gchar *loc, gint64 risk, WylClientUserDeletePreview *out)
{
  if (out == NULL) return WYRELOG_E_INVALID;
  g_autoptr (GBytes) body = NULL;
  wyrelog_error_t rc = client_user_request (client,"delete-preview",subject,request_id,NULL,timestamp,loc,risk,&body);
  if (rc != WYRELOG_E_OK) return rc;
  gsize size = 0; const gchar *data = g_bytes_get_data (body,&size);
  rc = wyl_client_user_preview_decode (data,size,out);
  if (rc == WYRELOG_E_OK && g_strcmp0 (out->subject,subject)) {
    wyl_client_user_delete_preview_clear (out); return WYRELOG_E_IO;
  }
  return rc;
}
