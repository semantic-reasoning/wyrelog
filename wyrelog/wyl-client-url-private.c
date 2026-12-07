/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "wyrelog/wyl-client-url-private.h"

#include <gio/gio.h>
#include <string.h>

static gboolean
ipv4_is_canonical (const gchar *host, GInetAddress *address)
{
  g_autofree gchar *canonical = NULL;
  if (g_inet_address_get_family (address) != G_SOCKET_FAMILY_IPV4)
    return FALSE;
  if (g_inet_address_to_bytes (address)[0] != 127)
    return FALSE;
  canonical = g_inet_address_to_string (address);
  return canonical != NULL && g_strcmp0 (host, canonical) == 0;
}

static gboolean
ipv6_is_canonical_loopback (const gchar *host, GInetAddress *address)
{
  const guint8 *bytes;
  g_autofree gchar *canonical = NULL;
  if (g_inet_address_get_family (address) != G_SOCKET_FAMILY_IPV6)
    return FALSE;
  bytes = g_inet_address_to_bytes (address);
  if (bytes == NULL)
    return FALSE;
  /* IPv4-mapped IPv6 is not accepted as a canonical IPv6 authority. */
  if (memcmp (bytes, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12) == 0)
    return FALSE;
  for (guint i = 0; i < 15; i++)
    if (bytes[i] != 0)
      return FALSE;
  if (bytes[15] != 1)
    return FALSE;
  canonical = g_inet_address_to_string (address);
  return canonical != NULL && g_ascii_strcasecmp (host, canonical) == 0;
}

gboolean
wyl_client_secret_url_is_canonical_literal_loopback (const gchar *url)
{
  g_autoptr (GError) error = NULL;
  g_autoptr (GUri) uri = NULL;
  g_autoptr (GInetAddress) address = NULL;
  const gchar *scheme;
  const gchar *host;
  gint port;

  if (url == NULL || url[0] == '\0')
    return FALSE;
  uri = g_uri_parse (url, G_URI_FLAGS_NONE, &error);
  if (uri == NULL)
    return FALSE;
  scheme = g_uri_get_scheme (uri);
  if (g_strcmp0 (scheme, "http") != 0 && g_strcmp0 (scheme, "https") != 0)
    return FALSE;
  if (g_uri_get_userinfo (uri) != NULL || g_uri_get_password (uri) != NULL)
    return FALSE;
  host = g_uri_get_host (uri);
  if (host == NULL || host[0] == '\0' || strchr (host, '%') != NULL)
    return FALSE;
  port = g_uri_get_port (uri);
  if (port == 0 || port > 65535)
    return FALSE;
  address = g_inet_address_new_from_string (host);
  if (address == NULL)
    return FALSE;
  if (g_inet_address_get_family (address) == G_SOCKET_FAMILY_IPV4)
    return ipv4_is_canonical (host, address);
  return ipv6_is_canonical_loopback (host, address);
}

gboolean
wyl_client_secret_redirect_is_same_authority (const gchar *origin_url,
    const gchar *redirect_url)
{
  g_autoptr (GError) error = NULL;
  g_autoptr (GUri) origin = NULL;
  g_autoptr (GUri) redirect = NULL;

  if (!wyl_client_secret_url_is_canonical_literal_loopback (origin_url)
      || !wyl_client_secret_url_is_canonical_literal_loopback (redirect_url))
    return FALSE;
  origin = g_uri_parse (origin_url, G_URI_FLAGS_NONE, &error);
  if (origin == NULL)
    return FALSE;
  g_clear_error (&error);
  redirect = g_uri_parse (redirect_url, G_URI_FLAGS_NONE, &error);
  if (redirect == NULL)
    return FALSE;
  return g_strcmp0 (g_uri_get_scheme (origin), g_uri_get_scheme (redirect)) == 0
         && g_strcmp0 (g_uri_get_host (origin), g_uri_get_host (redirect)) == 0
         && g_uri_get_port (origin) == g_uri_get_port (redirect);
}

gboolean
wyl_client_human_url_is_allowed (const gchar *url, gboolean allow_remote_http)
{
  if (url == NULL)
    return FALSE;
  g_autoptr (GUri) uri = g_uri_parse (url, G_URI_FLAGS_NONE, NULL);
  if (uri == NULL || g_uri_get_userinfo (uri) != NULL
      || g_uri_get_query (uri) != NULL || g_uri_get_fragment (uri) != NULL)
    return FALSE;

  const gchar *host = g_uri_get_host (uri);
  gint port = g_uri_get_port (uri);
  if (host == NULL || host[0] == '\0' || strchr (host, '%') != NULL
      || port == 0 || port > 65535)
    return FALSE;
  if (wyl_client_secret_url_is_canonical_literal_loopback (url))
    return TRUE;

  const gchar *path = g_uri_get_path (uri);
  if (path != NULL && path[0] != '\0' && strcmp (path, "/") != 0)
    return FALSE;
  const gchar *scheme = g_uri_get_scheme (uri);
  return g_strcmp0 (scheme, "https") == 0
         || (allow_remote_http && g_strcmp0 (scheme, "http") == 0);
}

static gint
effective_port (GUri *uri)
{
  gint port = g_uri_get_port (uri);
  if (port >= 0)
    return port;
  return g_strcmp0 (g_uri_get_scheme (uri), "https") == 0 ? 443 : 80;
}

gboolean
wyl_client_url_has_same_origin (const gchar *base_url, GUri *uri)
{
  g_autoptr (GUri) base = g_uri_parse (base_url, G_URI_FLAGS_NONE, NULL);
  return base != NULL && uri != NULL && g_uri_get_userinfo (uri) == NULL
         && g_uri_get_host (base) != NULL && g_uri_get_host (uri) != NULL
         && g_strcmp0 (g_uri_get_scheme (base), g_uri_get_scheme (uri)) == 0
         && g_ascii_strcasecmp (g_uri_get_host (base), g_uri_get_host (uri)) == 0
         && effective_port (base) == effective_port (uri);
}
