/* SPDX-License-Identifier: GPL-3.0-or-later */

#include "daemon/http-guards-private.h"

#include <string.h>

#include <sodium.h>

static const gchar *
skip_ws (const gchar *cursor)
{
  while (cursor != NULL && g_ascii_isspace ((guchar) * cursor))
    cursor++;
  return cursor;
}

static gboolean
parse_hex4 (const gchar **cursor, gunichar *out)
{
  guint value = 0;
  const gchar *p = *cursor;

  for (gsize i = 0; i < 4; i++) {
    gint digit = g_ascii_xdigit_value (p[i]);
    if (digit < 0)
      return FALSE;
    value = (value << 4) | (guint) digit;
  }
  *out = (gunichar) value;
  *cursor = p + 4;
  return TRUE;
}

static gboolean
append_codepoint (GString *out, gunichar c)
{
  gchar encoded[6];
  gint len = g_unichar_to_utf8 (c, encoded);
  if (len <= 0)
    return FALSE;
  g_string_append_len (out, encoded, (gssize) len);
  return TRUE;
}

static gboolean
parse_json_string (const gchar **cursor, gchar **out, gsize *out_len)
{
  const gchar *p = skip_ws (*cursor);
  if (*p++ != '"')
    return FALSE;

  g_autoptr (GString) value = g_string_new (NULL);
  if (value == NULL)
    return FALSE;
  while (*p != '\0' && *p != '"') {
    guchar ch = (guchar) * p++;
    if (ch < 0x20)
      return FALSE;
    if (ch == '\\') {
      gchar escaped = *p++;
      switch (escaped) {
        case '"':
        case '\\':
        case '/':
          g_string_append_c (value, escaped);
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
        {
          gunichar codepoint = 0;
          if (!parse_hex4 (&p, &codepoint))
            return FALSE;
          if (codepoint >= 0xD800 && codepoint <= 0xDBFF) {
            gunichar low = 0;
            if (*p++ != '\\' || *p++ != 'u' || !parse_hex4 (&p, &low))
              return FALSE;
            if (low < 0xDC00 || low > 0xDFFF)
              return FALSE;
            codepoint = 0x10000 + (((codepoint - 0xD800) << 10)
                | (low - 0xDC00));
          } else if (codepoint >= 0xDC00 && codepoint <= 0xDFFF) {
            return FALSE;
          }
          if (!append_codepoint (value, codepoint))
            return FALSE;
        }
        break;
        default:
          return FALSE;
      }
      continue;
    }
    g_string_append_c (value, (gchar) ch);
  }

  if (*p++ != '"')
    return FALSE;

  *cursor = p;
  gsize len = value->len;
  *out = g_string_free (g_steal_pointer (&value), FALSE);
  if (out_len != NULL)
    *out_len = len;
  return TRUE;
}

/* Scans a bare JSON non-negative integer token and stores its canonical
 * decimal representation in *out. The scan stops at the first non-digit;
 * the caller's trailing-delimiter check rejects fractional/exponent forms
 * (e.g. 1.0 / 1e5) and other junk. Rejects empty, leading sign, non-digit
 * lead, non-canonical (leading-zero) forms, and out-of-range (> G_MAXINT64)
 * values.
 *
 * Overflow is detected by round-tripping the parsed value back to its
 * canonical decimal string and requiring an exact match against the source
 * digit run, rather than by inspecting errno == ERANGE after
 * g_ascii_strtoll. On Windows that ERANGE is not reliably set, so an
 * out-of-range token would otherwise be silently clamped to G_MAXINT64 and
 * accepted; the round-trip check is platform-independent. */
static gboolean
parse_json_int64_token (const gchar **cursor, gchar **out)
{
  const gchar *p = skip_ws (*cursor);
  const gchar *start = p;
  if (!g_ascii_isdigit ((guchar) * p))
    return FALSE;
  while (g_ascii_isdigit ((guchar) * p))
    p++;
  gsize n_digits = (gsize) (p - start);

  gchar *end = NULL;
  gint64 parsed = g_ascii_strtoll (start, &end, 10);
  if (end != p || parsed < 0)
    return FALSE;

  gchar *canonical = g_strdup_printf ("%" G_GINT64_FORMAT, parsed);
  if (canonical == NULL)
    return FALSE;
  if (strlen (canonical) != n_digits
      || memcmp (canonical, start, n_digits) != 0) {
    g_free (canonical);
    return FALSE;
  }

  *out = canonical;
  *cursor = p;
  return TRUE;
}

static void
clear_values (gchar **values, gsize n_values)
{
  if (values == NULL)
    return;
  for (gsize i = 0; i < n_values; i++) {
    /*
     * #1030: zero before freeing parsed values on failure.  This parser is
     * how credentials arrive -- a refresh token at /auth/refresh, and a
     * credential secret at the service-token route.  On success, callers
     * that parse secrets must move them into a wiping cleanup because the
     * ordinary g_auto (GStrv) cleanup does not zero values.  The NULL test is
     * not defensive padding: a failure partway through a multi-field object
     * leaves the later slots NULL and the earlier ones populated, and that
     * mixed array is exactly what this function is called with on the path
     * the wipe exists for.
     */
    if (values[i] != NULL)
      sodium_memzero (values[i], strlen (values[i]));
    g_clear_pointer (&values[i], g_free);
  }
}

void
wyl_daemon_http_clear_strv (gchar **values, gsize n_values)
{
  clear_values (values, n_values);
}

static gboolean
skip_json_number (const gchar **cursor)
{
  const gchar *p = *cursor;
  if (*p == '-')
    p++;
  if (!g_ascii_isdigit (*p))
    return FALSE;
  if (*p == '0')
    p++;
  else
    while (g_ascii_isdigit (*p))
      p++;
  if (*p == '.') {
    p++;
    if (!g_ascii_isdigit (*p))
      return FALSE;
    while (g_ascii_isdigit (*p))
      p++;
  }
  if (*p == 'e' || *p == 'E') {
    p++;
    if (*p == '+' || *p == '-')
      p++;
    if (!g_ascii_isdigit (*p))
      return FALSE;
    while (g_ascii_isdigit (*p))
      p++;
  }
  *cursor = p;
  return TRUE;
}

static gboolean
skip_json_value (const gchar **cursor, guint depth)
{
  if (depth > 32)
    return FALSE;
  const gchar *p = skip_ws (*cursor);
  if (*p == '"') {
    g_autofree gchar *value = NULL;
    if (!parse_json_string (&p, &value, NULL))
      return FALSE;
  } else if (*p == '{' || *p == '[') {
    gboolean object = *p == '{';
    gchar end = object ? '}' : ']';
    p = skip_ws (p + 1);
    if (*p != end) {
      for (;;) {
        if (object) {
          g_autofree gchar *key = NULL;
          if (!parse_json_string (&p, &key, NULL))
            return FALSE;
          p = skip_ws (p);
          if (*p++ != ':')
            return FALSE;
        }
        if (!skip_json_value (&p, depth + 1))
          return FALSE;
        p = skip_ws (p);
        if (*p == end)
          break;
        if (*p++ != ',')
          return FALSE;
      }
    }
    p++;
  } else if (g_str_has_prefix (p, "true") || g_str_has_prefix (p, "null")) {
    p += 4;
  } else if (g_str_has_prefix (p, "false")) {
    p += 5;
  } else if (!skip_json_number (&p)) {
    return FALSE;
  }
  *cursor = p;
  return TRUE;
}

gboolean
wyl_daemon_http_parse_optional_json_bool (const gchar *json, const gchar *field,
    gboolean *inout_value)
{
  if (json == NULL || field == NULL || inout_value == NULL
      || !g_utf8_validate (json, -1, NULL))
    return FALSE;
  const gchar *p = skip_ws (json);
  if (*p++ != '{')
    return FALSE;
  gboolean seen = FALSE;
  gboolean value = *inout_value;
  gsize field_len = strlen (field);
  p = skip_ws (p);
  if (*p != '}') {
    for (;;) {
      g_autofree gchar *key = NULL;
      gsize key_len = 0;
      if (!parse_json_string (&p, &key, &key_len))
        return FALSE;
      p = skip_ws (p);
      if (*p++ != ':')
        return FALSE;
      if (key_len == field_len && memcmp (key, field, field_len) == 0) {
        if (seen)
          return FALSE;
        seen = TRUE;
        p = skip_ws (p);
        if (g_str_has_prefix (p, "true")) {
          value = TRUE;
          p += 4;
        } else if (g_str_has_prefix (p, "false")) {
          value = FALSE;
          p += 5;
        } else {
          return FALSE;
        }
      } else if (!skip_json_value (&p, 0)) {
        return FALSE;
      }
      p = skip_ws (p);
      if (*p == '}')
        break;
      if (*p++ != ',')
        return FALSE;
    }
  }
  if (*skip_ws (p + 1) != '\0')
    return FALSE;
  *inout_value = value;
  return TRUE;
}

static gboolean
value_is_valid_utf8_and_bounded (const gchar *value, gsize len, gsize max_len)
{
  if (value == NULL)
    return FALSE;
  if (len > max_len || memchr (value, '\0', len) != NULL)
    return FALSE;
  return g_utf8_validate (value, len, NULL);
}

static gboolean
parse_json_object_values (const gchar *json, gsize json_len,
    const WylDaemonHttpStrictJsonField *fields, gsize n_fields,
    gchar **out_values)
{
  if (json == NULL || fields == NULL || out_values == NULL)
    return FALSE;
  for (gsize i = 0; i < n_fields; i++)
    out_values[i] = NULL;
  if (json_len == 0 || memchr (json, '\0', json_len) != NULL
      || !g_utf8_validate (json, json_len, NULL)) {
    clear_values (out_values, n_fields);
    return FALSE;
  }

  g_autofree gchar *owned = g_strndup (json, json_len);
  if (owned == NULL) {
    clear_values (out_values, n_fields);
    return FALSE;
  }

  const gchar *p = skip_ws (owned);
  if (*p++ != '{')
    goto fail;
  p = skip_ws (p);
  if (*p == '}') {
    p++;
    if (*skip_ws (p) == '\0' && n_fields == 0)
      return TRUE;
    goto fail;
  }

  for (gsize parsed = 0; parsed < n_fields; parsed++) {
    g_autofree gchar *key = NULL;
    g_autofree gchar *value = NULL;
    gsize key_len = 0;
    gsize value_len = 0;

    if (!parse_json_string (&p, &key, &key_len))
      goto fail;
    if (memchr (key, '\0', key_len) != NULL
        || !g_utf8_validate (key, key_len, NULL))
      goto fail;
    p = skip_ws (p);
    if (*p++ != ':')
      goto fail;

    gsize slot = n_fields;
    for (gsize i = 0; i < n_fields; i++) {
      if (g_strcmp0 (fields[i].name, key) == 0) {
        slot = i;
        break;
      }
    }
    if (slot == n_fields || out_values[slot] != NULL)
      goto fail;

    if (fields[slot].kind == WYL_DAEMON_HTTP_STRICT_JSON_INT64) {
      if (!parse_json_int64_token (&p, &value))
        goto fail;
    } else {
      if (!parse_json_string (&p, &value, &value_len))
        goto fail;
      if (!value_is_valid_utf8_and_bounded (value, value_len,
          fields[slot].max_len))
        goto fail;
    }
    out_values[slot] = g_steal_pointer (&value);
    p = skip_ws (p);
    if (parsed + 1 < n_fields) {
      if (*p++ != ',')
        goto fail;
      p = skip_ws (p);
    } else {
      if (*p++ != '}')
        goto fail;
      if (*skip_ws (p) != '\0')
        goto fail;
      return TRUE;
    }
  }

fail:
  clear_values (out_values, n_fields);
  return FALSE;
}

gboolean
wyl_daemon_http_dup_strict_json_object (const gchar *json, gsize json_len,
    const WylDaemonHttpStrictJsonField *fields, gsize n_fields,
    gchar **out_values)
{
  return parse_json_object_values (json, json_len, fields, n_fields,
             out_values);
}

gboolean
wyl_daemon_http_request_body_dup_strict_json_object (SoupServerMessage *msg,
    gsize max_len, const WylDaemonHttpStrictJsonField *fields, gsize n_fields,
    gchar **out_values)
{
  if (msg == NULL)
    return FALSE;

  SoupMessageBody *body = soup_server_message_get_request_body (msg);
  if (body == NULL || body->length <= 0 || body->data == NULL)
    return FALSE;
  if ((gsize) body->length > max_len)
    return FALSE;
  return parse_json_object_values (body->data, (gsize) body->length, fields,
             n_fields, out_values);
}

static gboolean
inet_address_is_actual_loopback (GInetAddress *address)
{
  return address != NULL && g_inet_address_get_is_loopback (address);
}

gboolean
wyl_daemon_http_socket_addresses_are_actual_loopback
  (const GSocketAddress * local, const GSocketAddress * peer)
{
  if (!G_IS_INET_SOCKET_ADDRESS (local) || !G_IS_INET_SOCKET_ADDRESS (peer))
    return FALSE;

  GInetAddress *local_addr =
      g_inet_socket_address_get_address (G_INET_SOCKET_ADDRESS (local));
  GInetAddress *peer_addr =
      g_inet_socket_address_get_address (G_INET_SOCKET_ADDRESS (peer));
  return inet_address_is_actual_loopback (local_addr)
         && inet_address_is_actual_loopback (peer_addr);
}

gboolean
wyl_daemon_http_message_has_actual_loopback_transport (SoupServerMessage *msg)
{
  if (msg == NULL)
    return FALSE;
  return wyl_daemon_http_socket_addresses_are_actual_loopback
           (soup_server_message_get_local_address (msg),
             soup_server_message_get_remote_address (msg));
}
