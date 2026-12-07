/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef WYL_CLIENT_PRIVATE_H
#define WYL_CLIENT_PRIVATE_H

#include <libsoup/soup.h>

#include "wyrelog/client.h"

SoupSession *wyl_client_get_soup_session (WylClient * client);
void wyl_client_configure_transport (WylClient *client,
    gboolean allow_remote_http, GTlsDatabase *tls_database);
void wyl_client_apply_transport (SoupSession *session, const gchar *url,
    gboolean allow_remote_http, GTlsDatabase *tls_database);
/* Bound every request this client sends -- connecting, sending the request
 * body and reading the response -- to |timeout_ms| from the start of that
 * request; 0 (the default) sets no budget, leaving only libsoup's own 60 s
 * I/O timeout, which a budget replaces.  A request that runs
 * out of time fails as a transport error (WYRELOG_E_IO) and the daemon may
 * still have applied it.  The bound is per request, not per call. */
void wyl_client_set_timeout_ms (WylClient * client, guint timeout_ms);
/* `out_body` is an owned output slot: it may be NULL or point to a caller-
 * owned GBytes, which is released before every return path. */
wyrelog_error_t wyl_client_send_message (WylClient * client,
    SoupMessage * message, GBytes ** out_body);

/* Reset per-operation HTTP diagnostics, including lazy query validation. */
void wyl_client_clear_last_http_error (WylClient *client);
/* Distinguish a complete malformed reply from a body-read transport failure. */
gboolean wyl_client_last_response_is_complete (WylClient *client);
/* Decode the bounded daemon error envelope; never return a raw body. */
gchar *wyl_client_parse_remote_error_code (const gchar *data, gsize size);

#endif /* WYL_CLIENT_PRIVATE_H */
