/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <glib.h>

G_BEGIN_DECLS;

gboolean wyl_client_secret_url_is_canonical_literal_loopback
  (const gchar * url);
gboolean wyl_client_secret_redirect_is_same_authority
  (const gchar * origin_url, const gchar * redirect_url);

gboolean wyl_client_human_url_is_allowed (const gchar *url,
    gboolean allow_remote_http);
gboolean wyl_client_url_has_same_origin (const gchar *base_url, GUri *uri);

G_END_DECLS;
