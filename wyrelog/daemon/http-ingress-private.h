/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <libsoup/soup.h>

#include "daemon/options.h"

gboolean wyl_daemon_http_listen_remote_human (SoupServer *server,
    const WylDaemonOptions *opts, GError **error);
gboolean wyl_daemon_http_is_remote_human_transport (SoupServer *server,
    SoupServerMessage *msg);
void wyl_daemon_http_prepare_remote_human_handshake (SoupServer *server,
    SoupServerMessage *msg);
