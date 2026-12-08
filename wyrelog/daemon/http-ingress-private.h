/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <libsoup/soup.h>

#include "daemon/options.h"

typedef enum
{
  WYL_REMOTE_INGRESS_NONE,
  WYL_REMOTE_INGRESS_HUMAN,
  WYL_REMOTE_INGRESS_DATA,
} WylRemoteIngress;

gboolean wyl_daemon_http_listen_remote (SoupServer *server,
    const WylDaemonOptions *opts, GError **error);
WylRemoteIngress wyl_daemon_http_remote_transport (SoupServer *server,
    SoupServerMessage *msg);
void wyl_daemon_http_prepare_remote_human_handshake (SoupServer *server,
    SoupServerMessage *msg);
void wyl_daemon_http_capture_remote_data_source (SoupServer *server,
    SoupServerMessage *msg);
