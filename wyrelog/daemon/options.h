/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <gio/gio.h>
#include <string.h>

#include "fact/replay-scheduler-private.h"

typedef enum
{
  WYL_DAEMON_PROFILE_SYSTEM = 0,
  WYL_DAEMON_PROFILE_SERVICE = 1,
} WylDaemonProfile;

typedef enum
{
  WYL_REMOTE_HUMAN_DISABLED,
  WYL_REMOTE_HUMAN_TLS,
  WYL_REMOTE_HUMAN_PROXY_UNIX,
  WYL_REMOTE_HUMAN_PROXY_MTLS,
  WYL_REMOTE_HUMAN_DEV_HTTP,
} WylRemoteHumanMode;

/* Initialize with wyl_daemon_options_init() or a zero/designated initializer.
 * Any string present before parsing is borrowed. Parsing and resolution own
 * only the strings they allocate, and wyl_daemon_options_clear() releases
 * exactly those strings before resetting the structure. Once parsing starts,
 * do not copy the structure; clear the original owner on every exit. */
typedef struct
{
  /* String fields supplied by a designated initializer are borrowed. The
   * parser and resolver record only the strings that they allocate in this
   * private mask so wyl_daemon_options_clear() never frees caller-owned or
   * static storage. */
  guint64 _owned_string_mask;
  gchar *config_path;
  gchar *profile_arg;
  WylDaemonProfile profile;
  const gchar *template_dir;
  const gchar *policy_store_path;
  const gchar *policy_keyprovider_path;
  const gchar *audit_store_path;
  const gchar *fact_root;
  const gchar *fact_store_mode;
  /* Owner-only root for the durable service-credential operation journal.
   * Optional: when unset the escrow handoff surface reports unavailable
   * instead of failing the daemon. */
  const gchar *operation_root;
  /* Owner-only root the publication backend delivers credential secrets
   * into. Optional, disjoint from every other daemon path. */
  const gchar *credential_publication_root;
  const gchar *event_spool_dir;
  const gchar *system_url;
  gchar *listen_port_arg;
  gchar *event_queue_limit_arg;
  gchar *fact_replay_global_concurrency_arg;
  gchar *fact_replay_tenant_concurrency_arg;
  gchar *fact_replay_global_queue_limit_arg;
  gchar *fact_replay_tenant_queue_limit_arg;
  gchar *fact_replay_row_limit_arg;
  gchar *fact_replay_time_limit_ms_arg;
  guint event_queue_limit;
  WylFactReplaySchedulerConfig fact_replay_scheduler;
  gint listen_port;
  const gchar *remote_human_mode;
  const gchar *remote_human_listen;
  const gchar *remote_data_listen;
  const gchar *remote_data_tls;
  const gchar *remote_data_client_ca;
  const gchar *remote_data_trusted_proxies;
  GHashTable *remote_data_proxy_addresses;
  gboolean remote_data_plaintext;
  gboolean remote_data_writes;
  const gchar *remote_human_cert;
  const gchar *remote_human_key;
  const gchar *remote_human_proxy_ca;
  const gchar *remote_human_proxy_cert;
  WylRemoteHumanMode remote_human_mode_resolved;
  GSocketAddress *remote_human_address;
  GSocketAddress *remote_data_address;
  GTlsCertificate *remote_human_tls;
  GTlsDatabase *remote_human_tls_database;
  GTlsCertificate *remote_human_proxy_identity;
  gboolean check_only;
  gboolean production_mode;
#ifdef WYL_ENABLE_FAULT_INJECTION
  /* Test-only single-shot fault injection: fail the next service-credential
   * local publication once (#754).  Present ONLY in enable_fault_injection
   * builds; release builds omit the field and the flag entirely.  Zero-inits
   * FALSE so an unarmed daemon is byte-identical to today. */
  gboolean fault_inject_sc_publication_once;
#endif
  gboolean show_version;
  gboolean show_template_version;
  gboolean show_template_info;
  gboolean show_profile_info;
  const gchar *bootstrap_admin_subject;
  gboolean bootstrap_admin_allow_skip_mfa;
} WylDaemonOptions;

void wyl_daemon_options_init (WylDaemonOptions * opts);
void wyl_daemon_options_clear (WylDaemonOptions * opts);
gboolean wyl_daemon_parse_options (gint * argc, gchar *** argv,
    WylDaemonOptions * opts, GError ** error);
static inline gchar *
wyl_daemon_remote_data_canonical_ip (GInetAddress *address)
{
  const guint8 *bytes = g_inet_address_to_bytes (address);
  static const guint8 mapped_prefix[] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255 };
  if (g_inet_address_get_family (address) == G_SOCKET_FAMILY_IPV6
      && memcmp (bytes, mapped_prefix, sizeof mapped_prefix) == 0) {
    g_autoptr (GInetAddress) ipv4 = g_inet_address_new_from_bytes (bytes + sizeof mapped_prefix,
            G_SOCKET_FAMILY_IPV4);
    return g_inet_address_to_string (ipv4);
  }
  return g_inet_address_to_string (address);
}

static inline const gchar *
wyl_daemon_remote_data_transport_name (const WylDaemonOptions *opts)
{
  if (opts->remote_data_listen == NULL)
    return "disabled";
  if (opts->remote_data_plaintext)
    return "plaintext";
  switch (opts->remote_human_mode_resolved) {
    case WYL_REMOTE_HUMAN_TLS:
      return opts->remote_data_client_ca != NULL ? "mtls" : "tls";
    case WYL_REMOTE_HUMAN_PROXY_UNIX:
      return "proxy-unix";
    case WYL_REMOTE_HUMAN_PROXY_MTLS:
      return "proxy-mtls";
    default:
      return "disabled";
  }
}

gboolean wyl_daemon_options_resolve (WylDaemonOptions * opts, GError ** error);
const gchar *wyl_daemon_profile_name (WylDaemonProfile profile);

G_DEFINE_AUTO_CLEANUP_CLEAR_FUNC (WylDaemonOptions, wyl_daemon_options_clear)
