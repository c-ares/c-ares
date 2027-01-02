/* MIT License
 *
 * Copyright (c) 1998 Massachusetts Institute of Technology
 * Copyright (c) 2007 Daniel Stenberg
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice (including the next
 * paragraph) shall be included in all copies or substantial portions of the
 * Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 *
 * SPDX-License-Identifier: MIT
 */

#include "ares_private.h"

#ifdef HAVE_SYS_PARAM_H
#  include <sys/param.h>
#endif

#ifdef HAVE_NETINET_IN_H
#  include <netinet/in.h>
#endif

#ifdef HAVE_NETDB_H
#  include <netdb.h>
#endif

#ifdef HAVE_ARPA_INET_H
#  include <arpa/inet.h>
#endif

#include "ares_nameser.h"

#if defined(ANDROID) || defined(__ANDROID__)
#  include <sys/system_properties.h>
#  include "ares_android.h"
/* From the Bionic sources */
#  define DNS_PROP_NAME_PREFIX "net.dns"
#  define MAX_DNS_PROPERTIES   8
#endif

#if defined(CARES_USE_LIBRESOLV)
#  include <resolv.h>
#endif

#if defined(USE_WINSOCK) && defined(HAVE_IPHLPAPI_H)
#  include <iphlpapi.h>
#endif

#include "ares_inet_net_pton.h"
#include "event/ares_event.h"

int ares_init(ares_channel_t **channelptr)
{
  return ares_init_options(channelptr, NULL, 0);
}

static int ares_query_timeout_cmp_cb(const void *arg1, const void *arg2)
{
  const ares_query_t *q1 = arg1;
  const ares_query_t *q2 = arg2;

  if (q1->timeout.sec > q2->timeout.sec) {
    return 1;
  }
  if (q1->timeout.sec < q2->timeout.sec) {
    return -1;
  }

  if (q1->timeout.usec > q2->timeout.usec) {
    return 1;
  }
  if (q1->timeout.usec < q2->timeout.usec) {
    return -1;
  }

  return 0;
}

static int server_sort_cb(const void *data1, const void *data2)
{
  const ares_server_t *s1       = data1;
  const ares_server_t *s2       = data2;
  int                  tier_cmp = 0;

  tier_cmp = (int)ares_tls_tier(&s1->tls) - (int)ares_tls_tier(&s2->tls);

  /* Servers of a better tier come first no matter how often they failed, so
   * that failures can't cause a silent downgrade.  ares_usable_servers()
   * relies on this order. */
  if (tier_cmp != 0 && !(s1->channel->flags & ARES_FLAG_DNS_ALLOW_DOWNGRADE)) {
    return tier_cmp;
  }

  if (s1->consec_failures < s2->consec_failures) {
    return -1;
  }
  if (s1->consec_failures > s2->consec_failures) {
    return 1;
  }

  /* If the application allows a downgrade, it is only from a server that did
   * worse than the one of the lower tier */
  if (tier_cmp != 0) {
    return tier_cmp;
  }

  /* Among servers with the same failure count, prefer the one that failed
   * least recently so that a server that went down long ago (and may have
   * since recovered) is tried before one that just failed.  This also keeps
   * retries rotating across servers once the failure counts saturate at
   * SERVER_CONSEC_FAILURES_CAP.  Healthy servers all have a zeroed retry
   * time and fall through to configuration order. */
  if (s1->next_retry_time.sec != s2->next_retry_time.sec) {
    return s1->next_retry_time.sec < s2->next_retry_time.sec ? -1 : 1;
  }
  if (s1->next_retry_time.usec != s2->next_retry_time.usec) {
    return s1->next_retry_time.usec < s2->next_retry_time.usec ? -1 : 1;
  }

  if (s1->idx < s2->idx) {
    return -1;
  }
  if (s1->idx > s2->idx) {
    return 1;
  }
  return 0;
}

static void server_destroy_cb(void *data)
{
  if (data == NULL) {
    return; /* LCOV_EXCL_LINE: DefensiveCoding */
  }
  ares_destroy_server(data);
}

/* Derive the default search domain from the kernel hostname.  Only done when
 * no system configuration supplied a search directive at all; an empty
 * directive (such as LOCALDOMAIN="") also overrides this fallback, matching
 * glibc.  Called after configuration is applied on init and reinit so both
 * paths agree. */
ares_status_t ares_init_domains_by_default(ares_channel_t *channel)
{
#ifdef HAVE_GETHOSTNAME
  char         *hostname = NULL;
  const char   *dot;
  ares_status_t rc  = ARES_SUCCESS;
  size_t        len = 256;

  if (channel->domains_from_sysconfig ||
      ares_array_len(channel->domains) != 0) {
    return ARES_SUCCESS;
  }

  hostname = ares_malloc_zero(len);
  if (!hostname) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* POSIX leaves it unspecified whether gethostname() NUL terminates when the
   * host name doesn't fit, so force the last byte to a terminator afterwards.
   */
  if (gethostname(hostname, (GETHOSTNAME_TYPE_ARG2)len) != 0) {
    /* Lets not treat a gethostname failure as critical, since we
     * are ok if gethostname doesn't even exist */
    *hostname = '\0';
  }
  ARES_UNSAFE_BUFFERS(hostname[len - 1]) = '\0';

  dot = ares_strchr(hostname, '.');
  if (dot) {
    rc = ares_array_append_str(&channel->domains, ARES_UNSAFE_BUFFERS(dot + 1));
  }

  ares_free(hostname);
  return rc;
#else
  (void)channel;
  return ARES_SUCCESS;
#endif
}

static ares_status_t init_by_defaults(ares_channel_t *channel)
{
  ares_status_t  rc = ARES_SUCCESS;
  ares_sconfig_t sc;
  ares_llist_t  *sconfig = NULL;

  /* Enable EDNS by default */
  if (!(channel->optmask & ARES_OPT_FLAGS)) {
    channel->flags = ARES_FLAG_EDNS;
  }
  if (channel->ednspsz == 0) {
    channel->ednspsz = EDNSPACKETSZ;
  }

  if (channel->timeout == 0) {
    channel->timeout = DEFAULT_TIMEOUT;
  }

  if (channel->tries == 0) {
    channel->tries = DEFAULT_TRIES;
  }

  if (ares_slist_len(channel->servers) == 0) {
    /* Add a default local named server to the channel unless configured not
     * to (in which case return an error).
     */
    if (channel->flags & ARES_FLAG_NO_DFLT_SVR) {
      rc = ARES_ENOSERVER;
      goto error;
    }

    memset(&sc, 0, sizeof(sc));
    sc.addr.family            = AF_INET;
    sc.addr.addr.addr4.s_addr = htonl(INADDR_LOOPBACK);

    rc = ares_sconfig_append(channel, &sconfig, &sc);
    if (rc == ARES_SUCCESS) {
      rc = ares_servers_update(channel, sconfig, ARES_FALSE);
    }

    /* The list may have been created even if the append failed */
    ares_llist_destroy(sconfig);

    if (rc != ARES_SUCCESS) {
      goto error;
    }
  }

  /* Add the hostname-derived fallback only when no search list was configured
   * by options or system configuration (an explicit empty override counts). */
  rc = ares_init_domains_by_default(channel);
  if (rc != ARES_SUCCESS) {
    goto error;
  }

  if (channel->nsort == 0) {
    channel->sortlist = NULL;
  }

  if (!channel->lookups) {
    channel->lookups = ares_strdup("fb");
    if (!channel->lookups) {
      rc = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  /* Set default fields for server failover behavior */
  if (!(channel->optmask & ARES_OPT_SERVER_FAILOVER)) {
    channel->server_retry_chance = DEFAULT_SERVER_RETRY_CHANCE;
    channel->server_retry_delay  = DEFAULT_SERVER_RETRY_DELAY;
  }

error:
  return rc;
}

int ares_init_options(ares_channel_t           **channelptr,
                      const struct ares_options *options, int optmask)
{
  ares_channel_t *channel;
  ares_status_t   status = ARES_SUCCESS;

  if (ares_library_initialized() != ARES_SUCCESS) {
    return ARES_ENOTINITIALIZED; /* LCOV_EXCL_LINE: n/a on non-WinSock */
  }

  *channelptr = NULL;

  channel = ares_malloc_zero(sizeof(*channel));
  if (!channel) {
    return ARES_ENOMEM;
  }

  /* We are in a good state */
  channel->sys_up = ARES_TRUE;

  /* One option where zero is valid, so set default value here */
  channel->ndots = 1;

  status = ares_channel_threading_init(channel);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  status = ares_crypto_ctx_init(&channel->crypto_ctx);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  /* Generate random key */
  channel->rand_state = ares_init_rand_state();
  if (channel->rand_state == NULL) {
    status = ARES_ENOMEM;
    DEBUGF(fprintf(stderr, "Error: init_id_key failed: %s\n",
                   ares_strerror((int)status)));
    goto done;
  }

  ares_set_socket_functions_def(channel);

  /* Initialize Server List */
  channel->servers =
    ares_slist_create(channel->rand_state, server_sort_cb, server_destroy_cb);
  if (channel->servers == NULL) {
    status = ARES_ENOMEM;
    goto done;
  }

  /* Initialize our lists of queries */
  channel->all_queries = ares_llist_create(NULL);
  if (channel->all_queries == NULL) {
    status = ARES_ENOMEM;
    goto done;
  }

  channel->queries_being_cancelled = ares_llist_create(NULL);
  if (channel->queries_being_cancelled == NULL) {
    status = ARES_ENOMEM;
    goto done;
  }

  channel->queries_by_qid = ares_htable_szvp_create(NULL);
  if (channel->queries_by_qid == NULL) {
    status = ARES_ENOMEM;
    goto done;
  }

  channel->queries_by_timeout =
    ares_slist_create(channel->rand_state, ares_query_timeout_cmp_cb, NULL);
  if (channel->queries_by_timeout == NULL) {
    status = ARES_ENOMEM;
    goto done;
  }

  channel->connnode_by_socket = ares_htable_asvp_create(NULL);
  if (channel->connnode_by_socket == NULL) {
    status = ARES_ENOMEM;
    goto done;
  }

  /* Initialize configuration by each of the four sources, from highest
   * precedence to lowest.
   */

  status = ares_init_by_options(channel, options, optmask);
  if (status != ARES_SUCCESS) {
    DEBUGF(fprintf(stderr, "Error: init_by_options failed: %s\n",
                   ares_strerror((int)status)));
    /* If we fail to apply user-specified options, fail the whole init process
     */
    goto done;
  }

  if (channel->flags & ARES_FLAG_NOENV) {
    ares_crypto_ctx_set_ignore_env(channel->crypto_ctx);
  }

  /* Go ahead and let it initialize the query cache even if the ttl is 0 and
   * completely unused.  This reduces the number of different code paths that
   * might be followed even if there is a minor performance hit. */
  status = ares_qcache_create(channel->rand_state, channel->qcache_max_ttl,
                              &channel->qcache);
  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  if (status == ARES_SUCCESS) {
    status = ares_init_by_sysconfig(channel);
    if (status != ARES_SUCCESS) {
      DEBUGF(fprintf(stderr, "Error: init_by_sysconfig failed: %s\n",
                     ares_strerror((int)status)));
    }
  }

  /*
   * No matter what failed or succeeded, seed defaults to provide
   * useful behavior for things that we missed.
   */
  status = init_by_defaults(channel);
  if (status != ARES_SUCCESS) {
    DEBUGF(fprintf(stderr, "Error: init_by_defaults failed: %s\n",
                   ares_strerror((int)status)));
    goto done;
  }

  /* Initialize the event thread */
  if (channel->optmask & ARES_OPT_EVENT_THREAD) {
    ares_event_thread_t *e = NULL;

    status = ares_event_thread_init(channel);
    if (status != ARES_SUCCESS) {
      goto done; /* LCOV_EXCL_LINE: UntestablePath */
    }

    /* Initialize monitor for configuration changes.  In some rare cases,
     * ARES_ENOTIMP may occur (OpenWatcom), ignore this. */
    e      = channel->sock_state_cb_data;
    status = ares_event_configchg_init(&e->configchg, e);
    if (status != ARES_SUCCESS && status != ARES_ENOTIMP) {
      DEBUGF(fprintf(stderr, "Error: ares_event_configchg_init failed: %s\n",
                     ares_strerror((int)status)));
    }
    status = ARES_SUCCESS;
  }

done:
  if (status != ARES_SUCCESS) {
    ares_destroy(channel);
    return (int)status;
  }

  *channelptr = channel;
  return ARES_SUCCESS;
}

static void *ares_reinit_thread(void *arg)
{
  ares_channel_t *channel = arg;
  ares_status_t   status;
  ares_bool_t     again;

  do {
    /* ares_init_by_sysconfig() will lock when applying the config, but not
     * when retrieving. */
    status = ares_init_by_sysconfig(channel);
    if (status != ARES_SUCCESS) {
      DEBUGF(fprintf(stderr, "Error: init_by_sysconfig failed: %s\n",
                     ares_strerror((int)status)));
    }

    ares_channel_lock(channel);

    /* Flush cached queries on reinit */
    if (status == ARES_SUCCESS && channel->qcache) {
      ares_qcache_flush(channel->qcache);
    }

    /* If ares_reinit() was called again in the meantime, the configuration may
     * have changed after it was read above, so go around once more.  No need to
     * if we are shutting down. */
    again = (channel->reinit_again && channel->sys_up) ? ARES_TRUE : ARES_FALSE;
    channel->reinit_again   = ARES_FALSE;
    channel->reinit_pending = again;
    ares_channel_unlock(channel);
  } while (again);

  return NULL;
}

ares_status_t ares_reinit(ares_channel_t *channel)
{
  ares_status_t status = ARES_SUCCESS;

  if (channel == NULL) {
    return ARES_EFORMERR;
  }

  ares_channel_lock(channel);

  /* If we are shutting down, skip. */
  if (!channel->sys_up) {
    ares_channel_unlock(channel);
    return ARES_SUCCESS;
  }

  /* If a reinit is already in process, don't start another one, but have it
   * read the configuration again as it may have changed since it was read. */
  if (channel->reinit_pending) {
    channel->reinit_again = ARES_TRUE;
    ares_channel_unlock(channel);
    return ARES_SUCCESS;
  }
  channel->reinit_pending = ARES_TRUE;

  if (ares_threadsafety()) {
    /* Hold the channel lock across the join/create/store so
     * channel->reinit_thread cannot be observed or overwritten
     * concurrently. Joining under the lock is safe here:
     * reinit_pending was false, which means the prior reinit thread
     * has already passed its final lock section (it clears
     * reinit_pending under the lock and never touches the channel
     * afterwards), so it will not contend for the lock while being
     * joined. The new thread blocks on the lock when applying its
     * config until we unlock. */
    /* clean up the prior reinit process's thread.  We know the thread isn't
     * running since reinit_pending was false */
    if (channel->reinit_thread != NULL) {
      void *rv;
      ares_thread_join(channel->reinit_thread, &rv);
      channel->reinit_thread = NULL;
    }

    /* Spawn a new thread */
    status =
      ares_thread_create(&channel->reinit_thread, ares_reinit_thread, channel);
    if (status != ARES_SUCCESS) {
      /* LCOV_EXCL_START: UntestablePath */
      channel->reinit_pending = ARES_FALSE;
      /* LCOV_EXCL_STOP */
    }
    ares_channel_unlock(channel);
  } else {
    ares_channel_unlock(channel);
    /* Threading support not available, call directly */
    ares_reinit_thread(channel);
  }

  return status;
}

ares_status_t ares_reinit_after_restore(ares_channel_t *channel)
{
  ares_slist_node_t *snode;

  if (channel == NULL) {
    return ARES_EFORMERR;
  }

  ares_channel_lock_notify(channel);

  ares_rand_state_reinit(channel->rand_state);

  for (snode = ares_slist_node_first(channel->servers); snode != NULL;
       snode = ares_slist_node_next(snode)) {
    ares_server_t     *server = ares_slist_node_val(snode);
    ares_llist_node_t *cnode;

    ares_cookie_reset_client(server);

    /* Every copy shares these source ports: retire them, idle ones close below
     * and busy ones once their queries finish. */
    for (cnode = ares_llist_node_first(server->connections); cnode != NULL;
         cnode = ares_llist_node_next(cnode)) {
      ares_conn_t *conn  = ares_llist_node_val(cnode);
      conn->flags       |= ARES_CONN_FLAG_NONEW;
    }
    server->tcp_conn = NULL;
  }

  ares_check_cleanup_conns(channel);

  ares_channel_unlock_notify(channel);
  return ARES_SUCCESS;
}

/* ares_dup() duplicates a channel handle with all its options and returns a
   new channel handle */
int ares_dup(ares_channel_t **dest, const ares_channel_t *src)
{
  struct ares_options opts;
  ares_status_t       rc;
  int                 optmask;

  if (dest == NULL) {
    return ARES_EFORMERR;
  }

  *dest = NULL; /* in case of failure return NULL explicitly */

  if (src == NULL) {
    return ARES_EFORMERR;
  }

  /* First get the options supported by the old ares_save_options() function,
   * which is most of them.  ares_save_options() takes the src channel lock
   * itself.  No lock is held across ares_init_options(). */
  rc = (ares_status_t)ares_save_options(src, &opts, &optmask);
  if (rc != ARES_SUCCESS) {
    ares_destroy_options(&opts);
    goto done;
  }

  /* Then create the new channel with those options */
  rc = (ares_status_t)ares_init_options(dest, &opts, optmask);

  /* destroy the options copy to not leak any memory */
  ares_destroy_options(&opts);

  if (rc != ARES_SUCCESS) {
    goto done;
  }

  ares_channel_lock(src);
  /* Now clone the options that ares_save_options() doesn't support, but are
   * user-provided */
  (*dest)->sock_create_cb      = src->sock_create_cb;
  (*dest)->sock_create_cb_data = src->sock_create_cb_data;
  (*dest)->sock_config_cb      = src->sock_config_cb;
  (*dest)->sock_config_cb_data = src->sock_config_cb_data;
  memcpy(&(*dest)->sock_funcs, &(src->sock_funcs), sizeof((*dest)->sock_funcs));
  (*dest)->sock_func_cb_data = src->sock_func_cb_data;
  /* Socket callbacks given the channel itself as user data (as the
   * ares_set_socket_functions() wrappers are) must get the new channel */
  if (src->sock_func_cb_data == src) {
    (*dest)->sock_func_cb_data = *dest;
  }
  (*dest)->legacy_sock_funcs         = src->legacy_sock_funcs;
  (*dest)->legacy_sock_funcs_cb_data = src->legacy_sock_funcs_cb_data;
  (*dest)->server_state_cb           = src->server_state_cb;
  (*dest)->server_state_cb_data      = src->server_state_cb_data;
  /* With an event thread these callbacks belong to the source's event
   * thread; the new channel already has its own */
  if (!(src->optmask & ARES_OPT_EVENT_THREAD)) {
    (*dest)->notify_pending_write_cb      = src->notify_pending_write_cb;
    (*dest)->notify_pending_write_cb_data = src->notify_pending_write_cb_data;
    (*dest)->query_enqueue_cb             = src->query_enqueue_cb;
    (*dest)->query_enqueue_cb_data        = src->query_enqueue_cb_data;
  }

  ares_strcpy((*dest)->local_dev_name, src->local_dev_name,
              sizeof((*dest)->local_dev_name));
  (*dest)->local_ip4 = src->local_ip4;
  memcpy((*dest)->local_ip6, src->local_ip6, sizeof(src->local_ip6));
#ifdef CARES_USE_CRYPTO
  rc = ares_tls_dup_cadata((*dest)->crypto_ctx, src->crypto_ctx);
  if (rc == ARES_SUCCESS) {
    rc = ares_tls_dup_client_cert((*dest)->crypto_ctx, src->crypto_ctx);
  }
#endif
  ares_channel_unlock(src);

  if (rc != ARES_SUCCESS) {
    /* LCOV_EXCL_START: OutOfMemory */
    ares_destroy(*dest);
    *dest = NULL;
    goto done;
    /* LCOV_EXCL_STOP */
  }

  /* Servers are a bit unique as ares_init_options() only allows ipv4 servers
   * and not a port per server, but there are other user specified ways, that
   * too will toggle the optmask ARES_OPT_SERVERS to let us know.  If that's
   * the case, pull them in.
   *
   * We don't want to clone system-configuration servers though.
   *
   * We must use the "csv" format to get things like link-local address support
   */

  if (optmask & ARES_OPT_SERVERS) {
    char *csv = ares_get_servers_csv(src);
    if (csv == NULL) {
      /* LCOV_EXCL_START: OutOfMemory */
      ares_destroy(*dest);
      *dest = NULL;
      rc    = ARES_ENOMEM;
      goto done;
      /* LCOV_EXCL_STOP */
    }

    rc = (ares_status_t)ares_set_servers_ports_csv(*dest, csv);
    ares_free_string(csv);
    if (rc != ARES_SUCCESS) {
      /* LCOV_EXCL_START: OutOfMemory */
      ares_destroy(*dest);
      *dest = NULL;
      goto done;
      /* LCOV_EXCL_STOP */
    }
  }

  rc = ARES_SUCCESS;
done:
  return (int)rc; /* everything went fine */
}

void ares_set_local_ip4(ares_channel_t *channel, unsigned int local_ip)
{
  if (channel == NULL) {
    return;
  }
  ares_channel_lock(channel);
  channel->local_ip4 = local_ip;
  ares_channel_unlock(channel);
}

/* local_ip6 should be 16 bytes in length */
void ares_set_local_ip6(ares_channel_t *channel, const unsigned char *local_ip6)
{
  if (channel == NULL) {
    return;
  }
  ares_channel_lock(channel);
  memcpy(&channel->local_ip6, local_ip6, sizeof(channel->local_ip6));
  ares_channel_unlock(channel);
}

/* local_dev_name should be null terminated. */
void ares_set_local_dev(ares_channel_t *channel, const char *local_dev_name)
{
  if (channel == NULL) {
    return;
  }

  ares_channel_lock(channel);
  ares_strcpy(channel->local_dev_name, local_dev_name,
              sizeof(channel->local_dev_name));
  ARES_UNSAFE_BUFFERS(
    channel->local_dev_name[sizeof(channel->local_dev_name) - 1]) = 0;
  ares_channel_unlock(channel);
}

int ares_set_sortlist(ares_channel_t *channel, const char *sortstr)
{
  size_t           nsort    = 0;
  struct apattern *sortlist = NULL;
  ares_status_t    status;

  if (!channel) {
    return ARES_ENODATA;
  }
  ares_channel_lock(channel);

  status = ares_parse_sortlist(&sortlist, &nsort, sortstr);
  /* A string with no entries replaces the sortlist with an empty one */
  if (status == ARES_SUCCESS) {
    if (channel->sortlist) {
      ares_free(channel->sortlist);
    }
    channel->sortlist = sortlist;
    channel->nsort    = nsort;

    /* Save sortlist as if it was passed in as an option */
    channel->optmask |= ARES_OPT_SORTLIST;
  }
  ares_channel_unlock(channel);
  return (int)status;
}

#ifdef CARES_USE_CRYPTO
/* The TLS connections were opened with settings that have been changed since.
 * Retire them: idle ones are closed here, busy ones once their queries
 * finish. */
static void ares_retire_tls_conns(ares_channel_t *channel)
{
  ares_slist_node_t *snode;

  for (snode = ares_slist_node_first(channel->servers); snode != NULL;
       snode = ares_slist_node_next(snode)) {
    ares_server_t     *server = ares_slist_node_val(snode);
    ares_llist_node_t *cnode;

    for (cnode = ares_llist_node_first(server->connections); cnode != NULL;
         cnode = ares_llist_node_next(cnode)) {
      ares_conn_t *conn = ares_llist_node_val(cnode);

      if (!(conn->flags & ARES_CONN_FLAG_TLS)) {
        continue;
      }
      conn->flags |= ARES_CONN_FLAG_NONEW | ARES_CONN_FLAG_NOSESSION;
      if (server->tcp_conn == conn) {
        server->tcp_conn = NULL;
      }
    }
  }

  ares_check_cleanup_conns(channel);
}

/* Read a file with PEM data.  An empty one is an error, as no data has a
 * meaning of its own to the functions that take the data.  The caller frees
 * pem. */
static ares_status_t ares_load_pem_file(const char *path, unsigned char **pem,
                                        size_t *pem_len)
{
  ares_status_t status;
  ares_buf_t   *buf = ares_buf_create();

  if (buf == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ares_buf_load_file(path, buf);
  if (status != ARES_SUCCESS) {
    ares_buf_destroy(buf);
    /* ARES_ENOTFOUND is about domain names in the public API */
    return status == ARES_ENOTFOUND ? ARES_EFILE : status;
  }

  if (ares_buf_len(buf) == 0) {
    ares_buf_destroy(buf);
    return ARES_EBADSTR;
  }

  *pem = ares_buf_finish_bin(buf, pem_len);
  return ARES_SUCCESS;
}
#endif

ares_status_t ares_set_tls_cadata(ares_channel_t      *channel,
                                  const unsigned char *pem, size_t pem_len,
                                  unsigned int flags)
{
#ifdef CARES_USE_CRYPTO
  ares_status_t status;

  if (channel == NULL) {
    return ARES_EFORMERR;
  }

  ares_channel_lock_notify(channel);

  status = ares_tls_set_cadata(channel->crypto_ctx, pem, pem_len, flags);
  if (status == ARES_SUCCESS) {
    /* Their servers were verified with the previous certificates */
    ares_retire_tls_conns(channel);
  }

  ares_channel_unlock_notify(channel);
  return status;
#else
  (void)channel;
  (void)pem;
  (void)pem_len;
  (void)flags;
  return ARES_ENOTIMP;
#endif
}

ares_status_t ares_set_tls_cafile(ares_channel_t *channel, const char *path,
                                  unsigned int flags)
{
#ifdef CARES_USE_CRYPTO
  ares_status_t  status;
  unsigned char *pem     = NULL;
  size_t         pem_len = 0;

  if (channel == NULL) {
    return ARES_EFORMERR;
  }

  if (path != NULL) {
    status = ares_load_pem_file(path, &pem, &pem_len);
    if (status != ARES_SUCCESS) {
      return status;
    }
  }

  status = ares_set_tls_cadata(channel, pem, pem_len, flags);
  ares_free(pem);
  return status;
#else
  (void)channel;
  (void)path;
  (void)flags;
  return ARES_ENOTIMP;
#endif
}

ares_status_t ares_set_tls_client_cert(ares_channel_t      *channel,
                                       const unsigned char *cert,
                                       size_t               cert_len,
                                       const unsigned char *key, size_t key_len,
                                       const char *password)
{
#ifdef CARES_USE_CRYPTO
  ares_status_t status;

  if (channel == NULL) {
    return ARES_EFORMERR;
  }

  ares_channel_lock_notify(channel);

  status = ares_tls_set_client_cert(channel->crypto_ctx, cert, cert_len, key,
                                    key_len, password);
  if (status == ARES_SUCCESS) {
    /* Their servers know the channel by the previous certificate, or by none */
    ares_retire_tls_conns(channel);
  }

  ares_channel_unlock_notify(channel);
  return status;
#else
  (void)channel;
  (void)cert;
  (void)cert_len;
  (void)key;
  (void)key_len;
  (void)password;
  return ARES_ENOTIMP;
#endif
}

ares_status_t ares_set_tls_client_certfile(ares_channel_t *channel,
                                           const char     *certpath,
                                           const char     *keypath,
                                           const char     *password)
{
#ifdef CARES_USE_CRYPTO
  ares_status_t  status   = ARES_SUCCESS;
  unsigned char *cert     = NULL;
  size_t         cert_len = 0;
  unsigned char *key      = NULL;
  size_t         key_len  = 0;

  if (channel == NULL) {
    return ARES_EFORMERR;
  }

  if (certpath != NULL) {
    status = ares_load_pem_file(certpath, &cert, &cert_len);
  }
  if (status == ARES_SUCCESS && keypath != NULL) {
    status = ares_load_pem_file(keypath, &key, &key_len);
  }
  if (status == ARES_SUCCESS) {
    status =
      ares_set_tls_client_cert(channel, cert, cert_len, key, key_len, password);
  }

  ares_free(cert);
  if (key != NULL) {
    ares_cryptoimp_cleanse(key, key_len);
    ares_free(key);
  }
  return status;
#else
  (void)channel;
  (void)certpath;
  (void)keypath;
  (void)password;
  return ARES_ENOTIMP;
#endif
}

void ares_set_query_enqueue_cb(ares_channel_t       *channel,
                               ares_query_enqueue_cb callback, void *user_data)
{
  if (channel == NULL) {
    return;
  }

  channel->query_enqueue_cb      = callback;
  channel->query_enqueue_cb_data = user_data;
}
