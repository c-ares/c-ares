/* MIT License
 *
 * Copyright (c) 1998 Massachusetts Institute of Technology
 * Copyright (c) 2010 Daniel Stenberg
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
#ifndef __ARES_PRIVATE_H
#define __ARES_PRIVATE_H

/* ============================================================================
 * NOTE: All c-ares source files should include ares_private.h as the first
 *       header.
 * ============================================================================
 */

#include "ares_setup.h"
#include "ares.h"

#ifdef HAVE_NETINET_IN_H
#  include <netinet/in.h>
#endif

#include "ares_mem.h"
#include "ares_ipv6.h"
#include "util/ares_math.h"
#include "util/ares_time.h"
#include "util/ares_rand.h"
#include "ares_array.h"
#include "ares_llist.h"
#include "dsa/ares_slist.h"
#include "ares_htable_strvp.h"
#include "ares_htable_szvp.h"
#include "ares_htable_u64vp.h"
#include "ares_htable_binvp.h"
#include "ares_htable_asvp.h"
#include "ares_htable_dict.h"
#include "ares_htable_vpvp.h"
#include "ares_htable_vpstr.h"
#include "record/ares_dns_multistring.h"
#include "ares_buf.h"
#include "record/ares_dns_private.h"
#include "util/ares_iface_ips.h"
#include "util/ares_threads.h"
#include "ares_socket.h"
#include "ares_conn.h"
#include "crypto/ares_conn_tls.h"
#include "ares_str.h"
#include "ares_punycode.h"
#include "util/ares_uri.h"

#include "ares_getenv.h"

#define DEFAULT_TIMEOUT 2000 /* milliseconds */
#define DEFAULT_TRIES   3
#ifndef INADDR_NONE
#  define INADDR_NONE 0xffffffff
#endif

/* By using a double cast, we can get rid of the bogus warning of
 * warning: cast from 'const struct sockaddr *' to 'const struct sockaddr_in6 *'
 * increases required alignment from 1 to 4 [-Wcast-align]
 */
#define CARES_INADDR_CAST(type, var) ((type)((const void *)var))

/*! Marks an access through a raw pointer that is known to stay in bounds,
 *  such as an index into a fixed table, a walk over a string up to its
 *  terminator or an index checked against the element count passed with the
 *  array.  Every library source is held to clang's -Wunsafe-buffer-usage (see
 *  "Safe Buffers" in src/lib/CMakeLists.txt).  Never use it for a position or
 *  length that was read from a buffer, that is what ares_buf is for.
 *
 *  \param[in] expr  The expression that does the access
 *  \return The value of expr */
#ifdef CARES_HAVE_UNSAFE_BUFFER_PRAGMA
#  define ARES_UNSAFE_BUFFERS(expr)                  \
    _Pragma("clang unsafe_buffer_usage begin")(expr) \
      _Pragma("clang unsafe_buffer_usage end")
#else
#  define ARES_UNSAFE_BUFFERS(expr) (expr)
#endif

/*! Starts a region of raw buffer access that clang's -Wunsafe-buffer-usage
 *  does not warn about, up to the matching ARES_UNSAFE_BUFFERS_END.  Only for
 *  the implementations of the raw buffer primitives that the rest of the
 *  library uses instead of raw buffers (ares_buf, ares_str, the data
 *  structures in dsa/, ares_rand, the legacy inet_* code) and for code that
 *  can not be written as an expression for ARES_UNSAFE_BUFFERS(), such as a
 *  statement-like system macro.  Always put a comment next to it that says
 *  why the region needs raw buffer access.  Everywhere else, mark each access
 *  with ARES_UNSAFE_BUFFERS().  Regions do not nest, and ARES_UNSAFE_BUFFERS()
 *  must not be used inside one: clang rejects a nested unsafe_buffer_usage
 *  pragma as an error.  Expands to nothing for compilers without the
 *  warning, so they never see the pragma. */
#ifdef CARES_HAVE_UNSAFE_BUFFER_PRAGMA
#  define ARES_UNSAFE_BUFFERS_BEGIN _Pragma("clang unsafe_buffer_usage begin")
#else
#  define ARES_UNSAFE_BUFFERS_BEGIN
#endif

/*! Ends a region started with ARES_UNSAFE_BUFFERS_BEGIN.  Expands to nothing
 *  for compilers without clang's -Wunsafe-buffer-usage. */
#ifdef CARES_HAVE_UNSAFE_BUFFER_PRAGMA
#  define ARES_UNSAFE_BUFFERS_END _Pragma("clang unsafe_buffer_usage end")
#else
#  define ARES_UNSAFE_BUFFERS_END
#endif

#if defined(USE_WINSOCK)
#  define WIN_NS_NT_KEY "System\\CurrentControlSet\\Services\\Tcpip\\Parameters"
#  define PATH_RESOLV_CONF ""
#elif defined(WATT32)

#  define PATH_RESOLV_CONF "/dev/ENV/etc/resolv.conf"
W32_FUNC const char *_w32_GetHostsFile(void);

#elif defined(NETWARE)

#  define PATH_RESOLV_CONF "sys:/etc/resolv.cfg"
#  define PATH_HOSTS       "sys:/etc/hosts"

#elif defined(__riscos__)

#  define PATH_RESOLV_CONF ""
#  define PATH_HOSTS       "InetDBase:Hosts"

#elif defined(__HAIKU__)

#  define PATH_RESOLV_CONF "/system/settings/network/resolv.conf"
#  define PATH_HOSTS       "/system/settings/network/hosts"

#else

#  define PATH_RESOLV_CONF "/etc/resolv.conf"
#  ifdef ETC_INET
#    define PATH_HOSTS "/etc/inet/hosts"
#  else
#    define PATH_HOSTS "/etc/hosts"
#  endif

#endif

/********* EDNS defines section ******/
#define EDNSPACKETSZ                                          \
  1232 /* Reasonable UDP payload size, as agreed by operators \
          https://www.dnsflagday.net/2020/#faq */
#define MAXENDSSZ   4096 /* Maximum (local) limit for edns packet size */
#define EDNSFIXEDSZ 11   /* Size of EDNS header */

/********* EDNS defines section ******/

/* Default values for server failover behavior. We retry failed servers with
 * a 10% probability and a minimum delay of 5 seconds between retries.
 */
#define DEFAULT_SERVER_RETRY_CHANCE 10
#define DEFAULT_SERVER_RETRY_DELAY  5000

/* Upper bound on the consecutive failure count tracked per server.  Only the
 * relative order of the counts is used for server selection, so magnitude
 * beyond "clearly down" carries no additional signal.  Capping it bounds how
 * long a server that failed for an extended period sorts behind other failed
 * servers once it comes back online. */
#define SERVER_CONSEC_FAILURES_CAP 16

/* Maximum number of search domains kept from any configuration source; the
 * rest are ignored.  A lookup whose names are all answered from the query
 * cache recurses once per search domain, so this bounds the stack depth.
 * glibc historically allowed only 6 (MAXDNSRCH). */
#define ARES_MAX_SEARCH_DOMAINS 64

struct ares_query;
typedef struct ares_query ares_query_t;

struct ares_request;
typedef struct ares_request ares_request_t;

/*! Continuation of a composite lookup, run when one of the transactions of its
 *  request ends.  It runs from the delivery of the completion list, never from
 *  inside processing, so it may start the lookup's next transaction with
 *  ares_request_send() or end the request with ares_request_complete().
 *
 *  It does not run once its request has ended: ending a request drops the
 *  transactions whose continuation has not run yet.
 *
 *  \param[in] arg       Argument given to ares_request_send().
 *  \param[in] status    Outcome of the transaction.
 *  \param[in] timeouts  Number of timeouts the transaction saw.
 *  \param[in] dnsrec    Response, or NULL.  Borrowed: the transaction may
 *                       have been shared with other requests, see
 *                       ares_query_share_t.  Valid until the continuation
 *                       returns, or, if it ends its request with
 *                       ares_request_complete_step(), until that request's
 *                       callback returns.
 */
typedef void (*ares_request_step_t)(void *arg, ares_status_t status,
                                    size_t                   timeouts,
                                    const ares_dns_record_t *dnsrec);

/*! A transaction that several requests share, because they asked the same
 *  question at the same time, see ares_query_merge().  Only one query goes on
 *  the wire.  Every request that shares it has an owner query of its own,
 *  which carries that request's continuation and never goes on the wire.  The
 *  wire query is one of these owners, normally the first.
 *
 *  The share is allocated when the first request joins, so the end of a
 *  transaction, and the cancellation of one owner, never allocate.  When the
 *  transaction ends, every owner gets the same status, timeout count and
 *  response.  The response is borrowed: the share owns it and frees it with
 *  itself, once the last owner is done with it. */
typedef struct {
  /*! The query on the wire, or NULL once the transaction has ended */
  ares_query_t      *wire;
  /*! Owner queries of the requests that share the transaction, oldest first.
   *  The wire query is one of them.  Empty once the transaction has ended. */
  ares_llist_t      *owners;
  /*! Response of the ended transaction, or NULL */
  ares_dns_record_t *dnsrec;
  /*! Owners, and holders of the response they handed on, not yet done with
   *  the share: owner queries, the running continuation and requests waiting
   *  for their callback.  The share is freed when this drops to 0. */
  size_t             refs;
} ares_query_share_t;

/*! A request is the caller-visible unit of one public lookup call.  The channel
 *  owns it and finds it by its ID in ares_channel_t.requests_by_id.
 *
 *  The ID comes from a channel-wide 64-bit counter and is never reused, so an
 *  ID that is not in the table belongs to a request that has already ended.
 *  No reference count is needed to tell the two apart.
 *
 *  A request owns its transactions (ares_query_t, the wire queries).  A plain
 *  send or query owns one, and its outcome is the request's outcome.  A
 *  composite lookup (getaddrinfo, search, gethostbyaddr and the lookups built
 *  on them) owns several over its life, each with an ares_request_step_t
 *  continuation that decides what comes next.  Internal chains, such as
 *  ares_getnameinfo() on top of ares_gethostbyaddr(), share one request.
 *
 *  A request ends with ares_request_complete(), which frees every transaction
 *  it still owns, records the outcome and puts the request on the channel's
 *  completion list.  Its callback runs later, when the outermost library call
 *  delivers that list; see ares_deferred_cb_enter(). */
struct ares_request {
  ares_channel_t      *channel;
  ares_uint64_t        id; /*!< Never reused for the life of the channel */
  /*! Run once at the end.  The user callback, or for a composite lookup a
   *  function that hands the lookup's result to the user callback and frees
   *  the lookup's state. */
  ares_callback_dnsrec callback;
  void                *arg; /*!< Argument for the callback */
  /*! Transactions this request owns: on the wire, or ended with their
   *  continuation still to run.  Empty once the request has ended. */
  ares_llist_t        *queries;
  /*! In ares_channel_t.requests while outstanding, then moved to
   *  ares_channel_t.completions.  Allocated with the request, so completing
   *  it never allocates. */
  ares_llist_node_t   *node;
  /*! Set by ares_request_complete().  The request is waiting for its callback
   *  and takes no new transactions. */
  ares_bool_t          ended;
  /* Outcome recorded on completion and passed to the callback. */
  ares_status_t        status;
  size_t               timeouts;
  /*! Response, or NULL.  Owned, unless share is set. */
  ares_dns_record_t   *dnsrec;
  /*! Share that owns dnsrec when it is the response of a shared transaction.
   *  The request releases it after the callback, see ares_query_share_t. */
  ares_query_share_t  *share;
  /*! Refused because the channel is being destroyed.  See
   *  ares_channel_t.in_shutdown_refusal. */
  ares_bool_t          shutdown_refusal;
  /*! A failed-server recovery probe, which no application started.  See
   *  ares_channel_t.num_probe_requests. */
  ares_bool_t          probe;
  /*! Set once one of its transactions has gone on the wire: when the request
   *  sends one, when it joins a shared transaction that is on the wire or
   *  waits to be sent again, or when a shared transaction it joined while
   *  waiting is promoted, which sets it for every owner.  A later transaction
   *  of the request that has to wait for a slot waits in
   *  ares_channel_t.queries_followup, ahead of the transactions of requests
   *  that have not started. */
  ares_bool_t          active;
  /*! Set when the request ends: what it adds to
   *  ares_channel_t.num_undelivered until its callback runs. */
  size_t               num_undelivered;
};

/* State to represent a DNS query */
struct ares_query {
  /* Query ID from qbuf, for faster lookup, and current timeout */
  unsigned short       qid; /* host byte order */
  /*! Distinguishes this query from any later one handed the same qid.
   *  Query ids are 16-bit and recycled; this counter is not. */
  size_t               serial;
  ares_timeval_t       ts; /*!< Timestamp query was sent */
  ares_timeval_t       timeout;
  ares_channel_t      *channel;
  /*! Query cache key, derived from the caller's request before the send path
   *  can mutate query->query.  NULL when the cache is disabled. */
  char                *qcache_key;
  /*! Query name as requested by the caller, if its case was randomized for DNS
   *  0x20, otherwise NULL. */
  char                *orig_name;

  /*
   * Node object for each list entry the query belongs to in order to
   * make removal operations O(1).
   */
  ares_slist_node_t   *node_queries_by_timeout;
  ares_llist_node_t   *node_queries_to_conn;
  /*! In ares_channel_t.all_queries until the query ends.  Moves to
   *  ares_channel_t.retries while the query waits to be sent again, and back
   *  when it is.  If the query ends with a continuation still to run, it moves
   *  to ares_channel_t.steps. */
  ares_llist_node_t   *node_all_queries;
  /*! In ares_request_t.queries of the request that owns this query */
  ares_llist_node_t   *node_request;
  /*! In ares_channel_t.queries_waiting or ares_channel_t.queries_followup
   *  while the query waits for an active slot, NULL otherwise.  A waiting query
   *  has no query ID and no timeout. */
  ares_llist_node_t   *node_waiting;
  /*! A recovery probe, sent to a named server outside the queue limits.  See
   *  ares_channel_t.num_probes. */
  ares_bool_t          probe;

  /*! The request this transaction belongs to.  A shared transaction has an
   *  owner query for each request, see ares_query_share_t. */
  ares_request_t      *request;
  /*! Continuation run when this query ends, or NULL if its outcome is the
   *  outcome of its request. */
  ares_request_step_t  step;
  void                *step_arg;
  /*! Outcome kept for the continuation while the query waits in
   *  ares_channel_t.steps.  The response is owned, unless share is set. */
  ares_status_t        step_status;
  ares_dns_record_t   *step_dnsrec;

  /*! The shared transaction this query is an owner of, or NULL.  Holds a
   *  reference until the query is freed or hands it on. */
  ares_query_share_t  *share;
  /*! In ares_query_share_t.owners until the shared transaction ends */
  ares_llist_node_t   *node_share;
  /*! Key under which this query can be joined, in
   *  ares_channel_t.queries_by_merge_key, or NULL.  Set while the query is a
   *  transaction that has not ended, see ares_query_merge(). */
  unsigned char       *merge_key;
  size_t               merge_key_len;

  /*! Server to send the query to again, or NULL for normal selection.  Only
   *  set while the query is in ares_channel_t.retries. */
  ares_server_t       *retry_server;

  /* connection handle query is associated with */
  ares_conn_t         *conn;

  /* Query */
  ares_dns_record_t   *query;

  /* Query status */
  size_t        try_count; /* Number of times we tried this query already. */
  size_t        cookie_try_count; /* Attempt count for cookie resends */
  ares_bool_t   using_tcp;
  ares_status_t error_status;
  size_t        timeouts;   /* number of timeouts we saw for this request */
  /*! Do not perform any additional retries for this query's request.  Set
   *  for recovery probes, and when getaddrinfo no longer needs the answer.
   *  A shared transaction retries while one of its owners wants it to, see
   *  ares_query_retry_wanted(). */
  ares_bool_t   no_retries;
};

struct apattern {
  struct ares_addr addr;
  unsigned char    mask;
};

struct ares_qcache;
typedef struct ares_qcache ares_qcache_t;

struct ares_hosts_file;
typedef struct ares_hosts_file ares_hosts_file_t;

struct ares_channeldata {
  /* Configuration data */
  unsigned int         flags;
  size_t               timeout; /* in milliseconds */
  size_t               tries;
  size_t               ndots;
  size_t               maxtimeout;                 /* in milliseconds */
  ares_bool_t          rotate;
  unsigned short       udp_port;                   /* stored in network order */
  unsigned short       tcp_port;                   /* stored in network order */
  int                  socket_send_buffer_size;    /* setsockopt takes int */
  int                  socket_receive_buffer_size; /* setsockopt takes int */
  ares_array_t        *domains;                    /* owns char * members */
  ares_bool_t          domains_from_sysconfig;     /* set by system config */
  struct apattern     *sortlist;
  size_t               nsort;
  char                *lookups;
  size_t               ednspsz;
  unsigned int         qcache_max_ttl;
  ares_evsys_t         evsys;
  unsigned int         optmask;

  /* For binding to local devices and/or IP addresses.  Leave
   * them null/zero for no binding.
   */
  char                 local_dev_name[32];
  unsigned int         local_ip4;
  unsigned char        local_ip6[16];

  /* Thread safety lock */
  ares_thread_mutex_t *lock;

  /* Conditional to wake waiters when queue is empty */
  ares_thread_cond_t  *cond_empty;

  /* Server addresses and communications state. Sorted by least consecutive
   * failures, followed by the configuration order if failures are equal. */
  ares_slist_t        *servers;
  /*! Bumped by each ares_servers_update().  Lets the stale-server removal loop
   *  tell that a nested reconfiguration reconciled the list underneath it. */
  size_t               servers_generation;

  /* random state to use when generating new ids and generating retry penalties
   */
  ares_rand_state     *rand_state;

  /* All active queries in a single list */
  ares_llist_t        *all_queries;
  /* Queries bucketed by qid, for quickly dispatching DNS responses: */
  ares_htable_szvp_t  *queries_by_qid;

  /*! Monotonic source for ares_query_t.serial.  Never reused for the life of
   *  the channel, so a recycled query id cannot impersonate an older query. */
  size_t               query_serial;

  /*! Queries waiting for an active slot, oldest first.  Promoted by
   *  ares_request_promote() from the outermost ares_deferred_cb_leave(), once
   *  queries_followup is empty. */
  ares_llist_t        *queries_waiting;
  /*! Waiting queries of requests that are already active, see
   *  ares_request_t.active, oldest first.  Promoted before queries_waiting, so
   *  the next step of a lookup in progress does not wait behind the whole
   *  backlog.  Together with queries_waiting, these count against
   *  queue_max_pending. */
  ares_llist_t        *queries_followup;
  /*! Queries to send again, oldest first.  Answer, timeout and
   *  connection-close processing only record a retry here, see
   *  ares_requeue_query().  ares_request_dispatch() sends them from the
   *  outermost ares_deferred_cb_leave(), except that the first send of a query
   *  sends that query's own retries before it returns, see
   *  ares_query_resend().  Such a query keeps its query ID, and so its active
   *  slot, while it waits. */
  ares_llist_t        *retries;
  /*! Maximum number of queries on the wire, recovery probes excluded.  0 means
   *  unlimited. */
  size_t               queue_max_active;
  /*! Maximum number of queries in queries_waiting and queries_followup
   *  together.  0 means unlimited. */
  size_t               queue_max_pending;
  /*! Whether identical queries share a transaction.  Set by
   *  ares_set_query_queue_options(); on by default. */
  ares_bool_t          queue_merge;
  /*! Transactions that a new request can join, bucketed by merge key, see
   *  ares_query_merge(). */
  ares_htable_binvp_t *queries_by_merge_key;
  /*! Part of every merge key.  Changing the server list or the CA
   *  certificates for DNS over TLS and ares_reinit() advance it, so no new
   *  request joins a transaction started before. */
  size_t               merge_generation;
  /*! Response of the continuation that is running, and the share that owns
   *  it, or NULL.  See ares_request_complete_step(). */
  ares_dns_record_t   *step_dnsrec;
  ares_query_share_t  *step_share;
  /*! Recovery probes holding a query ID.  A query holds an ID in
   *  queries_by_qid exactly while it is on the wire, so the queries that hold
   *  an active slot are the keys of that table minus these. */
  size_t               num_probes;
  /*! Recovery probe requests that are outstanding or whose completion is not
   *  delivered yet.  They are in requests_by_id, then in completions, like any
   *  request, so the requests an application started are the keys of that
   *  table plus the completions minus these.  See ares_request_num_app(). */
  size_t               num_probe_requests;
  /*! Queries of the requests in completions that ares_queue_active_queries()
   *  still counts: they have ended, but the callback has not run yet. */
  size_t               num_undelivered;

  /*! Outstanding requests bucketed by ID. */
  ares_htable_u64vp_t *requests_by_id;
  /*! Outstanding requests, oldest first.  Holds each request's list node until
   *  the request completes. */
  ares_llist_t        *requests;
  /*! Queries of outstanding requests that have ended with a continuation
   *  still to run, oldest first.  Run before the completions by the outermost
   *  ares_deferred_cb_leave(), see ares_request_step_t. */
  ares_llist_t        *steps;
  /*! Completed requests whose callbacks have not run yet, in completion
   *  order.  Delivered by the outermost ares_deferred_cb_leave(). */
  ares_llist_t        *completions;
  /*! ID given to the next request.  Starts at 1 and only increases, so an ID
   *  is never reused for the life of the channel. */
  ares_uint64_t        next_request_id;

  /* Queries bucketed by timeout, for quickly handling timeouts: */
  ares_slist_t        *queries_by_timeout;

  /* Map linked list node member for connection to file descriptor.  We use
   * the node instead of the connection object itself so we can quickly look
   * up a connection and remove it if necessary (as otherwise we'd have to
   * scan all connections) */
  ares_htable_asvp_t  *connnode_by_socket;

  ares_sock_state_cb   sock_state_cb;
  void                *sock_state_cb_data;
  /*! Socket-state notifications queued during processing, delivered once the
   *  library is no longer holding a connection a reentrant call could free.
   *  Insertion order is preserved, so an application observes the same
   *  sequence of state changes it would have seen inline. */
  ares_array_t        *sock_state_queue;
  /*! Depth of nested library entry points that may produce a deferred
   *  application notification.  Queues are delivered as this returns to
   *  zero.  Shared by every deferred callback kind rather than one counter
   *  per kind, so the delivery rule exists in exactly one place.
   *
   *  Every application callback runs while this is non-zero (see
   *  ares_deferred_cb_enter() for where the outermost region is opened), so
   *  ares_destroy() also reads it: seen non-zero under the channel lock, it
   *  means the caller is inside a callback of this channel, and the call is
   *  ignored.  The socket functions (ares_set_socket_functions()) are not
   *  callbacks in this sense: they may run outside any region, e.g. while a
   *  server string is parsed, and must not call into the channel at all. */
  size_t               deferred_cb_depth;
  /*! Close idle connections once the outermost region has delivered its
   *  callbacks, so a lookup started from one of them can still reuse a
   *  connection.  See ares_deferred_cb_leave(). */
  ares_bool_t          conn_cleanup_pending;

  /*! Servers and connections that have been unlinked from every lookup
   *  structure but not yet freed, because a library call was in progress and
   *  may still hold a pointer to them.  Drained by the same flush that
   *  delivers deferred notifications, once no frame can still be holding one.
   *
   *  This is what makes a stale ares_server_t or ares_conn_t readable rather
   *  than freed for the remainder of the call that captured it.  Callers
   *  still revalidate before *acting* on one -- ares_server_in_channel() and
   *  friends -- but a missed check is now "used a server that was removed"
   *  rather than a use-after-free. */
  ares_server_t       *pending_servers;
  ares_conn_t         *pending_conns;

  ares_sock_create_callback           sock_create_cb;
  void                               *sock_create_cb_data;

  ares_sock_config_callback           sock_config_cb;
  void                               *sock_config_cb_data;

  struct ares_socket_functions_ex     sock_funcs;
  void                               *sock_func_cb_data;
  /*! Descriptors currently open through sock_funcs.  A descriptor stays
   *  counted after its connection is unlinked until its close notification
   *  has been delivered and the descriptor is closed. */
  size_t                              sock_open_count;
  const struct ares_socket_functions *legacy_sock_funcs;
  void                               *legacy_sock_funcs_cb_data;

  ares_pending_write_cb               notify_pending_write_cb;
  void                               *notify_pending_write_cb_data;
  ares_bool_t                         notify_pending_write;

  ares_query_enqueue_cb               query_enqueue_cb;
  void                               *query_enqueue_cb_data;

  /* Path for resolv.conf file, configurable via ares_options */
  char                               *resolvconf_path;

  /* Path for hosts file, configurable via ares_options */
  char                               *hosts_path;

  /* Maximum UDP queries per connection allowed */
  size_t                              udp_max_queries;

  /* Cache of local hosts file */
  ares_hosts_file_t                  *hf;

  /* Query Cache */
  ares_qcache_t                      *qcache;

  /* Fields controlling server failover behavior.
   * The retry chance is the probability (1/N) by which we will retry a failed
   * server instead of the best server when selecting a server to send queries
   * to.
   * The retry delay is the minimum time in milliseconds to wait between doing
   * such retries (applied per-server).
   */
  unsigned short                      server_retry_chance;
  size_t                              server_retry_delay;

  /* Callback triggered when a server has a successful or failed response */
  ares_server_state_callback          server_state_cb;
  void                               *server_state_cb_data;
  /*! Server-state notifications queued during processing, dispatched once the
   *  library is no longer holding pointers a reentrant callback could free.
   *  See ares_deferred_cb_leave(). */
  ares_array_t                       *server_state_queue;

  /* TRUE if a reinit is pending.  Reinit spawns a thread to read the system
   * configuration and then apply the configuration since configuration
   * reading may block.  The thread handle is provided for waiting on thread
   * exit. */
  ares_bool_t                         reinit_pending;
  ares_thread_t                      *reinit_thread;

  /* TRUE if ares_reinit() was called while a reinit was already pending.  The
   * pending one may have read the system configuration before the change that
   * call was made for, so it reads it again before it finishes. */
  ares_bool_t                         reinit_again;
  /* Crypto subsystem state */
  ares_crypto_ctx_t                  *crypto_ctx;

  /* Whether the system is up or not.  This is mainly to prevent deadlocks
   * and access violations during the cleanup process.  Some things like
   * system config changes might get triggered and we need a flag to make
   * sure we don't take action. */
  ares_bool_t                         sys_up;

  /*! Set while the callback of a request refused because the channel is
   *  being destroyed runs.  ares_request_start() refuses a request made from
   *  inside that callback without another notification, so a callback that
   *  responds to the refusal by starting another lookup cannot loop. */
  ares_bool_t                         in_shutdown_refusal;
};

/*! Determine whether a name is within the ".onion" special-use domain
 *  (RFC 7686), which must never be resolved via DNS.  The comparison is
 *  case-insensitive and a trailing root "." is ignored.  A name containing
 *  an escape sequence (RFC 1035 5.1) is judged only after decoding it as the
 *  query writer does, which allocates: "x.\111nion" is sent as "x.onion" and
 *  matches, while "x\.onion" is the single label "x.onion" and does not.
 *  Names without an escape are compared in place without allocating.
 *
 *  \param[in]  name      Name in presentation format, may be NULL (never an
 *                        onion name).
 *  \param[out] is_onion  Set to ARES_TRUE if the name is within ".onion".
 *  \return ARES_SUCCESS, ARES_ENOMEM on allocation failure, or ARES_EFORMERR
 *          if is_onion is NULL.
 */
ares_status_t ares_is_onion_domain(const char *name, ares_bool_t *is_onion);

/*! Send a query that holds a query ID: pick the server, write the query to a
 *  connection and start its timeout.  A failure that leaves tries ends in a
 *  retry recorded with ares_requeue_query(), so nothing is sent again from
 *  here.  Runs the application's socket functions.
 *
 *  Must be called inside an ares_deferred_cb_enter() region, and never from
 *  answer, timeout or connection-close processing.
 *
 *  \param[in] requested_server  Server to use, or NULL for normal selection.
 *  \param[in] query             Query to send.
 *  \param[in] now               Current time.
 *  \return ARES_SUCCESS if the query is on the wire or waits to be sent
 *          again.  Otherwise it has ended, or a reentrant call freed it, and
 *          must not be touched.
 */
ares_status_t ares_send_query(ares_server_t *requested_server,
                              ares_query_t *query, const ares_timeval_t *now);

/*! Record the outcome of a failed try.  If the query has tries left, take it
 *  off its connection and record a retry in ares_channel_t.retries, sent
 *  again later with normal server selection, never from inside the processing
 *  that failed.  The query keeps its query ID, and so its active slot.
 *  Otherwise end it with its error.  For a shared transaction, see
 *  ares_query_retry_wanted().  Never sends and never allocates.
 *
 *  Must be called inside an ares_deferred_cb_enter() region.
 *
 *  \param[in] query          Query that failed.
 *  \param[in] status         Why it failed, kept as its error.  ARES_SUCCESS
 *                            keeps the error it already has.
 *  \param[in] inc_try_count  Whether this counts as a try.
 *  \param[in] dnsrec         Response that caused the failure, or NULL.
 *                            Ownership is taken.
 *  \return ARES_SUCCESS if a retry was recorded, ARES_ETIMEOUT if the query
 *          ended.
 */
ares_status_t ares_requeue_query(ares_query_t *query, ares_status_t status,
                                 ares_bool_t        inc_try_count,
                                 ares_dns_record_t *dnsrec);

/*! Is the query the caller captured still the one holding \a qid?
 *
 *  A query id is a 16-bit wire value reissued as soon as the query holding it
 *  is detached, so it names a slot rather than a query, and comparing the
 *  pointer as well does not help: the replacement is often allocated at the
 *  address the freed one had.  The serial is a channel-wide counter that is
 *  never reused.
 *
 *  \param[in] channel  Initialized ares channel.  Lock must be held.
 *  \param[in] qid      Query ID captured from the query.
 *  \param[in] serial   ares_query_t.serial captured with it.
 *  \return ARES_TRUE if that query still holds the query ID.
 */
ares_bool_t ares_query_is_live(const ares_channel_t *channel,
                               unsigned short qid, size_t serial);

/*! Send a query from ares_channel_t.retries again.  Called by
 *  ares_request_dispatch() for the head of the list, and by the first send of
 *  a query for that query's own retries, wherever it is in the list.  Neither
 *  runs inside answer, timeout or connection-close processing.
 *
 *  \param[in] query  Query in ares_channel_t.retries.
 */
void ares_query_resend(ares_query_t *query);

/*! Take a query off its connection and record that it is to be sent again,
 *  to \a server or with normal selection.  ares_query_resend() sends it once
 *  the processing that failed has unwound; nothing is sent from here.  Unlike
 *  ares_requeue_query() this always resends, it is not limited by the number
 *  of tries or query->no_retries.
 *
 *  The query keeps its query ID while it waits, so it keeps its active slot
 *  and answers to it are still matched, then dropped, as it is on no
 *  connection.  Moving the node the query already has never allocates, so
 *  recording a retry cannot fail.
 *
 *  Must be called inside an ares_deferred_cb_enter() region.
 *
 *  \param[in] query   Query on the wire.
 *  \param[in] server  Server to send it to, or NULL.
 */
void ares_query_set_retry(ares_query_t *query, ares_server_t *server);

/*! Count unescaped label-separator dots in a presentation-format domain name
 *  (RFC 1035 section 5.1) and optionally report whether it ends in an unescaped
 *  trailing root '.'. */
size_t ares_name_dot_cnt(const char *name, ares_bool_t *is_absolute);

/*! Count the number of labels (dots+1) in a domain */
size_t ares_name_label_cnt(const char *name);

/*! Retrieve a list of names to use for searching.  The first successful
 *  query in the list wins.  This function also uses the HOSTALIASES file
 *  as well as uses channel configuration to determine the search order.
 *
 *  \param[in]  channel initialized ares channel
 *  \param[in]  name    initial name being searched
 *  \param[out] names   array of owned C strings (char * members) to attempt;
 *                      free with ares_array_destroy(). NULL on failure.
 *  \return ARES_SUCCESS on success, otherwise one of the other error codes.
 */
ares_status_t ares_search_name_list(const ares_channel_t *channel,
                                    const char *name, ares_array_t **names);

/*! Function to create callback arg for converting from ares_callback_dnsrec
 *  to ares_calback */
void *ares_dnsrec_convert_arg(ares_callback callback, void *arg);

/*! Callback function used to convert from the ares_callback_dnsrec prototype to
 *  the ares_callback prototype, by writing the result and passing that to
 *  the inner callback.
 */
void ares_dnsrec_convert_cb(void *arg, ares_status_t status, size_t timeouts,
                            const ares_dns_record_t *dnsrec);

/*! Take a query off the wire: remove it from its connection, the timeout list
 *  and the query ID table, and stop new requests joining it.  Its query ID
 *  can be handed out again afterwards.
 *
 *  \param[in] query  Query to detach.  Safe to call more than once.
 */
void ares_detach_query(ares_query_t *query);

/*! Detach and free a transaction, and remove it from its request.
 *
 *  If the query is a shared transaction that other requests still own, only
 *  the ownership of its request is freed, and the transaction goes on for the
 *  others, see ares_query_share_leave().
 *
 *  Does not free the request that owns it, see ares_request_complete().
 *
 *  \param[in] query  Query to free.
 */
void ares_free_query(ares_query_t *query);

/*! Take one owner out of a shared transaction, before it is freed.  If it is
 *  the query on the wire and other owners remain, the wire query takes over
 *  the ownership of one of them and the query that held that ownership leaves
 *  instead, so the transaction, its query ID and its place in every list carry
 *  on.  Never allocates.
 *
 *  \param[in] query  Query leaving its shared transaction, or a query that is
 *                    not shared.
 *  \return the query to free: \a query, or the one that now holds its
 *          ownership.  It is no longer shared, and no longer on the wire if
 *          other owners remain.
 */
ares_query_t *ares_query_share_leave(ares_query_t *query);

/*! Should a transaction that failed a try retry?  A query that is not shared
 *  retries unless it asked for no retries.  A shared transaction retries while
 *  one of its owners wants it to.  Each owner that asked for no retries leaves
 *  it now and ends with the transaction's error and no response, as its own
 *  transaction would have.  Never allocates.
 *
 *  Must be called inside an ares_deferred_cb_enter() region.
 *
 *  \param[in] query  Query on the wire that failed a try, with
 *                    query->error_status set.
 *  \return ARES_TRUE if the transaction is to retry.
 */
ares_bool_t ares_query_retry_wanted(ares_query_t *query);

/*! Create a request and register it in the channel's request table under a new
 *  ID.  Also allocates the list node that ares_request_complete() later moves
 *  to the completion list.
 *
 *  This is the one allocation whose failure the caller reports by running the
 *  callback inline with ARES_ENOMEM, as nothing else exists to defer it with.
 *
 *  \param[in] channel   Channel that owns the request.  Lock must be held.
 *  \param[in] callback  User callback, run once when the request ends.
 *  \param[in] arg       User argument for the callback.
 *  \return the request, or NULL on out of memory.  No ID is consumed and no
 *          channel state changes then.
 */
ares_request_t *ares_request_create(ares_channel_t      *channel,
                                    ares_callback_dnsrec callback, void *arg);

/*! Start the request for a new lookup.  Every lookup starts here, before it
 *  changes any other channel state.
 *
 *  Must be called inside an ares_deferred_cb_enter() region.
 *
 *  \param[in]  channel   Channel that owns the request.  Lock must be held.
 *  \param[in]  callback  User callback.
 *  \param[in]  arg       User argument for the callback.
 *  \param[out] request   The new request on success, NULL otherwise.
 *  \return ARES_SUCCESS when the lookup can go ahead.  Otherwise the lookup
 *          is over and the callback taken care of:
 *          - ARES_ENOMEM: the request could not be allocated, and the callback
 *            has already run, inline, with ARES_ENOMEM.
 *          - ARES_EDESTRUCTION: the channel is being destroyed.  The refusal
 *            is delivered through the completion list, or not at all for a
 *            request made from inside a refusal notification
 *            (ares_destroy(3)).
 */
ares_status_t ares_request_start(ares_channel_t      *channel,
                                 ares_callback_dnsrec callback, void *arg,
                                 ares_request_t **request);

/*! Fail a lookup before it started: start a request for it and complete it
 *  with \a status, so the callback runs from the completion list like any
 *  other.  ares_request_start() decides instead when it refuses the request.
 *
 *  Must be called inside an ares_deferred_cb_enter() region.
 *
 *  \param[in] channel   Channel that owns the request.  Lock must be held.
 *  \param[in] callback  User callback.
 *  \param[in] arg       User argument for the callback.
 *  \param[in] status    Status to report.
 *  \return the status reported to the callback, or the one
 *          ares_request_start() returned.
 */
ares_status_t ares_request_fail(ares_channel_t      *channel,
                                ares_callback_dnsrec callback, void *arg,
                                ares_status_t status);

/*! Look up a request by ID.
 *
 *  \param[in] channel  Channel that owns the request.  Lock must be held.
 *  \param[in] id       Request ID.
 *  \return the request, or NULL if no such request is outstanding.  An ID
 *          that was issued but whose request has ended is not found.
 */
ares_request_t *ares_request_find(const ares_channel_t *channel,
                                  ares_uint64_t         id);

/*! Count the outstanding requests that an application started: those that
 *  have not ended, waiting ones included, and those whose callback has not run
 *  yet.  A request whose callback is running is not counted.  Internal
 *  recovery probes are not counted.  Constant time.
 *
 *  \param[in] channel  Channel that owns the requests.  Lock must be held.
 *  \return the number of outstanding application requests.
 */
size_t ares_request_num_app(const ares_channel_t *channel);

/*! End a request.  Frees every transaction it still owns, so none outlives
 *  it, removes it from the request table and queues it on the channel's
 *  completion list.  The callback does not run here; the outermost
 *  ares_deferred_cb_leave() runs it.  Never allocates, so it cannot fail.
 *
 *  Must be called inside an ares_deferred_cb_enter() region, at most once per
 *  request.
 *
 *  \param[in] request   Request to end.  Lock must be held.
 *  \param[in] status    Status for the callback.
 *  \param[in] timeouts  Timeout count for the callback.
 *  \param[in] dnsrec    Response for the callback, or NULL.  The request takes
 *                       ownership and frees it after the callback returns.
 */
void ares_request_complete(ares_request_t *request, ares_status_t status,
                           size_t timeouts, ares_dns_record_t *dnsrec);

/*! End a request, from the continuation that is running, with the response
 *  that continuation got.  The request keeps that response, which may be
 *  shared with other requests, until its callback returns.  Otherwise as
 *  ares_request_complete().
 *
 *  \param[in] request   Request to end.  Lock must be held.
 *  \param[in] status    Status for the callback.
 *  \param[in] timeouts  Timeout count for the callback.
 */
void ares_request_complete_step(ares_request_t *request, ares_status_t status,
                                size_t timeouts);

/*! Flags controlling behavior for ares_send_nolock() and ares_request_send() */
typedef enum {
  ARES_SEND_FLAG_NOCACHE = 1 << 0, /*!< Do not query the cache */
  ARES_SEND_FLAG_NORETRY = 1 << 1  /*!< Do not retry this query on error */
} ares_send_flags_t;

/*! Let a new transaction join an identical transaction that has not ended, or
 *  make it one that later transactions can join.
 *
 *  Only call for a QUERY opcode transaction that names no server, with merging
 *  on.  The key is the query as the caller wrote it, query ID excluded, so it
 *  is built before DNS 0x20 changes the case of the name, plus \a flags and
 *  ares_channel_t.merge_generation.
 *
 *  A query that joins becomes an owner of the shared transaction, never goes
 *  on the wire and needs nothing more.  It takes no active or waiting slot.
 *
 *  \param[in]  query   New query, with its request written to query->query
 *                      and no query ID yet.
 *  \param[in]  flags   Flags from ares_send_flags_t.
 *  \param[out] joined  Whether the query joined a transaction.
 *  \param[out] qid     Query ID of the joined transaction, if not NULL.  Set
 *                      only when it is on the wire.
 *  \return ARES_SUCCESS, or ARES_ENOMEM.  The query is unchanged then, and
 *          the caller ends it.
 */
ares_status_t ares_query_merge(ares_query_t *query, ares_send_flags_t flags,
                               ares_bool_t *joined, unsigned short *qid);

/*! Start a transaction for a request and send it, or queue it.
 *
 *  A cache hit ends the transaction at once and takes no slot.  With merging
 *  on, a QUERY transaction then joins an identical one that has not ended, if
 *  any, see ares_query_merge(), and takes no slot either.  Otherwise the
 *  transaction goes on the wire now if an active slot is free and no other
 *  query is waiting ahead of it, else it waits, with no query ID and no
 *  timeout, until ares_request_promote() sends it.  It waits in
 *  ares_channel_t.queries_followup if the request is already active, else in
 *  ares_channel_t.queries_waiting.  A transaction sent to \a server, a
 *  recovery probe, is outside the limits, never waits and never merges.
 *
 *  Every outcome is taken care of, so the caller need not act on the returned
 *  status.  A failure after the transaction exists ends the transaction like
 *  any other outcome, see ares_request_end_query().  If the transaction itself
 *  cannot be allocated, or cannot wait because the pending limit is reached or
 *  memory is short, the request ends with ARES_ENOMEM.
 *
 *  Must be called inside an ares_deferred_cb_enter() region.
 *
 *  \param[in]  request   Request that owns the transaction.  Lock must be
 *                        held.  Nothing is sent if it has already ended.
 *  \param[in]  server    Server to send to, or NULL for normal selection.
 *  \param[in]  flags     Flags from ares_send_flags_t.
 *  \param[in]  dnsrec    Query to send.  Duplicated, not taken over.
 *  \param[in]  step      Continuation run when the transaction ends, or NULL
 *                        if its outcome is the outcome of the request.
 *  \param[in]  step_arg  Argument for the continuation.
 *  \param[out] qid       Query ID used, if not NULL.  Set only when the
 *                        transaction went on the wire or was answered from
 *                        the cache; a waiting transaction has none yet.
 *  \return ARES_SUCCESS if the transaction is on its way or waiting,
 *          otherwise the status it or the request ended with.
 */
ares_status_t ares_request_send(ares_request_t *request, ares_server_t *server,
                                ares_send_flags_t        flags,
                                const ares_dns_record_t *dnsrec,
                                ares_request_step_t step, void *step_arg,
                                unsigned short *qid);

/*! Start a transaction for a request that failed before it could be sent,
 *  and end it with that status, see ares_request_end_query().  Its
 *  continuation sees the failure as the outcome of the transaction.  If the
 *  transaction itself cannot be allocated, the request ends with ARES_ENOMEM.
 *
 *  Must be called inside an ares_deferred_cb_enter() region.
 *
 *  \param[in] request   Request that owns the transaction.  Lock must be held.
 *                       Nothing happens if it has already ended.
 *  \param[in] status    Why the transaction failed.
 *  \param[in] step      Continuation run with the failure.
 *  \param[in] step_arg  Argument for the continuation.
 */
void ares_request_fail_query(ares_request_t *request, ares_status_t status,
                             ares_request_step_t step, void *step_arg);

/*! Build a query for a name the way ares_query() does and send it as a
 *  transaction of a request, see ares_request_send().  If the query cannot be
 *  built, the transaction fails with that status, see
 *  ares_request_fail_query().
 *
 *  \param[in] request   Request that owns the transaction.  Lock must be held.
 *  \param[in] name      Name to query.
 *  \param[in] dnsclass  Class of the query.
 *  \param[in] type      Type of the query.
 *  \param[in] step      Continuation run when the transaction ends.
 *  \param[in] step_arg  Argument for the continuation.
 */
void ares_request_query(ares_request_t *request, const char *name,
                        ares_dns_class_t dnsclass, ares_dns_rec_type_t type,
                        ares_request_step_t step, void *step_arg);

/*! End a transaction.  Without a continuation, this ends its request with the
 *  same outcome.  Otherwise the query is taken off the wire and queued on
 *  ares_channel_t.steps, and its continuation runs when the outermost
 *  ares_deferred_cb_leave() delivers.  A shared transaction ends this way for
 *  each of its owners, oldest first, with the same status and timeout count;
 *  the share takes the response and lends it to each.  Never allocates.
 *
 *  Must be called inside an ares_deferred_cb_enter() region, at most once per
 *  query.
 *
 *  \param[in] query   Query that ended.  Lock must be held.
 *  \param[in] status  Outcome.
 *  \param[in] dnsrec  Response, or NULL.  Ownership is taken.
 */
void ares_request_end_query(ares_query_t *query, ares_status_t status,
                            ares_dns_record_t *dnsrec);

/*! Can a waiting query go on the wire?  True when one is waiting and an
 *  active slot is free.  Constant time.
 *
 *  \param[in] channel  Initialized ares channel.  Lock must be held.
 *  \return ARES_TRUE if ares_request_promote() has work to do.
 */
ares_bool_t ares_request_can_promote(const ares_channel_t *channel);

/*! Put the next waiting query on the wire, the oldest in
 *  ares_channel_t.queries_followup or else in ares_channel_t.queries_waiting:
 *  give it a query ID and send it, which starts its timeout.  Every outcome of
 *  the send is taken care of as in ares_request_send().  Only call when
 *  ares_request_can_promote() is true.
 *
 *  Runs only from ares_request_dispatch(), so no answer, timeout or
 *  connection-close processing is under way.
 *
 *  \param[in] channel  Initialized ares channel.  Lock must be held.
 */
void ares_request_promote(ares_channel_t *channel);

/*! Send the queries that recorded a retry, run the continuations of ended
 *  transactions and the callbacks of completed requests, each in the order
 *  they were queued, and free each request after its callback.  Retries run
 *  first, as their queries are still on the wire, then continuations, as they
 *  belong to lookups that have not ended yet.  Once none of these is left,
 *  promote waiting queries into the active slots that are free.  Whatever a
 *  retry, continuation, callback or promotion queues runs in this same loop.
 *  Called only from the shared deferred-callback flush.
 *
 *  \param[in] channel  Initialized ares channel.
 */
void ares_request_dispatch(ares_channel_t *channel);

unsigned short ares_generate_new_id(ares_rand_state *state);
ares_status_t ares_expand_name_validated(const unsigned char *encoded,
                                         const unsigned char *abuf, size_t alen,
                                         char **s, size_t *enclen,
                                         ares_bool_t is_hostname);
ares_status_t ares_expand_string_ex(const unsigned char *encoded,
                                    const unsigned char *abuf, size_t alen,
                                    unsigned char **s, size_t *enclen);
ares_status_t ares_init_servers_state(ares_channel_t *channel);
ares_status_t ares_init_by_options(ares_channel_t            *channel,
                                   const struct ares_options *options,
                                   int                        optmask);
ares_status_t ares_init_by_sysconfig(ares_channel_t *channel);
/*! Add the hostname-derived default search domain (the part of the hostname
 *  after its first dot) when the channel has no search domains and system
 *  configuration did not set an explicit, possibly empty, search list.
 *
 *  \param[in] channel  Initialized channel
 *  \return ARES_SUCCESS on success (including when nothing is added),
 *          ARES_ENOMEM on out of memory
 */
ares_status_t ares_init_domains_by_default(ares_channel_t *channel);
void ares_set_socket_functions_def(ares_channel_t *channel);

typedef struct {
  ares_llist_t    *sconfig;
  struct apattern *sortlist;
  size_t           nsortlist;
  ares_array_t    *domains;     /* owns char * members */
  ares_bool_t      domains_set; /* search directive seen, even if empty */
  char            *lookups;
  size_t           ndots;
  size_t           tries;
  ares_bool_t      rotate;
  size_t           timeout_ms;
  ares_bool_t      usevc;
  ares_bool_t      trust_ad;
} ares_sysconfig_t;

ares_status_t ares_sysconfig_set_options(ares_sysconfig_t *sysconfig,
                                         const char       *str);

/*! Convert any unicode (IDN) search domains gathered from system
 *  configuration into their punycode form as needed on the wire.  Domains
 *  that cannot be converted are dropped so the remaining configuration
 *  still applies. Keep the first ARES_MAX_SEARCH_DOMAINS usable entries.
 *
 *  \param[in,out] sysconfig  System configuration with gathered domains
 *  \return ARES_SUCCESS or ARES_ENOMEM
 */
ares_status_t ares_sysconfig_domains_idna(ares_sysconfig_t *sysconfig);

ares_status_t ares_init_by_environment(ares_sysconfig_t *sysconfig);

typedef ares_status_t (*ares_sysconfig_line_cb_t)(const ares_channel_t *channel,
                                                  ares_sysconfig_t *sysconfig,
                                                  ares_buf_t       *line);

ares_status_t ares_sysconfig_parse_resolv_line(const ares_channel_t *channel,
                                               ares_sysconfig_t     *sysconfig,
                                               ares_buf_t           *line);

ares_status_t ares_sysconfig_process_buf(const ares_channel_t    *channel,
                                         ares_sysconfig_t        *sysconfig,
                                         ares_buf_t              *buf,
                                         ares_sysconfig_line_cb_t cb);

ares_status_t ares_init_sysconfig_files(const ares_channel_t *channel,
                                        ares_sysconfig_t     *sysconfig,
                                        ares_bool_t process_resolvconf);
#ifdef __APPLE__
ares_status_t ares_init_sysconfig_macos(const ares_channel_t *channel,
                                        ares_sysconfig_t     *sysconfig);
#endif
#ifdef __PASE__
ares_status_t ares_init_sysconfig_pase(const ares_channel_t *channel,
                                       ares_sysconfig_t     *sysconfig);
#endif

/*! Function with the signature of confstr(). */
typedef size_t (*ares_confstr_func_t)(int name, char *buf, size_t len);

/*! Append a string of the system configuration, read with confstr(), to a
 *  buffer.  The buffer grows if the string doesn't fit, so it is never cut off.
 *  Used on QNX, but compiled on all platforms so it is unit-testable off QNX.
 *
 *  \param[in,out] buf   Buffer to append to, without the NULL terminator.  Not
 *                       modified if the string is empty or not set, or if it
 *                       changed while it was read and still doesn't fit.
 *  \param[in]     name  Name of the string, such as _CS_RESOLVE
 *  \param[in]     func  confstr(), or a replacement for it in tests
 *  \return ARES_SUCCESS or ARES_ENOMEM
 */
ares_status_t ares_sysconfig_append_confstr(ares_buf_t *buf, int name,
                                            ares_confstr_func_t func);

/* Extended Binary Coded Decimal Interchange Code (EBCDIC) to ASCII helpers.
 * Compiled on all platforms so the conversion logic is unit-testable off
 * IBM i. */
extern const unsigned char ares_ebcdic_to_ascii_table[256];
void ares_ebcdic_to_ascii_str(const char *ebcdic, size_t len, char *out);

/*! Read the servers and options out of the response of the IBM i QtocRtvTCPA
 *  API, format TCPA1400.  Compiled on all platforms so it is unit-testable off
 *  IBM i.
 *
 *  \param[in]     channel   Initialized ares channel
 *  \param[in,out] sysconfig System configuration to fill in
 *  \param[in]     resp      Response, starting at its TCPA1100 header
 *  \return ARES_SUCCESS, ARES_ENOMEM, or ARES_EBADRESP if the headers are not
 *          usable, in which case sysconfig is not modified.
 */
ares_status_t ares_sysconfig_pase_parse(const ares_channel_t *channel,
                                        ares_sysconfig_t     *sysconfig,
                                        ares_buf_t           *resp);

#ifdef USE_WINSOCK
ares_status_t ares_init_sysconfig_windows(const ares_channel_t *channel,
                                          ares_sysconfig_t     *sysconfig);
#endif

ares_status_t ares_parse_sortlist(struct apattern **sortlist, size_t *nsort,
                                  const char *str);

/* Returns ARES_SUCCESS if alias found, alias is set.  Returns ARES_ENOTFOUND
 * if not alias found.  Returns other errors on critical failure like
 * ARES_ENOMEM */
ares_status_t ares_lookup_hostaliases(const ares_channel_t *channel,
                                      const char *name, char **alias);

ares_bool_t ares_parse_port(const char *str, unsigned short *port,
                            ares_bool_t allow_zero);

/*! Append a name and a search suffix.
 *  \param[in] buf    Destination buffer.
 *  \param[in] name   Name to qualify.
 *  \param[in] domain Search suffix, or "." for the root.
 *  \return ARES_SUCCESS or a c-ares error code.
 */
ares_status_t ares_cat_domain(ares_buf_t *buf, const char *name,
                              const char *domain);
ares_status_t ares_sortaddrinfo(ares_channel_t            *channel,
                                struct ares_addrinfo_node *list_sentinel);

void ares_freeaddrinfo_nodes(struct ares_addrinfo_node *head);
/*! Determine whether a name is a localhost name: "localhost" or a name
 *  within "localhost" (RFC 6761 section 6.3).  The comparison is
 *  case-insensitive and a trailing root "." is ignored.  A name containing
 *  an escape sequence (RFC 1035 5.1) is judged only after decoding it as the
 *  query writer does, which allocates: "\108ocalhost" is sent as "localhost"
 *  and matches, while "x\.localhost" is the single label "x.localhost" and
 *  does not.  Names without an escape are compared in place without
 *  allocating.
 *
 *  \param[in]  name          Name in presentation format, may be NULL (never
 *                            a localhost name).
 *  \param[out] is_localhost  Set to ARES_TRUE if the name is a localhost name.
 *  \return ARES_SUCCESS, ARES_ENOMEM on allocation failure, or ARES_EFORMERR
 *          if is_localhost is NULL.
 */
ares_status_t ares_is_localhost(const char *name, ares_bool_t *is_localhost);

/*! Allocate a zeroed addrinfo node and append it to a list in O(1).
 *
 *  \param[in,out] head  Head of the list; set to the new node if it was NULL.
 *  \param[in,out] tail  Must point at the last node of \p *head whenever
 *                       \p *head is non-NULL (ignored when it is NULL); set
 *                       to the new node on success.
 *  \return The new node, or NULL on allocation failure.
 */
struct ares_addrinfo_node *
  ares_append_addrinfo_node(struct ares_addrinfo_node **head,
                            struct ares_addrinfo_node **tail);
void ares_addrinfo_cat_nodes(struct ares_addrinfo_node **head,
                             struct ares_addrinfo_node  *tail);

void ares_freeaddrinfo_cnames(struct ares_addrinfo_cname *head);

/*! Allocate a zeroed addrinfo cname entry and append it to a list in O(1).
 *
 *  \param[in,out] head  Head of the list; set to the new entry if it was empty.
 *  \param[in,out] tail  Must point at the last entry of \p *head, or be NULL
 *                       when the list is empty; set to the new entry on
 *                       success.
 *  \return The new entry, or NULL on allocation failure.
 */
struct ares_addrinfo_cname *
  ares_append_addrinfo_cname(struct ares_addrinfo_cname **head,
                             struct ares_addrinfo_cname **tail);

/*! Build an addrinfo node for an address and append it to \p *nodes.
 *
 *  \param[in]     aftype  AF_INET or AF_INET6.
 *  \param[in]     port    Port in host byte order.
 *  \param[in]     ttl     TTL for the address, zero if unknown.
 *  \param[in]     adata   Address bytes (4 or 16 depending on \p aftype).
 *  \param[in,out] nodes   Head of the node list.
 *  \param[in,out] tail    Must point at the last node of \p *nodes whenever
 *                         \p *nodes is non-NULL; set to the new node on
 *                         success.
 *  \return ARES_SUCCESS, ARES_ENOMEM, or ARES_EFORMERR.
 */
ares_status_t ares_append_ai_node(int aftype, unsigned short port,
                                  unsigned int ttl, const void *adata,
                                  struct ares_addrinfo_node **nodes,
                                  struct ares_addrinfo_node **tail);

void ares_addrinfo_cat_cnames(struct ares_addrinfo_cname **head,
                              struct ares_addrinfo_cname  *tail);

ares_status_t ares_parse_into_addrinfo(const ares_dns_record_t *dnsrec,
                                       ares_bool_t    cname_only_is_enodata,
                                       unsigned short port,
                                       struct ares_addrinfo *ai);
ares_status_t ares_parse_ptr_reply_dnsrec(const ares_dns_record_t *dnsrec,
                                          const void *addr, int addrlen,
                                          int family, struct hostent **host);

/*! Convert the addrinfo result to a newly allocated hostent
 *
 *  \param[in]  ai     addrinfo to convert
 *  \param[in]  family Address family to return, AF_UNSPEC for the family of the
 *                     first address.
 *  \param[out] host   Resulting hostent, must be free'd with
 *                     ares_free_hostent().  Set to NULL on failure.
 *  \return ARES_SUCCESS on success, ARES_ENODATA if there is neither an address
 *          of the family nor a cname, ARES_EBADQUERY if there is no usable
 *          family, ARES_ENOMEM on out of memory.
 */
ares_status_t ares_addrinfo2hostent(const struct ares_addrinfo *ai, int family,
                                    struct hostent **host);

/*! Copy the addresses and TTLs of the addrinfo result to the caller's array
 *
 *  \param[in]  ai            addrinfo to convert
 *  \param[in]  family        AF_INET or AF_INET6
 *  \param[in]  req_naddrttls Number of members the output array has room for
 *  \param[out] addrttls      Output array for AF_INET, otherwise unused
 *  \param[out] addr6ttls     Output array for AF_INET6, otherwise unused
 *  \param[out] naddrttls     Number of members written.
 *  \return ARES_SUCCESS on success, ARES_EBADQUERY on misuse.
 */
ares_status_t ares_addrinfo2addrttl(const struct ares_addrinfo *ai, int family,
                                    size_t                req_naddrttls,
                                    struct ares_addrttl  *addrttls,
                                    struct ares_addr6ttl *addr6ttls,
                                    size_t               *naddrttls);
ares_status_t ares_addrinfo_localhost(const char *name, unsigned short port,
                                      const struct ares_addrinfo_hints *hints,
                                      struct ares_addrinfo             *ai);

ares_status_t ares_servers_update(ares_channel_t *channel,
                                  ares_llist_t   *server_list,
                                  ares_bool_t     user_specified);

/*! Server configuration entry as parsed from a configuration source,
 *  before being realized as an ares_server_t */
typedef struct {
  struct ares_addr  addr;
  unsigned short    tcp_port;
  unsigned short    udp_port;

  char              ll_iface[64];
  unsigned int      ll_scope;

  ares_tls_config_t tls; /* DNS-over-TLS settings */

  ares_bool_t       trust_ad; /* See ARES_FLAG_CLEAR_UNTRUSTED_AD */
} ares_sconfig_t;

/*! Append a copy of a server configuration entry to a list.  Entries that
 *  can't be used (a blacklisted address, or a link-local address without a
 *  usable interface) are silently skipped.
 *
 *  \param[in]     channel Initialized ares channel
 *  \param[in,out] sconfig List to append to; created when *sconfig is NULL
 *  \param[in]     s       Server configuration entry to copy
 *  \return ARES_SUCCESS (also when the entry is skipped), or ARES_ENOMEM
 */
ares_status_t ares_sconfig_append(const ares_channel_t *channel,
                                  ares_llist_t        **sconfig,
                                  const ares_sconfig_t *s);
ares_status_t ares_sconfig_append_fromstr(const ares_channel_t *channel,
                                          ares_llist_t        **sconfig,
                                          const char           *str,
                                          ares_bool_t           ignore_invalid);
ares_status_t ares_in_addr_to_sconfig_llist(const struct in_addr *servers,
                                            size_t                nservers,
                                            ares_llist_t        **llist);
ares_status_t ares_get_server_addr(const ares_server_t *server,
                                   ares_buf_t          *buf);

struct ares_hosts_entry;
typedef struct ares_hosts_entry ares_hosts_entry_t;

void ares_hosts_file_destroy(ares_hosts_file_t *hf);
ares_status_t ares_hosts_search_ipaddr(ares_channel_t *channel,
                                       ares_bool_t use_env, const char *ipaddr,
                                       const ares_hosts_entry_t **entry);
ares_status_t ares_hosts_search_host(ares_channel_t *channel,
                                     ares_bool_t use_env, const char *host,
                                     const ares_hosts_entry_t **entry);
ares_status_t ares_hosts_entry_to_hostent(const ares_hosts_entry_t *entry,
                                          int family, struct hostent **hostent);
ares_status_t ares_hosts_entry_to_addrinfo(const ares_hosts_entry_t *entry,
                                           const char *name, int family,
                                           unsigned short        port,
                                           ares_bool_t           want_cnames,
                                           struct ares_addrinfo *ai);

/* Same as ares_query_dnsrec() except does not take a channel lock.  Use this
 * if a channel lock is already held */
ares_status_t ares_query_nolock(ares_channel_t *channel, const char *name,
                                ares_dns_class_t     dnsclass,
                                ares_dns_rec_type_t  type,
                                ares_callback_dnsrec callback, void *arg,
                                unsigned short *qid);

/*! The status ares_query() reports for an outcome: a response is converted
 *  from its response code and answer count, see
 *  ares_dns_query_reply_tostatus().
 *
 *  \param[in] status  Outcome of the query.
 *  \param[in] dnsrec  Response.  Not NULL when status is ARES_SUCCESS.
 *  \return the status to report.
 */
ares_status_t ares_query_reply_status(ares_status_t            status,
                                      const ares_dns_record_t *dnsrec);

/* Similar to ares_send_dnsrec() except does not take a channel lock, allows
 * specifying a particular server to use, and also flags controlling behavior.
 */
ares_status_t ares_send_nolock(ares_channel_t *channel, ares_server_t *server,
                               ares_send_flags_t        flags,
                               const ares_dns_record_t *dnsrec,
                               ares_callback_dnsrec callback, void *arg,
                               unsigned short *qid);

/*! Whether a new request on this channel must be refused without a
 *  notification: the channel is being destroyed and the caller is already
 *  inside the ARES_EDESTRUCTION notification of a refused request.  See
 *  ares_destroy(3).
 *
 *  Check this before allocating anything for the request: ares_request_start()
 *  refuses such a request without invoking its callback, so nothing would
 *  release what the request allocated.
 *
 *  \param[in] channel  Initialized ares channel, lock held.
 *  \return ARES_TRUE if the request must be refused silently.
 */
ares_bool_t ares_channel_refuses_silently(const ares_channel_t *channel);

/*! Same as ares_process_fds() except does not take a channel lock.  Use this
 *  if a channel lock is already held.
 *
 *  \param[in] channel  Initialized ares channel.
 *  \param[in] events   Array of file descriptor events.
 *  \param[in] nevents  Number of elements in \p events.
 *  \param[in] flags    Flags from ares_process_flag_t.
 *  \return ARES_SUCCESS, or ARES_ENOMEM on allocation failure.
 */
ares_status_t ares_process_fds_nolock(ares_channel_t         *channel,
                                      const ares_fd_events_t *events,
                                      size_t nevents, unsigned int flags);

/* Same as ares_gethostbyaddr() except does not take a channel lock.  Use this
 * if a channel lock is already held, inside an ares_deferred_cb_enter()
 * region.  Creates the lookup's request; a caller that chains its own result
 * onto the callback shares it. */
void ares_gethostbyaddr_nolock(ares_channel_t *channel, const void *addr,
                               int addrlen, int family,
                               ares_host_callback callback, void *arg);

/*! Parse a compressed DNS name as defined in RFC1035 starting at the current
 *  offset within the buffer.
 *
 *  It is assumed that either a const buffer is being used, or before
 *  the message processing was started that ares_buf_reclaim() was called.
 *
 *  \param[in]  buf        Initialized buffer object
 *  \param[out] name       Pointer passed by reference to be filled in with
 *                         allocated string of the parsed name that must be
 *                         ares_free()'d by the caller.
 *  \param[in] is_hostname if ARES_TRUE, will validate the character set for
 *                         a valid hostname or will return error.
 *  \param[in] allow_compression if ARES_FALSE, a compression pointer
 *                         encountered while parsing the name will be rejected
 *                         with ARES_EBADNAME.  Used for RR types (e.g. SRV)
 *                         whose RDATA names must not use name compression.
 *  \return ARES_SUCCESS on success
 */
ares_status_t ares_dns_name_parse(ares_buf_t *buf, char **name,
                                  ares_bool_t is_hostname,
                                  ares_bool_t allow_compression);

/*! Write the DNS name to the buffer in the DNS domain-name syntax as a
 *  series of labels.  The maximum domain name length is 255 characters with
 *  each label being a maximum of 63 characters.  If the validate_hostname
 *  flag is set, it will strictly validate the character set.
 *
 *  \param[in,out]  buf   Initialized buffer object to write name to
 *  \param[in,out]  ctx   Message write context holding the list of domain
 *                        names to message offsets used for name compression,
 *                        and the buffer offset at which the message starts.
 *                        Pass NULL if name compression isn't desired.
 *                        Otherwise the list will be automatically created upon
 *                        first entry.
 *  \param[in]      validate_hostname Validate the hostname character set.
 *  \param[in]      name              Name to write out, it may have escape
 *                                    sequences.
 *  \return ARES_SUCCESS on success, most likely ARES_EBADNAME if the name is
 *          bad.
 */
ares_status_t ares_dns_name_write(ares_buf_t *buf, ares_dns_write_ctx_t *ctx,
                                  ares_bool_t validate_hostname,
                                  const char *name);

/*! Characters that a name converted by ares_dns_name_to_wire() may hold */
typedef enum {
  /*! Any octet, as written or escaped */
  ARES_DNS_NAME_CHARS_ANY,
  /*! Characters accepted by ares_is_hostnamech() */
  ARES_DNS_NAME_CHARS_HOSTNAME,
  /*! A hostname in the LDH syntax of RFC 952 as updated by RFC 1123 section
   *  2.1: ASCII letters, digits and hyphens only, no escape sequences, no
   *  label beginning or ending with a hyphen, no trailing '.', and at most 253
   *  characters */
  ARES_DNS_NAME_CHARS_LDH
} ares_dns_name_chars_t;

/*! Parse the escaped presentation form of a name (RFC 1035 5.1) and append its
 *  wire form to a buffer: length-prefixed labels without the terminating zero
 *  octet (RFC 1035 3.1).  The root name, "" or ".", has an empty wire form.  A
 *  single trailing "." is permitted; any other empty label is rejected, as are
 *  labels over 63 octets and names over ARES_MAX_NAME_PRESENTATION_LEN
 *  unescaped characters.
 *
 *  \param[in,out] wire   Initialized buffer object to append to
 *  \param[in]     chars  Restricts the characters the name may hold.
 *                        ARES_DNS_NAME_CHARS_LDH also applies the other LDH
 *                        hostname rules listed with it.
 *  \param[in]     name   Name in presentation format, may contain escapes.
 *  \return ARES_SUCCESS, ARES_EBADNAME if the name is not valid, ARES_ENOMEM on
 *          allocation failure, or ARES_EFORMERR on invalid parameters.
 */
ares_status_t ares_dns_name_to_wire(ares_buf_t           *wire,
                                    ares_dns_name_chars_t chars,
                                    const char           *name);

/*! Determine whether a name in presentation format ends in the given
 *  top-level label once its escape sequences (RFC 1035 5.1) are decoded
 *  exactly as ares_dns_name_write() decodes them, so the result describes the
 *  name that would actually be sent.  The label is compared
 *  case-insensitively (ASCII letters only) and a trailing root "." on the
 *  name is ignored.  The decoded name is built in a temporary buffer, so this
 *  allocates; callers on hot paths should only use it for names that contain
 *  an escape.
 *
 *  \param[in]  name        Name in presentation format, may contain escapes.
 *  \param[in]  tld         Top-level label to look for, unescaped, without
 *                          dots (e.g. "onion").
 *  \param[in]  allow_bare  If ARES_TRUE, a name made up of only that label
 *                          matches too; otherwise at least one label must
 *                          precede it.
 *  \param[out] match       Set to ARES_TRUE on a match.  Names that can't be
 *                          encoded as a domain name never match.
 *  \return ARES_SUCCESS, ARES_ENOMEM on allocation failure, or ARES_EFORMERR
 *          on invalid parameters.
 */
ares_status_t ares_dns_name_in_tld(const char *name, const char *tld,
                                   ares_bool_t allow_bare, ares_bool_t *match);

/*! Undo the case randomization of the query name (DNS 0x20) in a name of the
 *  answer.  A server can compress a name with a pointer to any label of the
 *  question, so the last labels that the name has in common with the name that
 *  was sent are replaced by those of the name that was requested.  The labels
 *  are compared case-sensitively, in wire form.
 *
 *  \param[in]  name       Name to restore in presentation format, may contain
 *                         escapes.
 *  \param[in,out] sent_wire  Query name as it was sent, converted with
 *                            ares_dns_name_to_wire().  Can be used again for
 *                            the next name, its position is not changed.  Its
 *                            tag is cleared.
 *  \param[in,out] orig_wire  Query name as it was requested, likewise.  Must
 *                            only differ from sent_wire in its case.
 *  \param[out] restored   Set to the new name, which must be ares_free()'d by
 *                         the caller, or to NULL if the name is NULL, if it has
 *                         no label in common with sent_wire, or if it can't be
 *                         encoded.
 *  \return ARES_SUCCESS, ARES_ENOMEM on allocation failure, or ARES_EFORMERR if
 *          sent_wire, orig_wire or restored is NULL.
 */
ares_status_t ares_dns_name_restore_case(const char *name,
                                         ares_buf_t *sent_wire,
                                         ares_buf_t *orig_wire,
                                         char      **restored);

/*! Validate that a name is a hostname in the LDH (letters, digits, hyphen)
 *  syntax of RFC 952 as updated by RFC 1123 section 2.1: one or more labels
 *  separated by '.', each 1 to 63 ASCII letters, digits or hyphens, neither
 *  beginning nor ending with a hyphen, at most 253 characters in total.  The
 *  name is checked with the same conversion ares_dns_name_write() uses, with
 *  stricter rules: characters outside that set, such as '_', '*' or '/', and
 *  escape sequences are rejected.  A trailing '.' (an empty root label) is
 *  rejected too; a caller that accepts a fully-qualified name strips one
 *  trailing '.' first.  Case is not significant and is not checked.
 *
 *  \param[in]  name        Name to check.
 *  \param[out] num_labels  Optional.  Set to the number of labels when the
 *                          name is valid, 0 otherwise.
 *  \return ARES_SUCCESS if the name is a valid LDH hostname, ARES_EBADNAME if
 *          it is not (including NULL, "" and "."), or ARES_ENOMEM on
 *          allocation failure.
 */
ares_status_t ares_dns_name_validate_ldh_hostname(const char *name,
                                                  size_t     *num_labels);

/*! Wake any ares_queue_wait_empty() waiters if no application request is
 *  outstanding, see ares_request_num_app().  ares_queue_wait_empty() waits for
 *  the same condition.  This is only effective if built with threading
 *  support.
 *
 *  Must be holding a channel lock when calling this function.
 *
 *  \param[in]  channel Initialized ares channel object
 */
void ares_queue_notify_empty(ares_channel_t *channel);

/*! Is this server still installed on the channel?
 *
 *  Application callbacks may reconfigure the servers, which destroys any that
 *  the new configuration omits.  A raw ares_server_t captured before such a
 *  callback must be revalidated before it is used again.
 *
 *  \param[in] channel  Initialized ares channel.
 *  \param[in] server   Server pointer captured earlier.
 *  \return ARES_TRUE if still present.
 */
ares_bool_t ares_server_in_channel(const ares_channel_t *channel,
                                   const ares_server_t  *server);

/*! Free everything awaiting reclamation on the channel.
 *
 *  Called only from the deferred-callback flush, at the point where the
 *  outermost library call is unwinding and no frame can still hold a pointer
 *  to an unlinked server or connection.
 *
 *  \param[in] channel  Initialized ares channel.
 */
void ares_deferred_reclaim(ares_channel_t *channel);

/*! Free one connection's memory.  Only for the deferred-reclaim path and the
 *  immediate path in ares_close_connection(). */
void ares_conn_reap(ares_conn_t *conn);

/*! Free one server's memory.  Only for the deferred-reclaim path and the
 *  immediate path in ares_destroy_server(). */
void ares_server_reap(ares_server_t *server);

/*! Enter a region that may produce application notifications the library is
 *  not in a position to deliver yet -- request completions, socket-state and
 *  server-state changes.  Nesting is counted; queued notifications are
 *  delivered by the outermost leave.
 *
 *  The outermost region must be opened on behalf of the public entry point
 *  (ares_send_dnsrec(), ares_query_dnsrec(), ares_search(), ares_getaddrinfo(),
 *  ares_process_fds(), ares_set_servers_*(), ...), with the channel lock
 *  held, around everything it does.  Most public entry points do so
 *  themselves with ares_channel_lock_notify() and
 *  ares_channel_unlock_notify() rather than pairing this with
 *  ares_channel_lock() by hand.  The exceptions call this function once the
 *  lock is held: ares_process_fds(), ares_process() and the event thread
 *  open it in ares_process_fds_nolock(), ares_set_servers_*() in
 *  ares_servers_update(), and ares_destroy() itself.  Internal helpers such
 *  as ares_send_nolock() open nested regions of their own, but their callers
 *  often keep using lookup state afterwards -- a host or search query, a
 *  query id out-pointer -- that a callback reentering the library may end
 *  and free.  If such a helper were the outermost region, its leave would
 *  run the callbacks while that state is still in use.
 *
 *  Every application callback, including one a public entry point invokes
 *  for an argument or allocation failure, must run inside a region: that is
 *  how ares_destroy() recognizes being called from within a callback and
 *  ignores the call.  The socket functions (ares_set_socket_functions()) are
 *  the exception: they may also run outside any region, e.g. from
 *  ares_sconfig_linklocal() while ares_set_servers_csv() parses its input
 *  before taking the lock, so they must not call into the channel at all.
 *
 *  \param[in] channel  Initialized ares channel.
 */
void ares_deferred_cb_enter(ares_channel_t *channel);

/*! Leave such a region.  The outermost leave delivers the queues, at which
 *  point the library holds no connection a reentrant call could free and is
 *  not part-way through a state change.  It then closes idle connections if
 *  ares_channel_t.conn_cleanup_pending asks for it.  Callbacks run with the
 *  delivery itself counted as a region, so a library call made from one of
 *  them queues its own notifications for this same delivery rather than
 *  nesting another.
 *
 *  \param[in] channel  Initialized ares channel.
 */
void ares_deferred_cb_leave(ares_channel_t *channel);

/*! Take the channel lock and open a deferred-callback region, in that order.
 *  This is how a public entry point that may deliver an application callback
 *  or notification -- a query callback, including one invoked for an argument
 *  or allocation failure, or a socket-state or server-state change -- brackets
 *  everything it does, so that the region always exists, is always the
 *  outermost one and is always opened under the lock.  Pair it with
 *  ares_channel_unlock_notify() on every exit path (single-exit `goto done`).
 *
 *  Internals that already hold the lock use ares_deferred_cb_enter() and
 *  ares_deferred_cb_leave() directly, and entry points that can produce no
 *  notification keep using plain ares_channel_lock().
 *
 *  \param[in] channel  Initialized ares channel, must not be NULL.
 */
void ares_channel_lock_notify(ares_channel_t *channel);

/*! Leave the region opened by ares_channel_lock_notify() and then release the
 *  channel lock.  When this closes the outermost region, the queued
 *  notifications are delivered before the lock is released.
 *
 *  \param[in] channel  Initialized ares channel, must not be NULL.
 */
void ares_channel_unlock_notify(ares_channel_t *channel);

/*! Deliver every server-state notification the channel has queued.  Called
 *  only from the shared deferred-callback flush.
 *
 *  \param[in] channel  Initialized ares channel.
 */
void ares_server_state_dispatch(ares_channel_t *channel);

#define ARES_CONFIG_CHECK(x)                                              \
  (x && x->lookups && ares_slist_len(x->servers) > 0 && x->timeout > 0 && \
   x->tries > 0)

/*! Select a same-address DNS over TLS designation (RFC 9462 section 4).
 *  \param[in] rec Parsed response to an SVCB query
 *  \param[in] addr Original resolver IP address
 *  \param[out] usable Whether the resolver offers a compatible service
 *  \param[out] ttl Minimum TTL of the AliasMode record or the usable services
 *                  and of the CNAMEs leading there, or zero if there is neither
 *  \param[out] alias AliasMode target borrowed from rec, or NULL
 *  \return ARES_SUCCESS, ARES_EBADRESP for an invalid response, ARES_EFORMERR
 *          if addr is neither IPv4 nor IPv6 or ARES_ENOMEM on allocation
 *          failure.
 */
ares_status_t ares_ddr_select(const ares_dns_record_t *rec,
                              const struct ares_addr *addr, ares_bool_t *usable,
                              unsigned int *ttl, const char **alias);

/*! The raw bytes of an IPv4 or IPv6 address, in network byte order.
 *
 *  \param[in]  addr  Address
 *  \param[out] len   Set to 4 for IPv4 or 16 for IPv6, otherwise to 0
 *  \return Pointer into addr, or NULL if addr is NULL or of any other family
 */
const unsigned char *ares_addr_bytes(const struct ares_addr *addr, size_t *len);

/*! Compare two IP addresses.
 *  \param[in] addr1 First address
 *  \param[in] addr2 Second address
 *  \return True for equal IPs, two AF_UNSPEC addresses or two NULL pointers.
 */
ares_bool_t ares_addr_equal(const struct ares_addr *addr1,
                            const struct ares_addr *addr2);

/*! Return the number of leading bits two addresses of the same family have
 *  in common.
 *
 *  \param[in] a  First address
 *  \param[in] b  Second address, of the same family as a
 *  \return Common prefix length in bits (0 to 32 for IPv4, 0 to 128 for IPv6).
 *          0 if either address is NULL, the families differ, or the family is
 *          neither AF_INET nor AF_INET6.
 */
size_t ares_addr_common_prefix_len(const struct ares_addr *a,
                                   const struct ares_addr *b);

/*! Check whether an address is inside a subnet.
 *
 *  \param[in] addr     Address to test
 *  \param[in] subnet   Subnet base address, of the same family as addr
 *  \param[in] netmask  Prefix length of the subnet in bits
 *  \return ARES_TRUE if the first netmask bits of addr and subnet are equal
 */
ares_bool_t ares_subnet_match(const struct ares_addr *addr,
                              const struct ares_addr *subnet,
                              unsigned char           netmask);
ares_bool_t ares_addr_is_linklocal(const struct ares_addr *addr);

void ares_qcache_destroy(ares_qcache_t *cache);
ares_status_t ares_qcache_create(ares_rand_state *rand_state,
                                 unsigned int     max_ttl,
                                 ares_qcache_t  **cache_out);
void ares_qcache_flush(ares_qcache_t *cache);
/*! Derive the query cache key for a request.  Caller owns the result.
 *
 *  \param[in] dnsrec  Request to derive the key from.
 *  \return allocated key, or NULL on failure.
 */
char *ares_qcache_calc_key(const ares_dns_record_t *dnsrec);

/*! Insert a response into the query cache.
 *
 *  \param[in] channel  Initialized channel object.
 *  \param[in] now      Current timestamp.
 *  \param[in] query    Query the response answers.  Its cache key, derived
 *                      when the query was created, becomes the entry key; a
 *                      NULL key means caching is switched off.
 *  \param[in] dnsrec   Response to cache.  Copied internally; the caller
 *                      retains ownership.
 *  \return ARES_SUCCESS if cached, ARES_ENOTIMP if caching is off or the
 *          response is not cacheable, otherwise another status.
 */
ares_status_t ares_qcache_insert(ares_channel_t          *channel,
                                 const ares_timeval_t    *now,
                                 const ares_query_t      *query,
                                 const ares_dns_record_t *dnsrec);
/*! Fetch a cached answer for a request.
 *
 *  \param[in]  channel      Initialized channel object.
 *  \param[in]  now          Current timestamp.
 *  \param[in]  key          Cache key for the request, as produced by
 *                           ares_qcache_calc_key().  Owned by the caller.
 *  \param[out] dnsrec_resp  On ARES_SUCCESS, the cached answer, owned by the
 *                           caller and destroyed with
 *                           ares_dns_record_destroy().  Set to NULL on any
 *                           other status, except ARES_EFORMERR, which is
 *                           returned by the argument check before this is
 *                           touched.
 *  \return ARES_SUCCESS on a hit, ARES_ENOTFOUND on a miss, ARES_EFORMERR on
 *          invalid arguments.
 */
ares_status_t ares_qcache_fetch(ares_channel_t       *channel,
                                const ares_timeval_t *now, const char *key,
                                ares_dns_record_t **dnsrec_resp);

void ares_metrics_record(const ares_query_t *query, ares_server_t *server,
                         ares_status_t status, const ares_dns_record_t *dnsrec);
size_t ares_metrics_server_timeout(const ares_server_t  *server,
                                   const ares_timeval_t *now);

ares_status_t ares_cookie_apply(ares_dns_record_t *dnsrec, ares_conn_t *conn,
                                const ares_timeval_t *now);
/*! Give a server a new client DNS cookie and drop the server cookie paired
 *  with the old one, as the rotation timer does, keeping the cookie state.
 *  Does nothing for a server that has no client cookie.
 *
 *  \param[in] server  Server whose cookie to reset
 */
void ares_cookie_reset_client(ares_server_t *server);
/*! Whether a reply to this query is only accepted with a valid DNS Cookie:
 *  the request carried a Cookie and the server has shown it supports them.
 *  This is the rule ares_cookie_validate() applies to a parsed reply.
 *
 *  \param[in] query Query in flight
 *  \param[in] conn  Connection the query was sent on
 *  \return ARES_TRUE if a reply without a valid Cookie would be dropped */
ares_bool_t ares_cookie_expected(const ares_query_t *query,
                                 const ares_conn_t  *conn);
ares_status_t ares_cookie_validate(ares_query_t            *query,
                                   const ares_dns_record_t *dnsresp,
                                   ares_conn_t             *conn,
                                   const ares_timeval_t    *now);

ares_status_t ares_channel_threading_init(ares_channel_t *channel);
void ares_channel_threading_destroy(ares_channel_t *channel);
void ares_channel_lock(const ares_channel_t *channel);
void ares_channel_unlock(const ares_channel_t *channel);

struct ares_event_thread;
typedef struct ares_event_thread ares_event_thread_t;

void ares_event_thread_destroy(ares_channel_t *channel);
ares_status_t ares_event_thread_init(ares_channel_t *channel);

#ifdef _WIN32
#  define HOSTENT_ADDRTYPE_TYPE short
#  define HOSTENT_LENGTH_TYPE   short
#else
#  define HOSTENT_ADDRTYPE_TYPE int
#  define HOSTENT_LENGTH_TYPE   int
#endif

#endif /* __ARES_PRIVATE_H */
