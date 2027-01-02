/* MIT License
 *
 * Copyright (c) 2024 Brad House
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
#ifndef __ARES_CONN_H
#define __ARES_CONN_H

#include "ares_socket.h"
#include "crypto/ares_crypto.h"

struct ares_conn;
typedef struct ares_conn ares_conn_t;

struct ares_server;
typedef struct ares_server ares_server_t;

typedef struct {
  /*! Original resolver, cleared if the discovery is invalidated. */
  ares_server_t *server;
  /*! Number of AliasMode redirects already followed. */
  unsigned int   aliases;
  /*! Earliest expiry of the aliases followed during this discovery. */
  ares_timeval_t alias_expires;
  /*! Clamped lifetime, nonzero only while confirming a designation. */
  unsigned int   ttl;
} ares_ddr_t;

typedef enum {
  /*! No flags */
  ARES_CONN_FLAG_NONE = 0,
  /*! TCP connection, not UDP */
  ARES_CONN_FLAG_TCP = 1 << 0,
  /*! TCP Fast Open is enabled and being used if supported by the OS */
  ARES_CONN_FLAG_TFO = 1 << 1,
  /*! TCP Fast Open has not yet sent its first packet. Gets unset on first
   *  write to a connection */
  ARES_CONN_FLAG_TFO_INITIAL = 1 << 2,
  /*! Connection has been retired: it must not be handed any NEW queries (e.g.
   *  it experienced a query timeout, suggesting packets are being dropped on
   *  it, or it received more datagrams than queries were sent on it).  Its
   *  in-flight queries continue to drain and it is cleaned up once idle.  This
   *  is a per-connection signal so that a transient failure does not evict
   *  otherwise-healthy connections to the same server. */
  ARES_CONN_FLAG_NONEW = 1 << 3,
  /*! Connection has been torn down: unlinked from every lookup structure, its
   *  descriptor closed or handed to a pending notification, and its queries
   *  requeued.  It survives only so that a caller further up the stack which
   *  captured it before the teardown can still read it; see
   *  ares_deferred_reclaim().  Teardown is idempotent -- a second
   *  ares_close_connection() on a dead connection does nothing. */
  ARES_CONN_FLAG_DEAD = 1 << 4,
  /*! Connection uses TLS */
  ARES_CONN_FLAG_TLS = 1 << 5,
  /*! The TLS sessions of the connection are not cached for resumption: the
   *  trusted CA certificates have been changed since it was opened */
  ARES_CONN_FLAG_NOSESSION = 1 << 6,
  /*! Verified discovery (RFC 9462 section 4.2), using the resolver's IP. */
  ARES_CONN_FLAG_DESIGNATED = 1 << 7,
  /*! The TLS handshake succeeded, even if subsequent I/O failed. */
  ARES_CONN_FLAG_TLS_READY = 1 << 8
} ares_conn_flags_t;

typedef enum {
  ARES_CONN_STATE_NONE      = 0,
  ARES_CONN_STATE_READ      = 1 << 0,
  ARES_CONN_STATE_WRITE     = 1 << 1,
  ARES_CONN_STATE_CONNECTED = 1 << 2, /* This doesn't get a callback */
  ARES_CONN_STATE_CBFLAGS   = ARES_CONN_STATE_READ | ARES_CONN_STATE_WRITE
} ares_conn_state_flags_t;

/*! Once this many retired UDP connections to a server are still open, no other
 *  one is retired for surplus datagrams (timeouts still retire connections).
 *  Bounds the sockets an attacker can make us hold open with forged datagrams.
 */
#define ARES_MAX_RETIRED_UDP_CONNS 2

struct ares_conn {
  ares_server_t          *server;
  ares_socket_t           fd;
  /*! Destination port in host byte order, fixed when the connection opens. */
  unsigned short          port;
  struct ares_addr        self_ip;
  ares_conn_flags_t       flags;
  ares_conn_state_flags_t state_flags;
  ares_tls_t             *tls;
  /*! Bytes at the head of out_buf sent as TLS 1.3 early data, kept queued
   *  until the handshake confirms the server accepted them */
  size_t                  tls_earlydata_sent;

  /*! Length of an early data write that returned WOULDBLOCK.  The retry must
   *  offer exactly this much, see ares_conn_tls_write(). */
  size_t                  tls_earlydata_blocked;

  /*! Outbound buffered data that is not yet sent.  Exists as one contiguous
   *  stream in TCP format (big endian 16bit length prefix followed by DNS
   *  wire-format message).  For TCP this can be sent as-is, UDP this must
   *  be sent per-packet (stripping the length prefix) */
  ares_buf_t             *out_buf;

  /*! Inbound buffered data that is not yet parsed.  Exists as one contiguous
   *  stream in TCP format (big endian 16bit length prefix followed by DNS
   *  wire-format message).  TCP may have partial data and this needs to be
   *  handled gracefully, but UDP will always have a full message */
  ares_buf_t             *in_buf;

  /* total number of queries run on this connection since it was established */
  size_t                  total_queries;

  /* total number of datagrams received on this connection, whether or not they
   * matched a query.  UDP only. */
  size_t                  total_udp_received;

  /* list of outstanding queries to this connection */
  ares_llist_t           *queries_to_conn;

  /*! Next connection awaiting reclamation.  Set only while this connection is
   *  on channel->pending_conns; see ares_deferred_reclaim(). */
  ares_conn_t            *next_pending;
};

/*! Various buckets for grouping history */
typedef enum {
  ARES_METRIC_1MINUTE = 0, /*!< Bucket for tracking over the last minute */
  ARES_METRIC_15MINUTES,   /*!< Bucket for tracking over the last 15 minutes */
  ARES_METRIC_1HOUR,       /*!< Bucket for tracking over the last hour */
  ARES_METRIC_1DAY,        /*!< Bucket for tracking over the last day */
  ARES_METRIC_INCEPTION,   /*!< Bucket for tracking since inception */
  ARES_METRIC_COUNT        /*!< Count of buckets, not a real bucket */
} ares_server_bucket_t;

/*! Data metrics collected for each bucket */
typedef struct {
  time_t        ts;             /*!< Timestamp divided by bucket divisor */
  unsigned int  latency_min_ms; /*!< Minimum latency for queries */
  unsigned int  latency_max_ms; /*!< Maximum latency for queries */
  ares_uint64_t total_ms;       /*!< Cumulative query time for bucket */
  ares_uint64_t total_count;    /*!< Number of queries for bucket */

  time_t        prev_ts;        /*!< Previous period bucket timestamp */
  ares_uint64_t
    prev_total_ms; /*!< Previous period bucket cumulative query time */
  ares_uint64_t prev_total_count; /*!< Previous period bucket query count */
} ares_server_metrics_t;

typedef enum {
  ARES_COOKIE_INITIAL     = 0,
  ARES_COOKIE_GENERATED   = 1,
  ARES_COOKIE_SUPPORTED   = 2,
  ARES_COOKIE_UNSUPPORTED = 3
} ares_cookie_state_t;

/*! Structure holding tracking data for RFC 7873/9018 DNS cookies.
 *  Implementation plan for this feature is here:
 *  https://github.com/c-ares/c-ares/issues/620
 */
typedef struct {
  /*! starts at INITIAL, transitions as needed. */
  ares_cookie_state_t state;
  /*! Cookie as sent: the 8-byte randomly generated client cookie followed by
   *  the server cookie last received, if any (RFC 7873 section 4) */
  unsigned char       value[40];
  /*! 0 before a client cookie exists, otherwise 8 plus the server cookie
   *  length */
  size_t              value_len;
  /*! timestamp client cookie was generated, used for rotation purposes */
  ares_timeval_t      client_ts;
  /*! IP address last used for client to connect to server.  If this changes
   *  The client cookie gets invalidated */
  struct ares_addr    client_ip;
  /*! Timestamp of last attempt to use cookies, but it was determined that the
   *  server didn't support them */
  ares_timeval_t      unsupported_ts;
} ares_cookie_t;

struct ares_server {
  /* Configuration */
  size_t                idx;      /* index for server in system configuration */
  struct ares_addr      addr;
  unsigned short        udp_port; /* host byte order */
  unsigned short        tcp_port; /* host byte order */
  char                  ll_iface[64];    /* IPv6 Link Local Interface */
  unsigned int          ll_scope;        /* IPv6 Link Local Scope */

  ares_tls_config_t     tls; /* DNS-over-TLS (RFC 7858) configuration */

  ares_bool_t           trust_ad; /* The AD bit in responses can be relied on,
                                   * see ARES_FLAG_CLEAR_UNTRUSTED_AD */

  size_t                consec_failures; /* Consecutive query failure count
                                          * can be hard errors or timeouts
                                          */
  ares_bool_t           probe_pending;   /* Whether a probe is pending for this
                                          * server due to prior failures */
  ares_llist_t         *connections;
  ares_conn_t          *tcp_conn;

  /*! Outstanding discovery, owned by its query callback. */
  ares_ddr_t           *ddr_pending;
  /*! First lookup deadline during discovery, next refresh time thereafter. */
  ares_timeval_t        ddr_expires;
  /*! Previous transient failure delay, zero after a definite answer. */
  unsigned int          ddr_backoff_sec;
  /*! Connection to the designated endpoint, including during confirmation. */
  ares_conn_t          *ddr_conn;
  /*! Verified designation, retained across idle connection closures. */
  ares_bool_t           ddr_active;

  /* The next time when we will retry this server if it has hit failures */
  ares_timeval_t        next_retry_time;

  /*! Buckets for collecting metrics about the server */
  ares_server_metrics_t metrics[ARES_METRIC_COUNT];

  /*! RFC 7873/9018 DNS Cookies */
  ares_cookie_t         cookie;

  /* Link back to owning channel */
  ares_channel_t       *channel;

  /*! Next server awaiting reclamation.  Set only while this server is on
   *  channel->pending_servers; see ares_deferred_reclaim(). */
  ares_server_t        *next_pending;
};

void ares_close_connection(ares_conn_t *conn, ares_status_t requeue_status);
void ares_close_sockets(ares_server_t *server);
void ares_check_cleanup_conns(const ares_channel_t *channel);

void ares_destroy_servers_state(ares_channel_t *channel);

/*! Open a connection to a server.
 *  \param[out] conn_out  New connection, or NULL on failure
 *  \param[in] channel  Owning channel
 *  \param[in] server  Configured server
 *  \param[in] is_tcp  Use TCP for a configured server
 *  \param[in] designated_port  Designated DoT port in host byte order,
 *                              or zero to use the configured transport
 *  \return ARES_SUCCESS or an error opening the connection
 */
ares_status_t ares_open_connection(ares_conn_t   **conn_out,
                                   ares_channel_t *channel,
                                   ares_server_t *server, ares_bool_t is_tcp,
                                   unsigned short designated_port);

/*! Write data to a connection, through the TLS layer when the connection
 *  uses TLS.
 *
 *  \param[in]  conn     Connection to write to
 *  \param[in]  buf      Buffer holding the data at its current position,
 *                       which is not changed.  Non-const: choosing what may
 *                       be sent as TLS early data uses the buffer tag
 *  \param[in]  len      Number of bytes at the current position to write
 *  \param[out] written  Number of bytes written
 *  \return ARES_CONN_ERR_SUCCESS on success, otherwise an error code
 */
ares_conn_err_t ares_conn_write(ares_conn_t *conn, ares_buf_t *buf, size_t len,
                                size_t *written);
ares_status_t ares_conn_flush(ares_conn_t *conn);
ares_conn_err_t ares_conn_read(ares_conn_t *conn, void *data, size_t len,
                               size_t *read_bytes);

/*! Read from a connection's socket, bypassing any TLS layering (for the
 *  TLS backends' I/O).
 *
 *  \param[in]  conn       Connection to read from
 *  \param[out] data       Buffer to fill
 *  \param[in]  len        Size of \p data
 *  \param[out] read_bytes Number of bytes read
 *  \return ARES_CONN_ERR_SUCCESS on success, otherwise an error code
 *          (ARES_CONN_ERR_WOULDBLOCK if nothing is ready)
 */
ares_conn_err_t ares_conn_read_raw(ares_conn_t *conn, void *data, size_t len,
                                   size_t *read_bytes);

/*! Write to a connection's socket, bypassing any TLS layering (for the TLS
 *  backends' I/O).
 *
 *  \param[in]  conn    Connection to write to
 *  \param[in]  data    Data to write
 *  \param[in]  len     Length of \p data
 *  \param[out] written Number of bytes written
 *  \return ARES_CONN_ERR_SUCCESS on success, otherwise an error code
 *          (ARES_CONN_ERR_WOULDBLOCK if the socket buffer is full)
 */
ares_conn_err_t ares_conn_write_raw(ares_conn_t *conn, const void *data,
                                    size_t len, size_t *written);

ares_conn_t *ares_conn_from_fd(const ares_channel_t *channel, ares_socket_t fd);

/*! Queue the "stop watching this descriptor" notification for a connection
 *  being torn down, handing the descriptor to that queued message.
 *
 *  The application must be told to stop watching a descriptor while it is
 *  still open -- close first and the number can be handed to something else,
 *  including by application code running from a deferred query callback,
 *  before the notification naming it is delivered.
 *
 *  \param[in] conn  Connection being closed.
 *  \return ARES_TRUE if the queued notification took the descriptor, in which
 *          case the caller must not close it; ARES_FALSE if no notification is
 *          due, and the caller closes the descriptor itself.
 */
ares_bool_t ares_conn_sock_state_cb_close(ares_conn_t *conn);

void ares_conn_sock_state_cb_update(ares_conn_t            *conn,
                                    ares_conn_state_flags_t flags);
ares_conn_err_t ares_socket_recv(ares_channel_t *channel, ares_socket_t s,
                                 ares_bool_t is_tcp, void *data,
                                 size_t data_len, size_t *read_bytes);
ares_conn_err_t ares_socket_recvfrom(ares_channel_t *channel, ares_socket_t s,
                                     ares_bool_t is_tcp, void *data,
                                     size_t data_len, int flags,
                                     struct sockaddr *from,
                                     ares_socklen_t  *from_len,
                                     size_t          *read_bytes);

void ares_destroy_server(ares_server_t *server);

#endif
