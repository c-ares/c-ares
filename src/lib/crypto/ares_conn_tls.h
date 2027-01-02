/* MIT License
 *
 * Copyright (c) 2026 Brad House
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
#ifndef __ARES_CONN_TLS_H
#define __ARES_CONN_TLS_H

/*! \addtogroup ares_conn_tls Connection-layer TLS handling
 *
 * The glue between the generic connection layer (ares_conn.c,
 * ares_process.c, ares_close_sockets.c) and the TLS session of a
 * DNS-over-TLS connection.  Built with or without crypto support; without
 * it no TLS connection can be created.
 *
 * Convention: the functions taking a connection are only called for a
 * connection with ARES_CONN_FLAG_TLS set -- the caller checks the flag.  The
 * exceptions are ares_conn_tls_destroy(), which accepts any connection, and
 * ares_conn_tls_interpret_fd_event(), which takes a descriptor that may
 * belong to any connection (or none).
 *
 * @{
 */

/*! Resolve ARES_TLS_VERIFY_DEFAULT to the mode it stands for: strict when an
 *  authentication name is configured, opportunistic otherwise (RFC 8310
 *  section 5).  Used for server identity and by ares_tls_effective_verify(),
 *  so the session cache and enforcement agree.
 *
 *  \param[in] verify        Configured verification mode
 *  \param[in] have_hostname Whether an authentication name is configured
 *  \return The effective verification mode, never ARES_TLS_VERIFY_DEFAULT
 */
ares_tls_verify_t ares_tls_verify_resolve_default(ares_tls_verify_t verify,
                                                  ares_bool_t have_hostname);

/*! The authentication name of a DoT server configuration.
 *
 *  \param[in] cfg Server TLS configuration
 *  \return the name, or NULL when none is configured
 */
const char *ares_tls_auth_name(const ares_tls_config_t *cfg);

/*! Protection of the queries sent to a server.  A lower value is better. */
typedef enum {
  /*! DNS-over-TLS with an authenticated server: Strict Privacy (RFC 8310) */
  ARES_TLS_TIER_AUTHENTICATED = 0,
  /*! DNS-over-TLS without authentication: Opportunistic Privacy */
  ARES_TLS_TIER_UNAUTHENTICATED = 1,
  /*! No encryption */
  ARES_TLS_TIER_PLAINTEXT = 2
} ares_tls_tier_t;

/*! The protection a server configuration asks for.
 *
 *  \param[in] cfg Server TLS configuration
 *  \return the tier the server belongs to
 */
ares_tls_tier_t ares_tls_tier(const ares_tls_config_t *cfg);

/*! Whether two server TLS configurations are the same server identity: the
 *  same ip:port with a different authentication name (compared
 *  case-insensitively) or effective verification mode is a different
 *  server.  Two non-TLS configurations always match.
 *
 *  \param[in] a First configuration
 *  \param[in] b Second configuration
 *  \return ARES_TRUE if they match, ARES_FALSE otherwise
 */
ares_bool_t ares_tls_config_match(const ares_tls_config_t *a,
                                  const ares_tls_config_t *b);

/*! Create the TLS session of a new connection to a dns+tls:// server and
 *  mark the connection as TLS.
 *
 *  \param[in] conn Connection being opened, not yet connected
 *  \return ARES_SUCCESS, or an ares_status_t error (ARES_ENOMEM, ...)
 */
ares_status_t ares_conn_tls_create(ares_conn_t *conn);

/*! Best-effort close_notify for a connection being torn down, sent only if
 *  its session is established.  The backend makes the session of an
 *  abruptly-dropped connection non-resumable, which this avoids.
 *
 *  \param[in] conn TLS connection being closed
 */
void ares_conn_tls_close(ares_conn_t *conn);

/*! Release the TLS session of a connection, if it has one.
 *
 *  \param[in] conn Connection being freed (TLS or not)
 */
void ares_conn_tls_destroy(ares_conn_t *conn);

/*! Read from a TLS connection: drive the handshake as needed, then read
 *  decrypted application data.  Called by ares_conn_read() for connections
 *  with ARES_CONN_FLAG_TLS set.
 *
 *  \param[in]  conn       TLS connection to read from
 *  \param[out] data       Buffer to fill
 *  \param[in]  len        Size of \p data
 *  \param[out] read_bytes Number of bytes read
 *  \return ARES_CONN_ERR_SUCCESS on success, otherwise an error code
 *          (ARES_CONN_ERR_WOULDBLOCK if nothing is ready, including while the
 *          handshake is in progress)
 */
ares_conn_err_t ares_conn_tls_read(ares_conn_t *conn, void *data, size_t len,
                                   size_t *read_bytes);

/*! Write to a TLS connection: send what may go as TLS 1.3 early data, drive
 *  the handshake as needed, then write the rest.  Called by ares_conn_write()
 *  for connections with ARES_CONN_FLAG_TLS set.
 *
 *  \param[in]  conn     TLS connection to write to
 *  \param[in]  buf      Buffer holding the data at its current position,
 *                       which is not changed.  Non-const: choosing what may
 *                       be sent as early data uses the buffer tag
 *  \param[in]  len      Number of bytes at the current position to write
 *  \param[out] written  Number of bytes written, including early data the
 *                       server accepted
 *  \return ARES_CONN_ERR_SUCCESS on success, otherwise an error code
 */
ares_conn_err_t ares_conn_tls_write(ares_conn_t *conn, ares_buf_t *buf,
                                    size_t len, size_t *written);

/*! The events a TLS connection waits for after a read or a flush.  An event
 *  that the TLS layer can't use at the moment is left out, as waiting for it
 *  would busy-spin a level-triggered event loop.
 *
 *  \param[in] conn TLS connection that was read from or flushed
 *  \return ARES_CONN_STATE_READ, ARES_CONN_STATE_WRITE or both
 */
ares_conn_state_flags_t ares_conn_tls_wait_flags(const ares_conn_t *conn);

/*! Whether the handshake of a TLS connection has not completed or failed yet.
 *
 *  \param[in] conn TLS connection to check
 *  \return ARES_TRUE if it is still going on
 */
ares_bool_t ares_conn_tls_connecting(const ares_conn_t *conn);

/*! Whether the TLS backend holds buffered decrypted data or complete records
 *  that won't refire a socket read event, or a close or an error behind the
 *  data it returned, which the next read reports; the read loop must keep
 *  reading while this is true.
 *
 *  \param[in] conn TLS connection to check
 *  \return ARES_TRUE if data is pending, ARES_FALSE otherwise
 */
ares_bool_t ares_conn_tls_read_pending(const ares_conn_t *conn);

/*! Flush queries queued behind the handshake after a read event.  A read
 *  event can complete the TLS handshake, and nothing else would send what
 *  was queued behind it: the write event is not armed while the handshake
 *  waits to read (that would busy-spin).  If nothing is queued, only the
 *  events to wait for are updated.
 *  The flush runs the application's send function, which may tear the
 *  connection down: the caller checks ARES_CONN_FLAG_DEAD afterwards.
 *
 *  \param[in] conn TLS connection a read event was processed for
 *  \return ARES_SUCCESS, or the ares_conn_flush() error
 */
ares_status_t ares_conn_tls_flush_after_read(ares_conn_t *conn);

/*! Remap the events reported for a socket through the TLS want-state of the
 *  connection using it, as of now.  While an operation is blocked inside the
 *  TLS layer its want-flags redirect events (e.g. a logical write that needs
 *  a readable socket during a handshake).  A socket that is not a TLS
 *  connection gets its events back unchanged, without a descriptor lookup
 *  when the channel never created a TLS session.
 *
 *  \param[in] channel Initialized ares channel, lock held
 *  \param[in] event   Events reported for one file descriptor
 *  \return the ARES_FD_EVENT_* flags to process for the descriptor, possibly
 *          ARES_FD_EVENT_NONE
 */
unsigned int ares_conn_tls_interpret_fd_event(const ares_channel_t   *channel,
                                              const ares_fd_events_t *event);

/*! @} */

#endif /* __ARES_CONN_TLS_H */
