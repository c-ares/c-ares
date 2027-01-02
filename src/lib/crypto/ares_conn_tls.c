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

/* The connection layer's TLS handling: ares_conn.c hands TLS connections to
 * these.  Built with or without crypto support; without it the ares_tlsimp_*()
 * stubs are used, though no TLS connection can then be created.  See
 * ares_conn_tls.h for who checks ARES_CONN_FLAG_TLS. */
#include "ares_private.h"

ares_tls_verify_t ares_tls_verify_resolve_default(ares_tls_verify_t verify,
                                                  ares_bool_t have_hostname)
{
  if (verify == ARES_TLS_VERIFY_DEFAULT) {
    return have_hostname ? ARES_TLS_VERIFY_STRICT
                         : ARES_TLS_VERIFY_OPPORTUNISTIC;
  }
  return verify;
}

const char *ares_tls_auth_name(const ares_tls_config_t *cfg)
{
  return cfg->hostname[0] != 0 ? cfg->hostname : NULL;
}

ares_tls_tier_t ares_tls_tier(const ares_tls_config_t *cfg)
{
  if (!cfg->use_tls) {
    return ARES_TLS_TIER_PLAINTEXT;
  }
  if (ares_tls_verify_resolve_default(cfg->verify,
                                      ares_tls_auth_name(cfg) != NULL) ==
      ARES_TLS_VERIFY_STRICT) {
    return ARES_TLS_TIER_AUTHENTICATED;
  }
  return ARES_TLS_TIER_UNAUTHENTICATED;
}

ares_bool_t ares_tls_config_match(const ares_tls_config_t *a,
                                  const ares_tls_config_t *b)
{
  if (a->use_tls != b->use_tls) {
    return ARES_FALSE;
  }
  if (!a->use_tls) {
    return ARES_TRUE;
  }
  if (ares_tls_verify_resolve_default(a->verify,
                                      ares_tls_auth_name(a) != NULL) !=
      ares_tls_verify_resolve_default(b->verify,
                                      ares_tls_auth_name(b) != NULL)) {
    return ARES_FALSE;
  }
  return ares_strcaseeq(a->hostname, b->hostname);
}

ares_status_t ares_conn_tls_create(ares_conn_t *conn)
{
  conn->flags |= ARES_CONN_FLAG_TLS;
  return ares_tls_create(&conn->tls, conn->server->channel->crypto_ctx, conn);
}

void ares_conn_tls_close(ares_conn_t *conn)
{
  /* The backends only shut down an established session */
  if (ares_tlsimp_get_state(conn->tls) == ARES_TLS_STATE_ESTABLISHED) {
    (void)ares_tlsimp_shutdown(conn->tls);
  }
}

void ares_conn_tls_destroy(ares_conn_t *conn)
{
  ares_tlsimp_destroy(conn->tls);
  conn->tls = NULL;
}

/*! Drive the TLS handshake as needed; ARES_CONN_ERR_SUCCESS means the
 *  session is established and application I/O may proceed */
static ares_conn_err_t ares_conn_tls_advance_handshake(ares_conn_t *conn)
{
  ares_conn_err_t err;

  switch (ares_tlsimp_get_state(conn->tls)) {
    case ARES_TLS_STATE_INIT:
    case ARES_TLS_STATE_EARLYDATA:
    case ARES_TLS_STATE_CONNECT:
      err = ares_tlsimp_connect(conn->tls);
      if (err == ARES_CONN_ERR_SUCCESS &&
          (conn->flags & ARES_CONN_FLAG_DESIGNATED)) {
        conn->flags |= ARES_CONN_FLAG_TLS_READY;
      }
      return err;
    case ARES_TLS_STATE_ESTABLISHED:
      return ARES_CONN_ERR_SUCCESS;
    case ARES_TLS_STATE_SHUTDOWN:
    case ARES_TLS_STATE_DISCONNECTED:
      return ARES_CONN_ERR_CONNCLOSED;
    case ARES_TLS_STATE_ERROR:
    default:
      return ARES_CONN_ERR_CONNRESET;
  }
}

ares_bool_t ares_conn_tls_read_pending(const ares_conn_t *conn)
{
  /* A TLS connection always has its session: ares_open_connection() fails
   * if it can't be created */
  return ares_tlsimp_get_read_pending(conn->tls);
}

ares_conn_err_t ares_conn_tls_read(ares_conn_t *conn, void *data, size_t len,
                                   size_t *read_bytes)
{
  ares_conn_err_t err;

  err = ares_conn_tls_advance_handshake(conn);
  if (err != ARES_CONN_ERR_SUCCESS) {
    return err;
  }

  *read_bytes = len;
  err         = ares_tlsimp_read(conn->tls, data, read_bytes);
  if (err != ARES_CONN_ERR_SUCCESS) {
    *read_bytes = 0;
    return err;
  }
  conn->state_flags |= ARES_CONN_STATE_CONNECTED;
  return err;
}

/* Length of the leading run of whole TCP-framed DNS messages at the current
 * position of buf that may be sent as TLS 1.3 early data, at most max bytes.
 *
 * Early data can be replayed, so it may only carry requests that are safe to
 * replay (RFC 8446 section 8): the run stops at the first message that is not
 * a standard QUERY (e.g. an RFC 2136 UPDATE or a NOTIFY), and before a message
 * that would not fit, so none is split between early data and the normal
 * flight.  Each message is a 2-byte length (RFC 7766 section 8), a 2-byte ID,
 * then the 16-bit flags word holding the opcode (RFC 1035 section 4.1.1).
 *
 * Measured from the current position, which early data does not advance until
 * accepted, so a partial flight resumes at an offset within this run.  Uses
 * the buffer tag: TLS connections are TCP-only, so this never overlaps the UDP
 * flush path's use of it. */
static size_t ares_conn_earlydata_len(ares_buf_t *buf, size_t max)
{
  size_t total = 0;

  ares_buf_tag(buf);
  while (1) {
    unsigned short len;
    unsigned short id;
    unsigned short flags;

    if (ares_buf_fetch_be16(buf, &len) != ARES_SUCCESS || len < 4) {
      break;
    }
    if (ares_buf_fetch_be16(buf, &id) != ARES_SUCCESS ||
        ares_buf_fetch_be16(buf, &flags) != ARES_SUCCESS) {
      break;
    }
    if (ares_dns_flags_get_opcode(flags) != ARES_OPCODE_QUERY) {
      break;
    }
    if (total + 2 + (size_t)len > max) {
      break;
    }
    /* The rest of the message (a message not yet completely queued is not
     * included) */
    if (ares_buf_consume(buf, (size_t)len - 4) != ARES_SUCCESS) {
      break;
    }
    total += 2 + (size_t)len;
  }
  ares_buf_tag_rollback(buf);

  return total;
}

/* Pointer to the queued data offset bytes past the current position of buf,
 * or NULL if there is none.  Uses the buffer tag the same way, and rolls it
 * back before returning, so the position is unchanged.  The pointer stays
 * valid until buf is next modified. */
static const unsigned char *ares_conn_tls_peek_at(ares_buf_t *buf,
                                                  size_t      offset)
{
  const unsigned char *ptr   = NULL;
  size_t               avail = 0;

  ares_buf_tag(buf);
  if (ares_buf_consume(buf, offset) == ARES_SUCCESS) {
    ptr = ares_buf_peek(buf, &avail);
  }
  ares_buf_tag_rollback(buf);

  return ptr;
}

ares_conn_err_t ares_conn_tls_write(ares_conn_t *conn, ares_buf_t *buf,
                                    size_t len, size_t *written)
{
  ares_conn_err_t  err;
  ares_tls_state_t state;
  size_t           accepted = 0;
  size_t           w;

  /* len never exceeds what ares_conn_flush() found queued */
  *written = 0;

  /* TLS 1.3 early data (0-RTT), when a resumed session allows it.  Bytes sent
   * this way are not reported written until the handshake confirms they were
   * accepted, so a rejected flight is replayed from out_buf. */
  state = ares_tlsimp_get_state(conn->tls);
  if (state == ARES_TLS_STATE_INIT || state == ARES_TLS_STATE_EARLYDATA) {
    size_t budget = ares_tlsimp_get_earlydata_size(conn->tls);
    size_t ed_len = ares_conn_earlydata_len(buf, budget < len ? budget : len);

    if (ed_len > conn->tls_earlydata_sent) {
      size_t ew = ed_len - conn->tls_earlydata_sent;

      /* When only the flush of a write blocked, OpenSSL has already taken its
       * data: the retry just finishes the flush, but reports the length it is
       * given as written.  A query queued in the meantime would be taken as
       * sent and lost, so offer the same length again.  The rest is sent once
       * the handshake completes. */
      if (conn->tls_earlydata_blocked > 0) {
        ew = conn->tls_earlydata_blocked;
      }
      conn->tls_earlydata_blocked = ew;

      err = ares_tlsimp_earlydata_write(
        conn->tls, ares_conn_tls_peek_at(buf, conn->tls_earlydata_sent), &ew);
      if (err != ARES_CONN_ERR_SUCCESS) {
        return err;
      }
      conn->tls_earlydata_blocked  = 0;
      conn->tls_earlydata_sent    += ew;
    }
  }

  err = ares_conn_tls_advance_handshake(conn);
  if (err != ARES_CONN_ERR_SUCCESS) {
    return err;
  }

  /* Early data the server accepted is delivered; rejected data is re-sent */
  if (conn->tls_earlydata_sent > 0) {
    if (ares_tlsimp_earlydata_accepted(conn->tls)) {
      accepted = conn->tls_earlydata_sent;
    }
    conn->tls_earlydata_sent = 0;
  }

  if (accepted >= len) {
    *written = accepted;
    return ARES_CONN_ERR_SUCCESS;
  }

  w   = len - accepted;
  err = ares_tlsimp_write(conn->tls, ares_conn_tls_peek_at(buf, accepted), &w);
  if (err != ARES_CONN_ERR_SUCCESS) {
    /* Report a delivered early-data prefix if only the remainder blocked */
    if (accepted > 0 && err == ARES_CONN_ERR_WOULDBLOCK) {
      *written = accepted;
      return ARES_CONN_ERR_SUCCESS;
    }
    *written = 0;
    return err;
  }

  *written = accepted + w;
  return ARES_CONN_ERR_SUCCESS;
}

/*! Whether the write event is needed.  Decided from the TLS layer's state
 *  rather than from queued data alone, which would busy-spin a level-triggered
 *  event loop while TLS waits to read. */
static ares_bool_t ares_conn_tls_want_write(const ares_conn_t *conn)
{
  ares_tls_stateflag_t sf = ares_tlsimp_get_stateflag(conn->tls);

  /* Queued data alone is the wrong signal for TLS: arming WRITE while a write
   * waits for a readable socket (handshake, post-handshake messages)
   * busy-spins a level-triggered loop on the writable fd.  Arm it when
   * TLS wants to write, or once established for a partial write that set
   * no want-flag.  A read that waits for more data doesn't hold that up.
   * process_read() flushes after a handshake completes. */
  if (sf & (ARES_TLS_SF_READ_WANTWRITE | ARES_TLS_SF_WRITE_WANTWRITE)) {
    return ARES_TRUE;
  }
  if (ares_tlsimp_get_state(conn->tls) == ARES_TLS_STATE_ESTABLISHED &&
      ares_buf_len(conn->out_buf) > 0 && !(sf & ARES_TLS_SF_WRITE_WANTREAD)) {
    return ARES_TRUE;
  }
  return ARES_FALSE;
}

ares_conn_state_flags_t ares_conn_tls_wait_flags(const ares_conn_t *conn)
{
  ares_tls_stateflag_t sf = ares_tlsimp_get_stateflag(conn->tls);

  /* While a read is blocked until the socket is writable (the reply to a
   * KeyUpdate, or a handshake flight, didn't fit in the send buffer), a read
   * event is of no use and is dropped by ares_conn_tls_interpret_event().
   * Waiting for it too would busy-spin a level-triggered loop for as long as
   * there is unread data in the socket. */
  if (sf & ARES_TLS_SF_READ_WANTWRITE &&
      !(sf & (ARES_TLS_SF_READ_WANTREAD | ARES_TLS_SF_WRITE_WANTREAD))) {
    return ARES_CONN_STATE_WRITE;
  }

  if (ares_conn_tls_want_write(conn)) {
    return ARES_CONN_STATE_READ | ARES_CONN_STATE_WRITE;
  }
  return ARES_CONN_STATE_READ;
}

ares_status_t ares_conn_tls_flush_after_read(ares_conn_t *conn)
{
  if (ares_buf_len(conn->out_buf) == 0) {
    /* The read may have changed what the TLS layer waits for */
    ares_conn_sock_state_cb_update(conn, ares_conn_tls_wait_flags(conn));
    return ARES_SUCCESS;
  }
  return ares_conn_flush(conn);
}

/* Remap the events of a TLS connection's socket through its want-flags */
static unsigned int ares_conn_tls_interpret_event(const ares_conn_t *conn,
                                                  unsigned int       events)
{
  ares_tls_stateflag_t sf;
  unsigned int         out = ARES_FD_EVENT_NONE;

  /* Want-flags redirect events while an operation is blocked inside TLS (e.g.
   * a write needing a readable socket during a handshake).  An empty
   * want-group passes the event through with its natural meaning. */
  sf = ares_tlsimp_get_stateflag(conn->tls);
  if (events & ARES_FD_EVENT_READ) {
    if (sf & ARES_TLS_SF_READ_WANTREAD || !(sf & ARES_TLS_SF_READ)) {
      out |= ARES_FD_EVENT_READ;
    }
    if (sf & ARES_TLS_SF_WRITE_WANTREAD) {
      out |= ARES_FD_EVENT_WRITE;
    }
  }
  if (events & ARES_FD_EVENT_WRITE) {
    if (sf & ARES_TLS_SF_READ_WANTWRITE) {
      out |= ARES_FD_EVENT_READ;
    }
    if (sf & ARES_TLS_SF_WRITE_WANTWRITE || !(sf & ARES_TLS_SF_WRITE)) {
      out |= ARES_FD_EVENT_WRITE;
    }
  }

  /* Before the socket is connected any event is the connect notification
   * (with TFO, after the SYN carried the ClientHello), including a read event
   * alone, which is how an event loop may report that the connect failed.  The
   * remapping above can swallow it when the handshake already waits for the
   * other one, leaving the event armed and the loop busy-spinning.  Treat it
   * as a write event: only a write finds out whether the connect failed, as
   * the handshake has to send something before it reads. */
  if (!(conn->state_flags & ARES_CONN_STATE_CONNECTED)) {
    out |= ARES_FD_EVENT_WRITE;
  }

  return out;
}

unsigned int ares_conn_tls_interpret_fd_event(const ares_channel_t   *channel,
                                              const ares_fd_events_t *event)
{
  const ares_conn_t *conn;

  /* No descriptor lookup per event for a channel that never had a TLS
   * session */
  if (event->events == ARES_FD_EVENT_NONE ||
      !ares_crypto_ctx_in_use(channel->crypto_ctx)) {
    return event->events;
  }

  /* Events pass through as-is for a socket that isn't a TLS connection
   * (including an unknown one or ARES_SOCKET_BAD) */
  conn = ares_conn_from_fd(channel, event->fd);
  if (conn == NULL || !(conn->flags & ARES_CONN_FLAG_TLS)) {
    return event->events;
  }
  return ares_conn_tls_interpret_event(conn, event->events);
}
