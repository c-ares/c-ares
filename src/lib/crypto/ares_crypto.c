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

#include "ares_private.h"

#ifdef CARES_USE_CRYPTO
/*! Session cache entry */
typedef struct {
  void          *sess;   /*!< Backend session object */
  ares_timeval_t expire; /*!< When the session may no longer be resumed */
} ares_tls_session_entry_t;
#endif

struct ares_crypto_ctx {
  /*! Implementation-specific ctx for system initialization */
  ares_cryptoimp_ctx_t *imp_ctx;

  /*! Forward lookups for sessions (ares_tls_session_entry_t) */
  ares_htable_strvp_t  *sess_fwd;

  /*! Reverse lookups for sessions (for removal) */
  ares_htable_vpstr_t  *sess_rev;

  /*! The environment may not select trust anchors (ARES_FLAG_NOENV) */
  ares_bool_t           ignore_env;

  /*! Copy of the certificates set by ares_tls_set_cadata(), or NULL */
  unsigned char        *ca_pem;
  size_t                ca_pem_len;
  unsigned int          ca_flags; /*!< ares_tls_cadata_flags_t */
};

ares_status_t ares_crypto_ctx_init(ares_crypto_ctx_t **ctx)
{
  /* The backend (with its potentially expensive trust anchor enumeration) and
   * the session cache are only created on first TLS use */
  *ctx = ares_malloc_zero(sizeof(**ctx));
  if (*ctx == NULL) {
    return ARES_ENOMEM;
  }
  return ARES_SUCCESS;
}

void ares_crypto_ctx_set_ignore_env(ares_crypto_ctx_t *ctx)
{
  ctx->ignore_env = ARES_TRUE;
}

ares_bool_t ares_crypto_ctx_get_ignore_env(const ares_crypto_ctx_t *ctx)
{
  return ctx->ignore_env;
}

static ares_status_t ares_crypto_ctx_ensure_backend(ares_crypto_ctx_t *ctx)
{
  if (ctx->imp_ctx != NULL) {
    return ARES_SUCCESS;
  }
  return ares_cryptoimp_ctx_init(&ctx->imp_ctx, ctx);
}

void ares_crypto_ctx_destroy(ares_crypto_ctx_t *ctx)
{
  if (ctx == NULL) {
    return;
  }

  /* Cached sessions reference objects owned by the backend's library context,
   * so they must be released first.  SSL_CTX_free() then finds nothing to
   * remove: its internal session store is disabled. */
  ares_htable_vpstr_destroy(ctx->sess_rev);
  ares_htable_strvp_destroy(ctx->sess_fwd);
  ares_cryptoimp_ctx_destroy(ctx->imp_ctx);
  ares_free(ctx->ca_pem);
  ares_free(ctx);
}

ares_bool_t ares_crypto_ctx_in_use(const ares_crypto_ctx_t *ctx)
{
  return ctx->imp_ctx != NULL ? ARES_TRUE : ARES_FALSE;
}

void ares_crypto_thread_cleanup(ares_crypto_ctx_t *ctx)
{
  if (ctx->imp_ctx == NULL) {
    return;
  }
  ares_cryptoimp_thread_cleanup(ctx->imp_ctx);
}

/* Without crypto support no dns+tls:// server can be configured, so only the
 * context lifecycle and ares_tls_create() are needed, for linking */
#ifdef CARES_USE_CRYPTO

ares_status_t ares_tls_alpn_append(ares_buf_t *out, const char *proto)
{
  size_t        len = ares_strlen(proto);
  ares_status_t status;

  /* RFC 7301 section 3.1: opaque ProtocolName<1..2^8-1> */
  if (len == 0 || len > 255) {
    return ARES_EBADSTR;
  }

  status = ares_buf_append_byte(out, (unsigned char)(len & 0xFF));
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  return ares_buf_append(out, (const unsigned char *)proto, len);
}

ares_bool_t ares_tls_alpn_valid(const unsigned char *protocol, size_t len)
{
  return len == 0 || (len == sizeof(ARES_TLS_ALPN_DOT) - 1 &&
                      ares_memeq(protocol,
                                 (const unsigned char *)ARES_TLS_ALPN_DOT, len))
           ? ARES_TRUE
           : ARES_FALSE;
}

const char *ares_tls_conn_auth_name(const ares_conn_t *conn)
{
  /* RFC 9462 sections 4.2 and 6.3: authenticate the original IP, no SNI. */
  return conn->flags & ARES_CONN_FLAG_DESIGNATED
           ? NULL
           : ares_tls_auth_name(&conn->server->tls);
}

ares_tls_verify_t ares_tls_effective_verify(const ares_conn_t *conn)
{
  const ares_tls_config_t *cfg = &conn->server->tls;

  if (conn->flags & ARES_CONN_FLAG_DESIGNATED) {
    return ARES_TLS_VERIFY_STRICT;
  }
  return ares_tls_verify_resolve_default(cfg->verify,
                                         ares_tls_auth_name(cfg) != NULL);
}

/* Format: verify;hostname@[ip]:port, plus ;protocol when offering ALPN.  The
 * authentication name (blank when none) keeps different names on one ip:port
 * apart, and the effective verify mode keeps an unverified session from being
 * resumed by a strict connection.  A session keeps its ALPN protocol, so a
 * connection that doesn't offer it can't send early data (RFC 8446 section
 * 4.2.10). */
char *ares_tls_session_key(const ares_conn_t *conn)
{
  ares_buf_t *buf                    = ares_buf_create();
  char        addr[INET6_ADDRSTRLEN] = "";

  if (buf == NULL) {
    return NULL; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* Can't fail: the address is a valid AF_INET or AF_INET6 address */
  ares_inet_ntop(conn->server->addr.family, &conn->server->addr.addr, addr,
                 sizeof(addr));

  if (ares_buf_append_num_dec(buf, (size_t)ares_tls_effective_verify(conn),
                              0) != ARES_SUCCESS ||
      ares_buf_append_byte(buf, ';') != ARES_SUCCESS ||
      ares_buf_append_str(buf, ares_tls_conn_auth_name(conn)) != ARES_SUCCESS ||
      ares_buf_append_str(buf, "@[") != ARES_SUCCESS ||
      ares_buf_append_str(buf, addr) != ARES_SUCCESS ||
      ares_buf_append_str(buf, "]:") != ARES_SUCCESS ||
      ares_buf_append_num_dec(buf, conn->port, 0) != ARES_SUCCESS ||
      ((conn->flags & ARES_CONN_FLAG_DESIGNATED) &&
       ares_buf_append_str(buf, ";" ARES_TLS_ALPN_DOT) != ARES_SUCCESS)) {
    /* Never return a partial key: it could alias another server's sessions */
    ares_buf_destroy(buf); /* LCOV_EXCL_LINE: OutOfMemory */
    return NULL;           /* LCOV_EXCL_LINE: OutOfMemory */
  }
  return ares_buf_finish_str(buf, NULL);
}

static void ares_tls_session_entry_free(void *arg)
{
  ares_tls_session_entry_t *entry = arg;

  ares_tlsimp_session_free(entry->sess);
  ares_free(entry);
}

ares_status_t ares_tls_session_insert(ares_crypto_ctx_t *crypto_ctx,
                                      ares_conn_t *conn, void *sess,
                                      const ares_timeval_t *expire)
{
  char                     *key          = ares_tls_session_key(conn);
  ares_status_t             status       = ARES_SUCCESS;
  ares_bool_t               fwd_inserted = ARES_FALSE;
  ares_tls_session_entry_t *entry        = NULL;
  ares_tls_session_entry_t *old_entry;

  if (key == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* Verified with certificates that are no longer trusted */
  if (conn->flags & ARES_CONN_FLAG_NOSESSION) {
    ares_free(key);
    return ARES_EREFUSED;
  }

  /* Created on first insert; only the OpenSSL backend inserts */
  if (crypto_ctx->sess_fwd == NULL) {
    crypto_ctx->sess_fwd =
      ares_htable_strvp_create(ares_tls_session_entry_free);
    if (crypto_ctx->sess_fwd == NULL) {
      ares_free(key);     /* LCOV_EXCL_LINE: OutOfMemory */
      return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }
  if (crypto_ctx->sess_rev == NULL) {
    crypto_ctx->sess_rev = ares_htable_vpstr_create();
    if (crypto_ctx->sess_rev == NULL) {
      ares_free(key);     /* LCOV_EXCL_LINE: OutOfMemory */
      return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  entry = ares_malloc_zero(sizeof(*entry));
  if (entry == NULL) {
    ares_free(key);     /* LCOV_EXCL_LINE: OutOfMemory */
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }
  entry->sess   = sess;
  entry->expire = *expire;

  /* The forward insert below releases a session it replaces, so drop that
   * session's reverse entry too */
  old_entry = ares_htable_strvp_get_direct(crypto_ctx->sess_fwd, key);
  if (old_entry != NULL) {
    ares_htable_vpstr_remove(crypto_ctx->sess_rev, old_entry->sess);
  }

  if (!ares_htable_strvp_insert(crypto_ctx->sess_fwd, key, entry)) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }
  fwd_inserted = ARES_TRUE;

  if (!ares_htable_vpstr_insert(crypto_ctx->sess_rev, sess, key)) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }

done:
  /* LCOV_EXCL_START: OutOfMemory */
  if (status != ARES_SUCCESS) {
    /* Only unwind our own forward insert: a failed one left a prior session
     * in place, which claiming would leak */
    if (fwd_inserted) {
      ares_htable_strvp_claim(crypto_ctx->sess_fwd, key);
    }
    ares_htable_vpstr_remove(crypto_ctx->sess_rev, sess);
    /* Not its destructor: the caller keeps the session */
    ares_free(entry);
  }
  /* LCOV_EXCL_STOP */
  ares_free(key);
  return status;
}

ares_status_t ares_tls_session_remove(ares_crypto_ctx_t *crypto_ctx, void *sess)
{
  const char *key;

  if (crypto_ctx->sess_rev == NULL) {
    return ARES_ENOTFOUND;
  }

  key = ares_htable_vpstr_get_direct(crypto_ctx->sess_rev, sess);
  if (key == NULL) {
    return ARES_ENOTFOUND;
  }

  /* Remove (not claim) to release the cache's reference.  The reverse entry
   * owns key, so it goes second. */
  ares_htable_strvp_remove(crypto_ctx->sess_fwd, key);
  ares_htable_vpstr_remove(crypto_ctx->sess_rev, sess);

  return ARES_SUCCESS;
}

#endif /* CARES_USE_CRYPTO */

ares_status_t ares_tls_create(ares_tls_t **tls, ares_crypto_ctx_t *crypto_ctx,
                              ares_conn_t *conn)
{
  ares_status_t status = ares_crypto_ctx_ensure_backend(crypto_ctx);

  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  return ares_tlsimp_create(tls, crypto_ctx->imp_ctx, conn);
}

#ifdef CARES_USE_CRYPTO
static void ares_tls_sessions_clear(ares_crypto_ctx_t *crypto_ctx)
{
  ares_htable_vpstr_destroy(crypto_ctx->sess_rev);
  crypto_ctx->sess_rev = NULL;
  ares_htable_strvp_destroy(crypto_ctx->sess_fwd);
  crypto_ctx->sess_fwd = NULL;
}

ares_status_t ares_tls_set_cadata(ares_crypto_ctx_t   *crypto_ctx,
                                  const unsigned char *pem, size_t len,
                                  unsigned int flags)
{
  ares_status_t  status;
  size_t         count     = 0;
  unsigned char *copy      = NULL;
  ares_bool_t    exclusive = (flags & ARES_TLS_CADATA_EXCLUSIVE) != 0;

  /* An exclusive but empty set would trust nobody */
  if ((pem == NULL) != (len == 0) || (pem == NULL && exclusive) ||
      (flags & ~(unsigned int)ARES_TLS_CADATA_EXCLUSIVE) != 0) {
    return ARES_EFORMERR;
  }

  if (pem == NULL && crypto_ctx->ca_pem == NULL) {
    return ARES_SUCCESS; /* The system roots are already the only ones */
  }

  status = ares_crypto_ctx_ensure_backend(crypto_ctx);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* Before the backend is changed, so that a failure changes nothing */
  if (pem != NULL) {
    copy = ares_malloc(len);
    if (copy == NULL) {
      return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    }
    memcpy(copy, pem, len);
  }

  status =
    ares_tlsimp_set_cadata(crypto_ctx->imp_ctx, pem, len, exclusive, &count);
  if (status == ARES_SUCCESS && pem != NULL && count == 0) {
    status = ARES_EBADSTR;
  }
  if (status != ARES_SUCCESS) {
    ares_free(copy);
    return status;
  }

  ares_free(crypto_ctx->ca_pem);
  crypto_ctx->ca_pem     = copy;
  crypto_ctx->ca_pem_len = len;
  crypto_ctx->ca_flags   = flags;

  /* With OpenSSL a resumed session does not verify the server again.  Schannel
   * has its own cache, and its backend verifies after each handshake. */
  ares_tls_sessions_clear(crypto_ctx);

  return ARES_SUCCESS;
}

ares_bool_t ares_tls_pem_next_cert(ares_buf_t *buf, const unsigned char **cert,
                                   size_t *cert_len)
{
  static const char begin_marker[] = "-----BEGIN CERTIFICATE-----";
  static const char end_marker[]   = "-----END CERTIFICATE-----";

  if (ares_buf_consume_until_seq(buf, (const unsigned char *)begin_marker,
                                 sizeof(begin_marker) - 1,
                                 ARES_TRUE) == SIZE_MAX) {
    return ARES_FALSE;
  }

  ares_buf_tag(buf);
  if (ares_buf_consume(buf, sizeof(begin_marker) - 1) != ARES_SUCCESS ||
      ares_buf_consume_until_seq(buf, (const unsigned char *)end_marker,
                                 sizeof(end_marker) - 1,
                                 ARES_TRUE) == SIZE_MAX ||
      ares_buf_consume(buf, sizeof(end_marker) - 1) != ARES_SUCCESS) {
    return ARES_FALSE; /* Unterminated block: nothing more to decode */
  }

  *cert = ares_buf_tag_fetch(buf, cert_len);
  return ARES_TRUE;
}

ares_status_t ares_tls_dup_cadata(ares_crypto_ctx_t       *dest,
                                  const ares_crypto_ctx_t *src)
{
  if (src->ca_pem == NULL) {
    return ARES_SUCCESS;
  }
  return ares_tls_set_cadata(dest, src->ca_pem, src->ca_pem_len, src->ca_flags);
}

ares_status_t ares_tls_set_client_cert(ares_crypto_ctx_t   *crypto_ctx,
                                       const unsigned char *cert,
                                       size_t               cert_len,
                                       const unsigned char *key, size_t key_len,
                                       const char *password)
{
  ares_status_t status;

  if ((cert == NULL) != (cert_len == 0) || (key == NULL) != (key_len == 0) ||
      (cert == NULL) != (key == NULL) || (key == NULL && password != NULL)) {
    return ARES_EFORMERR;
  }

  if (cert == NULL && crypto_ctx->imp_ctx == NULL) {
    return ARES_SUCCESS; /* There is no client certificate yet */
  }

  status = ares_crypto_ctx_ensure_backend(crypto_ctx);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ares_tlsimp_set_client_cert(crypto_ctx->imp_ctx, cert, cert_len, key,
                                       key_len, password);
  if (status != ARES_SUCCESS) {
    return status;
  }

  /* A server doesn't ask for the certificate again when a session is resumed */
  ares_tls_sessions_clear(crypto_ctx);

  return ARES_SUCCESS;
}

ares_status_t ares_tls_dup_client_cert(ares_crypto_ctx_t       *dest,
                                       const ares_crypto_ctx_t *src)
{
  ares_status_t status;

  if (src->imp_ctx == NULL || !ares_tlsimp_has_client_cert(src->imp_ctx)) {
    return ARES_SUCCESS;
  }

  status = ares_crypto_ctx_ensure_backend(dest);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }
  return ares_tlsimp_dup_client_cert(dest->imp_ctx, src->imp_ctx);
}

#  if defined(CARES_CRYPTO_OPENSSL) && !defined(_WIN32)
ares_status_t ares_tls_load_ca_paths(ares_crypto_ctx_t *crypto_ctx,
                                     const char *files, const char *dirs)
{
  ares_status_t status = ares_crypto_ctx_ensure_backend(crypto_ctx);

  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  return ares_tlsimp_load_ca_paths(crypto_ctx->imp_ctx, files, dirs);
}
#  endif

#  if defined(CARES_CRYPTO_OPENSSL) && defined(_WIN32)
ares_status_t ares_tls_load_ca_store(ares_crypto_ctx_t *crypto_ctx,
                                     void              *hstore)
{
  ares_status_t status = ares_crypto_ctx_ensure_backend(crypto_ctx);

  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  return ares_tlsimp_load_ca_store(crypto_ctx->imp_ctx, hstore);
}
#  endif

void *ares_tls_session_get(ares_crypto_ctx_t *crypto_ctx, ares_conn_t *conn,
                           ares_timeval_t *expire)
{
  char                     *key;
  ares_tls_session_entry_t *entry;
  ares_timeval_t            now;

  if (crypto_ctx->sess_fwd == NULL) {
    return NULL;
  }

  key = ares_tls_session_key(conn);
  if (key == NULL) {
    return NULL; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  entry = ares_htable_strvp_get_direct(crypto_ctx->sess_fwd, key);
  ares_free(key);
  if (entry == NULL) {
    return NULL;
  }

  ares_tvnow(&now);
  if (ares_timedout(&now, &entry->expire)) {
    ares_tls_session_remove(crypto_ctx, entry->sess);
    return NULL;
  }

  if (expire != NULL) {
    *expire = entry->expire;
  }
  return entry->sess;
}

#endif /* CARES_USE_CRYPTO */
