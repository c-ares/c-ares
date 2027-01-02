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
#ifndef __ARES_CRYPTO_H
#define __ARES_CRYPTO_H

/*! \addtogroup ares_crypto Cryptographic Subsystem
 *
 * These are implementations for various cryptographic operations needed by
 * c-ares.  Right now this only supports TLS.
 *
 * @{
 */

/*! State of the TLS connection */
typedef enum {
  ARES_TLS_STATE_INIT = 0, /*!< Not yet connected or any writes attempted */
  ARES_TLS_STATE_EARLYDATA    = 1, /*!< Sending TLSv1.3 Early Data */
  ARES_TLS_STATE_CONNECT      = 2, /*!< Connection in progress */
  ARES_TLS_STATE_ESTABLISHED  = 3, /*!< Connection established */
  ARES_TLS_STATE_SHUTDOWN     = 4, /*!< Shutdown in progress */
  ARES_TLS_STATE_DISCONNECTED = 5, /*!< Disconnected */
  ARES_TLS_STATE_ERROR        = 6  /*!< Error */
} ares_tls_state_t;

/*! TLS state flags that help determine flow */
typedef enum {
  ARES_TLS_SF_READ_WANTREAD  = 1 << 0,
  ARES_TLS_SF_READ_WANTWRITE = 1 << 1,
  ARES_TLS_SF_READ = (ARES_TLS_SF_READ_WANTREAD | ARES_TLS_SF_READ_WANTWRITE),
  ARES_TLS_SF_WRITE_WANTREAD  = 1 << 2,
  ARES_TLS_SF_WRITE_WANTWRITE = 1 << 3,
  ARES_TLS_SF_WRITE = (ARES_TLS_SF_WRITE_WANTREAD | ARES_TLS_SF_WRITE_WANTWRITE)
} ares_tls_stateflag_t;

/* ares_conn.h includes this header before it declares the connection type,
 * so connections are referred to by their struct tag here */
struct ares_conn;

/*! TLS certificate verification behavior for a DoT server */
typedef enum {
  /*! Strict when an authentication name is configured, opportunistic
   *  otherwise (RFC 8310) */
  ARES_TLS_VERIFY_DEFAULT = 0,
  /*! Verify the certificate chain and either the authentication name or,
   *  when none is configured, the server's IP address; fail the connection
   *  otherwise */
  ARES_TLS_VERIFY_STRICT = 1,
  /*! Encrypt but perform no certificate verification */
  ARES_TLS_VERIFY_OPPORTUNISTIC = 2
} ares_tls_verify_t;

/*! DNS-over-TLS (RFC 7858) settings of a configured server.  Shared by the
 *  parsed configuration (ares_sconfig_t) and the server (ares_server_t); they
 *  are part of the server's identity, see ares_tls_config_match(). */
typedef struct {
  /*! Server speaks TLS (over TCP) */
  ares_bool_t       use_tls;
  /*! Configured certificate verification mode */
  ares_tls_verify_t verify;
  /*! Authentication name for SNI and certificate verification; blank for
   *  none.  Read it through ares_tls_auth_name(). */
  char              hostname[256];
} ares_tls_config_t;

struct ares_crypto_ctx;
typedef struct ares_crypto_ctx ares_crypto_ctx_t;


/*! Initialize the channel-level crypto context (backend init is deferred to
 *  first TLS use).
 *
 *  \param[out] ctx Returned context
 *  \return ARES_SUCCESS, or ARES_ENOMEM
 */
ares_status_t ares_crypto_ctx_init(ares_crypto_ctx_t **ctx);

/*! Do not let environment variables select trust anchors (ARES_FLAG_NOENV).
 *  Must be called before the first TLS use, which initializes the backend.
 *
 *  \param[in] ctx Channel crypto context
 */
void ares_crypto_ctx_set_ignore_env(ares_crypto_ctx_t *ctx);

/*! Whether environment variables may not select trust anchors, see
 *  ares_crypto_ctx_set_ignore_env().
 *
 *  \param[in] ctx Channel crypto context
 *  \return ARES_TRUE if the environment must be ignored, ARES_FALSE otherwise
 */
ares_bool_t ares_crypto_ctx_get_ignore_env(const ares_crypto_ctx_t *ctx);

/*! Destroy a crypto context created by ares_crypto_ctx_init(), along with its
 *  session cache and backend.  Every TLS session object created from it must
 *  already be destroyed.
 *
 *  \param[in] ctx Context to destroy, may be NULL
 */
void ares_crypto_ctx_destroy(ares_crypto_ctx_t *ctx);

/*! Release any thread-local crypto state the calling thread accumulated for
 *  this context (e.g. OpenSSL per-thread data tied to a private library
 *  context).  Must be called on a thread before that thread exits while the
 *  context is still alive.  c-ares calls this on its event thread.
 *
 *  \param[in] ctx Channel crypto context
 */
void ares_crypto_thread_cleanup(ares_crypto_ctx_t *ctx);

/*! Whether a TLS session was ever created from this context.  The backend is
 *  only initialized on first TLS use and then kept, so ARES_FALSE means no
 *  TLS connection can exist (always the case without crypto support).
 *
 *  \param[in] ctx Channel crypto context
 *  \return ARES_TRUE if the backend was initialized, ARES_FALSE otherwise
 */
ares_bool_t ares_crypto_ctx_in_use(const ares_crypto_ctx_t *ctx);

struct ares_tls;
typedef struct ares_tls ares_tls_t;

/*! Create a TLS session object for a connection using the channel's crypto
 *  context.  This is the generic entry point; it dispatches to the backend
 *  provider implementation.
 *
 *  \param[out] tls        Returned TLS session object
 *  \param[in]  crypto_ctx Channel crypto context
 *  \param[in]  conn       Connection the TLS session operates on
 *  \return ARES_SUCCESS on success, ARES_ENOTIMP if built without crypto
 *          support, otherwise an ares_status_t error
 */
ares_status_t ares_tls_create(ares_tls_t **tls, ares_crypto_ctx_t *crypto_ctx,
                              struct ares_conn *conn);

#ifdef CARES_USE_CRYPTO

/* RFC 9460 section 7.1.2: offer the supported protocol for this transport. */
#  define ARES_TLS_ALPN_DOT "dot"

/*! Append one ALPN (Application-Layer Protocol Negotiation) protocol name to
 *  a protocol name list (RFC 7301 section 3.1): a one-byte length followed by
 *  the name.
 *
 *  \param[in,out] out    Buffer holding the list being built
 *  \param[in]     proto  Protocol name, 1 to 255 bytes
 *  \return ARES_SUCCESS, ARES_EBADSTR for an empty name or one over 255 bytes,
 *          or ARES_ENOMEM
 */
ares_status_t ares_tls_alpn_append(ares_buf_t *out, const char *proto);

/*! Check the negotiated protocol for a designated DoT connection.
 *  \param[in] protocol  Selected protocol, or NULL if none
 *  \param[in] len  Protocol length, zero if none
 *  \return ARES_TRUE if the server selected dot or did not negotiate ALPN
 */
ares_bool_t ares_tls_alpn_valid(const unsigned char *protocol, size_t len);

/*! Return the name to use for SNI and certificate verification.
 *  \param[in] conn  TLS connection
 *  \return Authentication name or NULL for an unnamed or designated server
 */
const char *ares_tls_conn_auth_name(const struct ares_conn *conn);

/*! Return a connection's effective verification mode. Designated resolvers
 *  always use strict verification.
 *
 *  \param[in] conn  TLS connection
 *  \return The effective verification mode, never ARES_TLS_VERIFY_DEFAULT
 */
ares_tls_verify_t ares_tls_effective_verify(const struct ares_conn *conn);

/*! Build the TLS session cache key for a connection.
 *  \param[in] conn  TLS connection
 *  \return Key to release with ares_free(), or NULL on allocation failure.
 */
char *ares_tls_session_key(const struct ares_conn *conn);

/*! Set the CA certificate(s) in PEM form that are trusted in addition to, or
 *  instead of, the system roots.  They replace the certificates of an earlier
 *  call.
 *
 *  Cached sessions are dropped, since their servers were verified with the
 *  previous certificates.  The caller retires open connections, see
 *  ares_set_tls_cadata().
 *
 *  \param[in] crypto_ctx Channel crypto context
 *  \param[in] pem        PEM data containing one or more certificates, or NULL
 *                        to trust the system roots only
 *  \param[in] len        Length of pem data in bytes
 *  \param[in] flags      Bitmask of ares_tls_cadata_flags_t
 *  \return ARES_SUCCESS if at least one certificate was found in pem or pem is
 *          NULL, ARES_EBADSTR if none could be parsed, otherwise an
 *          ares_status_t error
 */
ares_status_t ares_tls_set_cadata(ares_crypto_ctx_t   *crypto_ctx,
                                  const unsigned char *pem, size_t len,
                                  unsigned int flags);

/*! Find the next certificate in PEM data.  Text around the certificates and
 * other kinds of PEM blocks are skipped.  Both backends use this and decode one
 * block at a time, so a certificate that can't be decoded doesn't hide the ones
 * after it.
 *
 *  \param[in]  buf      PEM data, consumed up to the end of the certificate
 *  \param[out] cert     Start of the certificate, at its BEGIN marker.  Points
 *                       into buf.
 *  \param[out] cert_len Length of the certificate, up to and including its END
 *                       marker
 *  \return ARES_TRUE if there is another certificate, otherwise ARES_FALSE
 */
ares_bool_t ares_tls_pem_next_cert(ares_buf_t *buf, const unsigned char **cert,
                                   size_t *cert_len);

/*! Copy the certificates set with ares_tls_set_cadata() to another channel.
 *
 *  \param[in] dest Crypto context of the new channel
 *  \param[in] src  Crypto context to copy from
 *  \return ARES_SUCCESS, also if there is nothing to copy, otherwise an
 *          ares_status_t error
 */
ares_status_t ares_tls_dup_cadata(ares_crypto_ctx_t       *dest,
                                  const ares_crypto_ctx_t *src);

/*! Set the certificate that the channel authenticates itself with, replacing
 *  the one of an earlier call.  It is only sent to servers that ask for one and
 *  were verified (#ARES_TLS_VERIFY_STRICT): anyone can answer in the place of a
 *  server that isn't, and would learn who the client is.  It is also not sent
 *  to servers that were discovered (#ARES_CONN_FLAG_DESIGNATED), as their
 *  address may come from the local network.
 *
 *  Cached sessions are dropped, since a server takes a resumed session for the
 *  client it was established with.  The caller retires open connections, see
 *  ares_set_tls_client_cert().
 *
 *  \param[in] crypto_ctx Channel crypto context
 *  \param[in] cert       PEM data containing the certificate, followed by the
 *                        intermediate certificates if there are any, or NULL to
 *                        not send a certificate
 *  \param[in] cert_len   Length of cert in bytes
 *  \param[in] key        PEM data containing the private key, NULL if cert is
 *  \param[in] key_len    Length of key in bytes
 *  \param[in] password   Password of an encrypted private key, or NULL
 *  \return ARES_SUCCESS, ARES_EFORMERR on misuse, ARES_EBADSTR if the
 *          certificate or the key can't be used, ARES_ENOTIMP if the backend
 *          has no support for client certificates, otherwise an ares_status_t
 *          error.  Nothing is changed on failure.
 */
ares_status_t ares_tls_set_client_cert(ares_crypto_ctx_t   *crypto_ctx,
                                       const unsigned char *cert,
                                       size_t               cert_len,
                                       const unsigned char *key, size_t key_len,
                                       const char *password);

/*! Copy the certificate set with ares_tls_set_client_cert() to another channel.
 *
 *  \param[in] dest Crypto context of the new channel
 *  \param[in] src  Crypto context to copy from
 *  \return ARES_SUCCESS, also if there is nothing to copy, otherwise an
 *          ares_status_t error
 */
ares_status_t ares_tls_dup_client_cert(ares_crypto_ctx_t       *dest,
                                       const ares_crypto_ctx_t *src);

/*! Cache a resumable TLS session for a connection, keyed by the connection's
 *  server identity (address/port + auth name + verify mode), replacing any
 *  session already cached for it.
 *
 *  \param[in] crypto_ctx Channel crypto context
 *  \param[in] conn       Connection the session was negotiated on
 *  \param[in] sess       Backend session object; ownership is taken only on
 *                        success
 *  \param[in] expire     When the session may no longer be resumed, in the time
 *                        of ares_tvnow()
 *  \return ARES_SUCCESS or ARES_ENOMEM
 */
ares_status_t ares_tls_session_insert(ares_crypto_ctx_t *crypto_ctx,
                                      struct ares_conn *conn, void *sess,
                                      const ares_timeval_t *expire);

/*! Remove a cached session, releasing the cache's reference on it.
 *
 *  \param[in] crypto_ctx Channel crypto context
 *  \param[in] sess       Backend session object
 *  \return ARES_SUCCESS, or ARES_ENOTFOUND if it is not cached
 */
ares_status_t ares_tls_session_remove(ares_crypto_ctx_t *crypto_ctx,
                                      void              *sess);

/*! Look up the cached resumable session for a connection's server identity.  An
 *  expired session is removed instead of returned.
 *
 *  \param[in]  crypto_ctx Channel crypto context
 *  \param[in]  conn       Connection about to be established
 *  \param[out] expire     When the returned session expires, may be NULL
 *  \return the session (still owned by the cache), or NULL if none
 */
void *ares_tls_session_get(ares_crypto_ctx_t *crypto_ctx,
                           struct ares_conn *conn, ares_timeval_t *expire);
#endif /* CARES_USE_CRYPTO */

#if defined(CARES_CRYPTO_OPENSSL) && !defined(_WIN32)
/*! Load trust anchors into the channel's certificate store from file and
 *  directory search lists, the way system trust anchors are located on
 *  platforms without a native trust store.  The first bundle file that
 *  yields certificates wins; directories are only tried when no bundle did,
 *  and a directory counts only once one of its files (each loaded
 *  individually, whatever its name) yielded certificates.  Exposed so the
 *  test suite can exercise the search with its own paths.
 *
 *  \param[in] crypto_ctx Channel crypto context
 *  \param[in] files      ':' separated list of PEM bundle files (or NULL)
 *  \param[in] dirs       ':' separated list of certificate directories
 *                        (or NULL)
 *  \return ARES_SUCCESS if at least one certificate was loaded,
 *          ARES_ENOTFOUND if none was, otherwise an ares_status_t error
 */
ares_status_t ares_tls_load_ca_paths(ares_crypto_ctx_t *crypto_ctx,
                                     const char *files, const char *dirs);
#endif

#if defined(CARES_CRYPTO_OPENSSL) && defined(_WIN32)
/*! Load trust anchors into the channel's certificate store from a Windows
 *  certificate store, the way they are loaded from the system's.  Those that
 *  Windows doesn't trust for TLS servers are skipped: roots limited to other
 *  purposes, and roots that Microsoft disabled.  Exposed so the test suite can
 *  use a store of its own.
 *
 *  \param[in] crypto_ctx Channel crypto context
 *  \param[in] hstore     HCERTSTORE to read, which stays open.  Its type is
 *                        spelled out as void * to not need wincrypt.h here.
 *  \return ARES_SUCCESS if at least one certificate was loaded,
 *          ARES_ENOTFOUND if none was, otherwise an ares_status_t error
 */
ares_status_t ares_tls_load_ca_store(ares_crypto_ctx_t *crypto_ctx,
                                     void              *hstore);
#endif


/*! \addtogroup ares_crypto_provider Cryptographic Provider Implementation
 *
 * These are functions and data types implemented by the backend cryptographic
 * provider.  Each provider must implement each one of these functions.
 *
 * Callers never pass a NULL context or session (except to the destroy
 * functions), and the connection layer only calls the ares_tlsimp_*() I/O
 * functions in the states they apply to: connect and early data before
 * ARES_TLS_STATE_ESTABLISHED, read and write once established, shutdown only
 * when established.  Providers don't re-check this.
 *
 * @{
 */

struct ares_cryptoimp_ctx;
typedef struct ares_cryptoimp_ctx ares_cryptoimp_ctx_t;

/*! Initialize the backend crypto context (SSL_CTX / credential handle, trust
 *  anchors).
 *
 *  \param[out] ctx    Returned context
 *  \param[in]  crypto Owning channel crypto context
 *  \return ARES_SUCCESS, or an ares_status_t error (ARES_ENOMEM, ...)
 */
ares_status_t ares_cryptoimp_ctx_init(ares_cryptoimp_ctx_t **ctx,
                                      ares_crypto_ctx_t     *crypto);

/*! Destroy a backend crypto context.
 *
 *  \param[in] ctx Context to destroy, may be NULL
 */
void ares_cryptoimp_ctx_destroy(ares_cryptoimp_ctx_t *ctx);

/*! Release backend thread-local state for the calling thread (see
 *  ares_crypto_thread_cleanup()); a no-op for backends with none.
 *
 *  \param[in] ctx Backend crypto context, may be NULL
 */
void ares_cryptoimp_thread_cleanup(ares_cryptoimp_ctx_t *ctx);

#ifdef CARES_USE_CRYPTO
/*! Set the CA certificate(s) in PEM form that the backend trusts, replacing
 *  those of an earlier call.  Not needed (and not provided) without crypto
 *  support.  ares_tls_set_cadata() validates the arguments and maps no
 *  certificate added to ARES_EBADSTR.  The trusted certificates are unchanged
 *  if no certificate could be parsed.
 *
 *  \param[in]  ctx       Backend crypto context
 *  \param[in]  pem       PEM data containing one or more certificates, or NULL
 *                        for the system roots only
 *  \param[in]  len       Length of pem data in bytes, non-zero unless pem is
 *                        NULL
 *  \param[in]  exclusive Don't trust the system roots; ARES_FALSE if pem is
 *                        NULL
 *  \param[out] count     Number of certificates added
 *  \return ARES_SUCCESS (even if none could be parsed), otherwise an
 *          ares_status_t error
 */
ares_status_t ares_tlsimp_set_cadata(ares_cryptoimp_ctx_t *ctx,
                                     const unsigned char *pem, size_t len,
                                     ares_bool_t exclusive, size_t *count);

/*! Set the client certificate and its private key in PEM form, replacing those
 *  of an earlier call.  Connections created from now on use it, see
 *  ares_tls_set_client_cert() for which, and for the validation of the
 *  arguments.  Nothing is changed on failure.
 *
 *  \param[in] ctx      Backend crypto context
 *  \param[in] cert     PEM data containing the certificate and any intermediate
 *                      certificates, or NULL to not send a certificate
 *  \param[in] cert_len Length of cert in bytes
 *  \param[in] key      PEM data containing the private key, NULL if cert is
 *  \param[in] key_len  Length of key in bytes
 *  \param[in] password Password of an encrypted private key, or NULL
 *  \return ARES_SUCCESS, ARES_EBADSTR if the certificate or the key can't be
 *          used, ARES_ENOTIMP if the backend has no support for client
 *          certificates, otherwise an ares_status_t error
 */
ares_status_t ares_tlsimp_set_client_cert(ares_cryptoimp_ctx_t *ctx,
                                          const unsigned char  *cert,
                                          size_t                cert_len,
                                          const unsigned char  *key,
                                          size_t key_len, const char *password);

/*! Whether a client certificate is set.
 *
 *  \param[in] ctx Backend crypto context
 *  \return ARES_TRUE if there is one, otherwise ARES_FALSE
 */
ares_bool_t ares_tlsimp_has_client_cert(const ares_cryptoimp_ctx_t *ctx);

/*! Copy the client certificate and its private key.  Only called if there is
 *  one to copy, see ares_tlsimp_has_client_cert().
 *
 *  \param[in] dest Backend crypto context to copy to, which has none
 *  \param[in] src  Backend crypto context to copy from
 *  \return ARES_SUCCESS, or an ares_status_t error
 */
ares_status_t ares_tlsimp_dup_client_cert(ares_cryptoimp_ctx_t       *dest,
                                          const ares_cryptoimp_ctx_t *src);

/*! Overwrite memory that held a secret, in a way that is not optimized out.
 *
 *  \param[in] ptr Memory to overwrite
 *  \param[in] len Length in bytes
 */
void ares_cryptoimp_cleanse(void *ptr, size_t len);
#endif
#if defined(CARES_CRYPTO_OPENSSL) && !defined(_WIN32)
/*! OpenSSL backend implementation of ares_tls_load_ca_paths().
 *
 *  \param[in] ctx   Backend crypto context
 *  \param[in] files ':' separated list of PEM bundle files (or NULL)
 *  \param[in] dirs  ':' separated list of certificate directories (or NULL)
 *  \return ARES_SUCCESS if at least one certificate was loaded,
 *          ARES_ENOTFOUND if none was, otherwise an ares_status_t error
 */
ares_status_t ares_tlsimp_load_ca_paths(ares_cryptoimp_ctx_t *ctx,
                                        const char *files, const char *dirs);
#endif
#if defined(CARES_CRYPTO_OPENSSL) && defined(_WIN32)
/*! OpenSSL backend implementation of ares_tls_load_ca_store().
 *
 *  \param[in] ctx    Backend crypto context
 *  \param[in] hstore HCERTSTORE to read
 *  \return ARES_SUCCESS if at least one certificate was loaded,
 *          ARES_ENOTFOUND if none was, otherwise an ares_status_t error
 */
ares_status_t ares_tlsimp_load_ca_store(ares_cryptoimp_ctx_t *ctx,
                                        void                 *hstore);
#endif

/*! Create a backend TLS session object for a connection, configured for the
 *  connection's server (SNI, verification mode, cached session).
 *
 *  \param[out] tls        Returned TLS session object
 *  \param[in]  crypto_ctx Backend crypto context
 *  \param[in]  conn       Connection the session operates on
 *  \return ARES_SUCCESS, or an ares_status_t error (ARES_ENOMEM, ...)
 */
ares_status_t ares_tlsimp_create(ares_tls_t          **tls,
                                 ares_cryptoimp_ctx_t *crypto_ctx,
                                 struct ares_conn     *conn);

/*! Current TLS state of the session.
 *
 *  \param[in] tls TLS session object
 *  \return the state (see ares_tls_state_t)
 */
ares_tls_state_t ares_tlsimp_get_state(ares_tls_t *tls);

/*! Current want-read/want-write state flags, for event remapping.
 *
 *  \param[in] tls TLS session object
 *  \return bitmask of ares_tls_stateflag_t
 */
ares_tls_stateflag_t ares_tlsimp_get_stateflag(ares_tls_t *tls);

/*! Maximum TLS 1.3 early data (0-RTT) the resumed session accepts.  Only
 *  called before the handshake completes.
 *
 *  \param[in] tls TLS session object
 *  \return the budget in bytes, or 0 if early data is not possible (so the
 *          connection layer skips it)
 */
size_t ares_tlsimp_get_earlydata_size(ares_tls_t *tls);

/*! Whether the early data sent with ares_tlsimp_earlydata_write() was
 *  accepted by the server.  Only meaningful once the connection has
 *  reached the established state; on rejection the caller must re-send
 *  the data through the normal write path.
 *
 *  \param[in] tls TLS session object
 *  \return ARES_TRUE if accepted, ARES_FALSE otherwise
 */
ares_bool_t ares_tlsimp_earlydata_accepted(ares_tls_t *tls);

/*! Whether decrypted data or complete TLS records are buffered inside the
 *  TLS backend, readable without the socket becoming readable again, or the
 *  backend found a close or an error behind the data it returned, which the
 *  next read reports.  When ARES_TRUE the caller must keep reading instead of
 *  waiting on socket events.
 *
 *  \param[in] tls TLS session object
 *  \return ARES_TRUE if data is pending, ARES_FALSE otherwise
 */
ares_bool_t ares_tlsimp_get_read_pending(ares_tls_t *tls);

/*! Destroy a backend TLS session object.
 *
 *  \param[in] tls TLS session object, may be NULL
 */
void ares_tlsimp_destroy(ares_tls_t *tls);

/*! Write TLS 1.3 early data (0-RTT) before the handshake completes.  The
 *  total never exceeds ares_tlsimp_get_earlydata_size().
 *
 *  \param[in]     tls     TLS session object
 *  \param[in]     buf     Data to send
 *  \param[in,out] buf_len In: bytes offered; out: bytes consumed
 *  \return ARES_CONN_ERR_SUCCESS, ARES_CONN_ERR_WOULDBLOCK (retry with the
 *          same data), or another connection error
 */
ares_conn_err_t ares_tlsimp_earlydata_write(ares_tls_t          *tls,
                                            const unsigned char *buf,
                                            size_t              *buf_len);

/*! Most bytes accepted from the server before the handshake completes.  Until
 *  then it is not authenticated, and TLS 1.2 lets it send HelloRequest messages
 *  at any time, which are ignored during a handshake (RFC 5246 section 7.4.1.1)
 *  and not limited in number.  OpenSSL skips them this way, as of 4.1 only once
 *  the ServerHello has selected TLS 1.2.  Certificate chains are a few KiB, and
 *  OpenSSL accepts at most 100 KiB. */
#define ARES_TLS_MAX_HANDSHAKE_BYTES (256 * 1024)

/*! Most records in a row accepted on a connection without any application data
 *  in them, however many ares_tlsimp_read() calls they arrive in.  TLS 1.3
 *  sets no limit on post-handshake messages (NewSessionTicket, KeyUpdate), but
 *  servers send a few tickets after the handshake, not a stream of them. */
#define ARES_TLS_MAX_NONAPP_RECORDS 32

/*! Read decrypted application data.  A server that sends more than
 *  ARES_TLS_MAX_NONAPP_RECORDS records in a row without any is given up on.
 *
 *  \param[in]     tls     TLS session object
 *  \param[out]    buf     Buffer to fill
 *  \param[in,out] buf_len In: capacity; out: bytes read
 *  \return ARES_CONN_ERR_SUCCESS, ARES_CONN_ERR_WOULDBLOCK if nothing is
 *          ready, ARES_CONN_ERR_CONNCLOSED on a clean close, or another
 *          connection error
 */
ares_conn_err_t ares_tlsimp_read(ares_tls_t *tls, unsigned char *buf,
                                 size_t *buf_len);

/*! Encrypt and write application data.
 *
 *  \param[in]     tls     TLS session object
 *  \param[in]     buf     Data to send
 *  \param[in,out] buf_len In: bytes offered; out: bytes consumed
 *  \return ARES_CONN_ERR_SUCCESS, ARES_CONN_ERR_WOULDBLOCK (retry with the
 *          same data), or another connection error
 */
ares_conn_err_t ares_tlsimp_write(ares_tls_t *tls, const unsigned char *buf,
                                  size_t *buf_len);

/*! Begin or continue a graceful TLS shutdown (close_notify).
 *
 *  \param[in] tls TLS session object
 *  \return ARES_CONN_ERR_SUCCESS once sent, ARES_CONN_ERR_WOULDBLOCK while in
 *          progress, or another connection error
 */
ares_conn_err_t ares_tlsimp_shutdown(ares_tls_t *tls);

/*! Drive the TLS handshake toward established.
 *
 *  \param[in] tls TLS session object
 *  \return ARES_CONN_ERR_SUCCESS once established, ARES_CONN_ERR_WOULDBLOCK
 *          while in progress, ARES_CONN_ERR_SECURITY on a certificate
 *          verification failure, or another connection error
 */
ares_conn_err_t ares_tlsimp_connect(ares_tls_t *tls);

#ifdef CARES_USE_CRYPTO
/*! Release a cached session object (value destructor for the session cache).
 *  Not needed (and not provided) without crypto support.
 *
 *  \param[in] arg Backend session object, may be NULL
 */
void ares_tlsimp_session_free(void *arg);
#endif

/*! @} */

/*! @} */

#endif
