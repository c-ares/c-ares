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

#ifdef CARES_CRYPTO_SCHANNEL

/* SCHANNEL_USE_BLACKLISTS is required by recent Windows SDKs to expose the
 * modern SCH_CREDENTIALS structure (needed for TLS 1.3).  Define it before
 * including schannel.h. */
#  ifndef SCHANNEL_USE_BLACKLISTS
#    define SCHANNEL_USE_BLACKLISTS
#  endif
#  ifndef SECURITY_WIN32
#    define SECURITY_WIN32
#  endif

#  include <stddef.h>
#  include <windows.h>
/* <winternl.h> provides UNICODE_STRING, which the modern schannel.h
 * CRYPTO_SETTINGS / TLS_PARAMETERS / SCH_CREDENTIALS structures reference;
 * without it schannel.h fails to parse on recent SDKs. */
#  include <winternl.h>
#  include <wincrypt.h>
#  include <bcrypt.h>
#  include <security.h>
#  include <sspi.h>
#  include <schannel.h>

#  if defined(SECBUFFER_APPLICATION_PROTOCOLS) && \
    defined(SECPKG_ATTR_APPLICATION_PROTOCOL)
#    define ARES_SCHAN_ALPN
#  endif

/* Flags for InitializeSecurityContext.  MANUAL_CRED_VALIDATION lets us run
 * our own chain/name verification so the default/strict/opportunistic modes
 * behave identically to the OpenSSL backend. */
#  define ARES_SCHAN_ISC_FLAGS                          \
    (ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT |  \
     ISC_REQ_CONFIDENTIALITY | ISC_REQ_EXTENDED_ERROR | \
     ISC_REQ_ALLOCATE_MEMORY | ISC_REQ_STREAM |         \
     ISC_REQ_MANUAL_CRED_VALIDATION)

/* Cap a single socket read pulled into the inbound ciphertext buffer.  A TLS
 * record is at most ~16k + overhead; a comfortable single-read chunk. */
#  define ARES_SCHAN_READ_CHUNK 16384

struct ares_cryptoimp_ctx {
  CredHandle  cred;      /* Client credential handle */
  ares_bool_t have_cred; /* Whether cred was acquired */
  HCERTSTORE  ca_store;  /* Custom CA store (set_cadata), or NULL */
  ares_bool_t ca_exclusive; /* Only ca_store is trusted, not the system roots */
};

struct ares_tls {
  ares_conn_t              *conn;
  ares_cryptoimp_ctx_t     *ctx;
  CtxtHandle                ctxt; /* Security context */
  ares_bool_t               have_ctxt;
  ares_tls_state_t          state;
  ares_tls_stateflag_t      flags;
  ares_conn_err_t           last_io_error;
  /* Records without application data in a row, see ares_tlsimp_read() */
  size_t                    nonapp_records;
  /* Bytes received before the session was established, see
   * ARES_TLS_MAX_HANDSHAKE_BYTES */
  size_t                    handshake_bytes;
  ares_tls_verify_t         verify; /* Resolved verification mode */

  SecPkgContext_StreamSizes sizes;

  ares_bool_t hs_complete; /* ISC returned SEC_E_OK; only flush remains */
  ares_bool_t
    in_post_handshake;     /* Draining a post-handshake (renegotiate) flight */
  ares_bool_t    use_supplied_creds; /* Continue anonymously after the server
                                      * requested a client cert we don't have */

  /* Inbound ciphertext read from the socket, not yet consumed by Schannel.
   * Valid bytes are [0, enc_in_len).  Not an ares_buf_t: DecryptMessage()
   * decrypts in place and returns pointers into the buffer, which needs
   * mutable access ares_buf does not expose. */
  unsigned char *enc_in;
  size_t         enc_in_len;
  size_t         enc_in_alloc;

  /* Outbound ciphertext not yet written to the socket */
  ares_buf_t    *enc_out;

  /* Leading bytes of the current write buffer already encrypted into enc_out
   * but not yet reported written to the caller (a flush returned WOULDBLOCK).
   * The caller re-presents the identical buffer on retry, so these must be
   * skipped rather than re-encrypted -- re-encrypting would duplicate data on
   * the wire and desync the DoT framing. */
  size_t         encrypted_prefix_len;

  /* The close_notify alert has been generated into enc_out by
   * ares_tlsimp_shutdown(), so a later call only has to flush it.  Until
   * then, anything in enc_out is an application record still being
   * written. */
  ares_bool_t    close_notify_queued;

  /* Decrypted plaintext ready to hand to the caller */
  ares_buf_t    *dec_in;

  /* The close or error found behind the plaintext in dec_in, reported by the
   * first read after all of that was handed out */
  ares_conn_err_t read_err;
};

/* Write as much pending outbound ciphertext to the socket as possible.
 * Returns SUCCESS when fully drained, WOULDBLOCK, or a transport error, which
 * moves the session to ARES_TLS_STATE_ERROR. */
static ares_conn_err_t schan_flush(ares_tls_t *tls)
{
  while (ares_buf_len(tls->enc_out) > 0) {
    size_t               len   = 0;
    size_t               wrote = 0;
    const unsigned char *data  = ares_buf_peek(tls->enc_out, &len);
    ares_conn_err_t err = ares_conn_write_raw(tls->conn, data, len, &wrote);
    if (err != ARES_CONN_ERR_SUCCESS) {
      /* WOULDBLOCK is normal flow control, not a failure to remember */
      if (err != ARES_CONN_ERR_WOULDBLOCK) {
        /* The rest of enc_out (possibly a record whose query was requeued)
         * must never be sent, nor a close_notify */
        tls->last_io_error = err;
        tls->state         = ARES_TLS_STATE_ERROR;
      }
      return err;
    }
    if (wrote == 0) {
      /* An application send function may report 0 bytes written */
      return ARES_CONN_ERR_WOULDBLOCK;
    }
    /* Never more than was offered */
    (void)ares_buf_consume(tls->enc_out, wrote);
  }
  return ARES_CONN_ERR_SUCCESS;
}

/* Pull more inbound ciphertext from the socket into enc_in.  Returns SUCCESS,
 * WOULDBLOCK, CONNCLOSED on EOF (the caller decides what that means for the
 * state), or a transport error, which moves the session to the error state. */
static ares_conn_err_t schan_fill(ares_tls_t *tls)
{
  size_t          got = 0;
  ares_conn_err_t err;

  /* Plaintext that is ready goes to the caller first: the receive function of
   * an application may block, and would hold it up */
  if (ares_buf_len(tls->dec_in) > 0) {
    return ARES_CONN_ERR_WOULDBLOCK;
  }

  /* Read straight into enc_in, with room for a whole chunk.  enc_in only
   * holds an incomplete record (at most ~16k) plus one chunk. */
  if (tls->enc_in_alloc - tls->enc_in_len < ARES_SCHAN_READ_CHUNK) {
    size_t         newalloc = tls->enc_in_len + ARES_SCHAN_READ_CHUNK;
    unsigned char *newbuf   = ares_realloc(tls->enc_in, newalloc);
    if (newbuf == NULL) {
      return ARES_CONN_ERR_NOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    }
    tls->enc_in       = newbuf;
    tls->enc_in_alloc = newalloc;
  }

  /* enc_in is a raw buffer because DecryptMessage() decrypts it in place (see
   * struct ares_tls).  enc_in_len is at most enc_in_alloc. */
  err = ares_conn_read_raw(tls->conn,
                           ARES_UNSAFE_BUFFERS(tls->enc_in + tls->enc_in_len),
                           tls->enc_in_alloc - tls->enc_in_len, &got);
  if (err != ARES_CONN_ERR_SUCCESS) {
    if (err != ARES_CONN_ERR_WOULDBLOCK) {
      tls->last_io_error = err;
    }
    if (err != ARES_CONN_ERR_WOULDBLOCK && err != ARES_CONN_ERR_CONNCLOSED) {
      tls->state = ARES_TLS_STATE_ERROR;
    }
    return err;
  }
  if (got == 0) {
    return ARES_CONN_ERR_WOULDBLOCK;
  }
  tls->enc_in_len += got;
  return ARES_CONN_ERR_SUCCESS;
}

/* schan_flush() / schan_fill() during a handshake or shutdown, recording the
 * socket direction a retry needs for either logical operation */
static ares_conn_err_t schan_hs_flush(ares_tls_t *tls)
{
  ares_conn_err_t err = schan_flush(tls);
  if (err == ARES_CONN_ERR_WOULDBLOCK) {
    tls->flags |= ARES_TLS_SF_READ_WANTWRITE | ARES_TLS_SF_WRITE_WANTWRITE;
  }
  return err;
}

static ares_conn_err_t schan_hs_fill(ares_tls_t *tls)
{
  size_t          before = tls->enc_in_len;
  ares_conn_err_t err;

  /* Only the initial handshake is limited here: a post-handshake flight is
   * limited by ares_tlsimp_read() */
  if (tls->state != ARES_TLS_STATE_ESTABLISHED &&
      tls->handshake_bytes >= ARES_TLS_MAX_HANDSHAKE_BYTES) {
    tls->state = ARES_TLS_STATE_ERROR;
    return ARES_CONN_ERR_CONNRESET;
  }

  err = schan_fill(tls);
  if (err == ARES_CONN_ERR_WOULDBLOCK) {
    tls->flags |= ARES_TLS_SF_READ_WANTREAD | ARES_TLS_SF_WRITE_WANTREAD;
  }
  if (err == ARES_CONN_ERR_SUCCESS &&
      tls->state != ARES_TLS_STATE_ESTABLISHED) {
    tls->handshake_bytes += tls->enc_in_len - before;
  }
  return err;
}

/* schan_fill() for an application read */
static ares_conn_err_t schan_read_fill(ares_tls_t *tls)
{
  ares_conn_err_t err = schan_fill(tls);
  if (err == ARES_CONN_ERR_WOULDBLOCK) {
    tls->flags |= ARES_TLS_SF_READ_WANTREAD;
  }
  return err;
}

/* Queue an SSPI-allocated output token for sending and free it.  Returns
 * ARES_FALSE only if it could not be queued (out of memory). */
static ares_bool_t schan_queue_output(ares_tls_t *tls, const SecBuffer *sb)
{
  ares_bool_t ok;

  if (sb->cbBuffer == 0 || sb->pvBuffer == NULL) {
    return ARES_TRUE;
  }
  ok = (ares_buf_append(tls->enc_out, sb->pvBuffer, (size_t)sb->cbBuffer) ==
        ARES_SUCCESS)
         ? ARES_TRUE
         : ARES_FALSE;
  FreeContextBuffer(sb->pvBuffer);
  return ok;
}

/* Keep only the trailing `extra` bytes of enc_in (the unconsumed remainder
 * SSPI reported via a SECBUFFER_EXTRA; 0 when there is none). */
static void schan_enc_in_keep_tail(ares_tls_t *tls, size_t extra)
{
  if (extra < tls->enc_in_len) {
    /* enc_in is a raw buffer because DecryptMessage() decrypts it in place
     * (see struct ares_tls).  The tail starts within the enc_in_len bytes. */
    memmove(tls->enc_in,
            ARES_UNSAFE_BUFFERS(tls->enc_in + (tls->enc_in_len - extra)),
            extra);
    tls->enc_in_len = extra;
  }
}

/* The first of cnt buffers of the given type, or NULL if there is none */
static SecBuffer *schan_find_secbuf(SecBuffer *bufs, size_t cnt,
                                    unsigned long type)
{
  size_t i;

  for (i = 0; i < cnt; i++) {
    /* bufs has cnt entries */
    SecBuffer *sb = ARES_UNSAFE_BUFFERS(&bufs[i]);
    if (sb->BufferType == type) {
      return sb;
    }
  }
  return NULL;
}

/* The SNI / verification name for InitializeSecurityContextA(), or NULL.
 * InitializeSecurityContextA() does not modify pszTargetName, but the SDK's
 * prototype isn't const-qualified, and casting const away trips
 * -Wcast-qual; so copy the server's name into the caller's buffer, which
 * must be at least ARES_SCHAN_TARGET_LEN bytes (the size of the config's
 * hostname field, so the copy never truncates). */
#  define ARES_SCHAN_TARGET_LEN 256

static SEC_CHAR *schan_target_name(const ares_tls_t *tls, char *buf)
{
  const char *name = ares_tls_conn_auth_name(tls->conn);

  if (name == NULL) {
    return NULL;
  }
  ares_strcpy(buf, name, ARES_SCHAN_TARGET_LEN);
  return buf;
}

static ares_conn_err_t schan_map_error(ares_tls_t *tls, SECURITY_STATUS ss)
{
  switch (ss) {
    case SEC_E_UNTRUSTED_ROOT:
    case SEC_E_CERT_EXPIRED:
    case SEC_E_WRONG_PRINCIPAL:
    case SEC_E_CERT_UNKNOWN:
    case SEC_E_ILLEGAL_MESSAGE:
    case SEC_E_ALGORITHM_MISMATCH:
#  ifdef SEC_E_APPLICATION_PROTOCOL_MISMATCH
    case SEC_E_APPLICATION_PROTOCOL_MISMATCH:
#  endif
    case SEC_E_UNSUPPORTED_FUNCTION:
    case SEC_E_NO_CREDENTIALS:
    /* Tampered / undecryptable records and bad tokens are security failures,
     * not retriable transport errors. */
    case SEC_E_MESSAGE_ALTERED:
    case SEC_E_DECRYPT_FAILURE:
    case SEC_E_INVALID_TOKEN:
      return ARES_CONN_ERR_SECURITY;
    case SEC_E_INSUFFICIENT_MEMORY:
      return ARES_CONN_ERR_NOMEM;
    default:
      break;
  }
  /* last_io_error never holds WOULDBLOCK */
  if (tls->last_io_error != ARES_CONN_ERR_SUCCESS) {
    return tls->last_io_error;
  }
  return ARES_CONN_ERR_CONNRESET;
}

/* ------------------------------------------------------------------------- *
 * Context (credential) lifecycle
 * ------------------------------------------------------------------------- */

/* Flags shared by both credential structures: manual validation so we
 * control default/strict/opportunistic; no default client cert (mTLS is a
 * follow-up); strong crypto only. */
#  define ARES_SCHAN_CRED_FLAGS                                    \
    (SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS | \
     SCH_USE_STRONG_CRYPTO)

#  ifdef SCH_CREDENTIALS_VERSION
/* Point a UNICODE_STRING at a NUL-terminated array of size bytes */
static void schan_set_ustr(UNICODE_STRING *ustr, WCHAR *str, size_t size)
{
  ustr->Buffer        = str;
  ustr->MaximumLength = (USHORT)size;
  ustr->Length        = (USHORT)(size - sizeof(*str));
}

/* Modern credentials (SCH_CREDENTIALS), the only way to get TLS 1.3 from
 * Schannel.  Only Windows 10 1809 / Server 2019 and later accept them. */
static SECURITY_STATUS schan_acquire_cred_modern(ares_cryptoimp_ctx_t *ctx)
{
  static WCHAR    alg_rsa[]  = BCRYPT_RSA_ALGORITHM;
  static WCHAR    alg_dh[]   = BCRYPT_DH_ALGORITHM;
  static WCHAR    alg_aes[]  = BCRYPT_AES_ALGORITHM;
  static WCHAR    mode_cbc[] = BCRYPT_CHAIN_MODE_CBC;
  /* AcquireCredentialsHandleA() takes a non-const package name */
  static SEC_CHAR package[] = UNISP_NAME_A;
  SCH_CREDENTIALS creds;
  TLS_PARAMETERS  tls_params;
  CRYPTO_SETTINGS disabled[3];
  UNICODE_STRING  cbc;
  TimeStamp       expiry;

  memset(&creds, 0, sizeof(creds));
  memset(&tls_params, 0, sizeof(tls_params));
  memset(disabled, 0, sizeof(disabled));
  creds.dwVersion = SCH_CREDENTIALS_VERSION;
  creds.dwFlags   = ARES_SCHAN_CRED_FLAGS;
  /* TLS 1.2 minimum (RFC 8310, BCP 195): SCH_USE_STRONG_CRYPTO only restricts
   * ciphers, so disable everything older; 1.3 and later stay enabled */
  tls_params.grbitDisabledProtocols =
    (DWORD)(SP_PROT_SSL2_CLIENT | SP_PROT_SSL3_CLIENT | SP_PROT_TLS1_0_CLIENT |
            SP_PROT_TLS1_1_CLIENT);
  /* TLS 1.2 only with ECDHE and authenticated encryption, the same policy as
   * the OpenSSL backend: no RSA key transport, finite-field DHE or CBC, which
   * SCH_USE_STRONG_CRYPTO keeps enabled */
  disabled[0].eAlgorithmUsage = TlsParametersCngAlgUsageKeyExchange;
  schan_set_ustr(&disabled[0].strCngAlgId, alg_rsa, sizeof(alg_rsa));
  disabled[1].eAlgorithmUsage = TlsParametersCngAlgUsageKeyExchange;
  schan_set_ustr(&disabled[1].strCngAlgId, alg_dh, sizeof(alg_dh));
  disabled[2].eAlgorithmUsage = TlsParametersCngAlgUsageCipher;
  schan_set_ustr(&disabled[2].strCngAlgId, alg_aes, sizeof(alg_aes));
  schan_set_ustr(&cbc, mode_cbc, sizeof(mode_cbc));
  disabled[2].cChainingModes     = 1;
  disabled[2].rgstrChainingModes = &cbc;
  tls_params.cDisabledCrypto     = sizeof(disabled) / sizeof(*disabled);
  tls_params.pDisabledCrypto     = disabled;
  creds.cTlsParameters           = 1;
  creds.pTlsParameters           = &tls_params;

  return AcquireCredentialsHandleA(NULL, package, SECPKG_CRED_OUTBOUND, NULL,
                                   &creds, NULL, NULL, &ctx->cred, &expiry);
}
#  endif

/* Legacy credentials (SCHANNEL_CRED), accepted by every supported Windows
 * version but limited to TLS 1.2 here: allowlist TLS 1.2 to enforce the same
 * 1.2 minimum as the modern path.  The algorithm list allows only ECDHE key
 * exchange; it has no way to tell CBC from GCM, so CBC suites remain. */
static SECURITY_STATUS schan_acquire_cred_legacy(ares_cryptoimp_ctx_t *ctx)
{
  static ALG_ID algs[] = { CALG_ECDH_EPHEM };
  /* AcquireCredentialsHandleA() takes a non-const package name */
  static SEC_CHAR package[] = UNISP_NAME_A;
  SCHANNEL_CRED creds;
  TimeStamp     expiry;

  memset(&creds, 0, sizeof(creds));
  creds.dwVersion             = SCHANNEL_CRED_VERSION;
  creds.dwFlags               = ARES_SCHAN_CRED_FLAGS;
  creds.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
  creds.cSupportedAlgs        = sizeof(algs) / sizeof(*algs);
  creds.palgSupportedAlgs     = algs;

  return AcquireCredentialsHandleA(NULL, package, SECPKG_CRED_OUTBOUND, NULL,
                                   &creds, NULL, NULL, &ctx->cred, &expiry);
}

static ares_status_t schan_acquire_cred(ares_cryptoimp_ctx_t *ctx)
{
  SECURITY_STATUS ss;

#  ifdef SCH_CREDENTIALS_VERSION
  ss = schan_acquire_cred_modern(ctx);
  /* Schannel before Windows 10 1809 / Server 2019 rejects SCH_CREDENTIALS:
   * fall back to SCHANNEL_CRED, which keeps the TLS 1.2 floor and only loses
   * TLS 1.3.  Running out of memory is not a reason to try again. */
  if (ss != SEC_E_OK && ss != SEC_E_INSUFFICIENT_MEMORY) {
    ss = schan_acquire_cred_legacy(ctx);
  }
#  else
  ss = schan_acquire_cred_legacy(ctx);
#  endif

  if (ss != SEC_E_OK) {
    return ss == SEC_E_INSUFFICIENT_MEMORY ? ARES_ENOMEM : ARES_ESERVFAIL;
  }
  ctx->have_cred = ARES_TRUE;
  return ARES_SUCCESS;
}

ares_status_t ares_cryptoimp_ctx_init(ares_cryptoimp_ctx_t **ctx,
                                      ares_crypto_ctx_t     *crypto)
{
  ares_status_t status;

  /* The session cache is unused: Schannel resumes sessions through the
   * credential handle */
  (void)crypto;

  *ctx = ares_malloc_zero(sizeof(**ctx));
  if (*ctx == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = schan_acquire_cred(*ctx);
  if (status != ARES_SUCCESS) {
    ares_cryptoimp_ctx_destroy(*ctx);
    *ctx = NULL;
    return status;
  }

  return ARES_SUCCESS;
}

void ares_cryptoimp_ctx_destroy(ares_cryptoimp_ctx_t *ctx)
{
  if (ctx == NULL) {
    return;
  }
  if (ctx->have_cred) {
    FreeCredentialsHandle(&ctx->cred);
  }
  if (ctx->ca_store != NULL) {
    CertCloseStore(ctx->ca_store, 0);
  }
  ares_free(ctx);
}

void ares_cryptoimp_thread_cleanup(ares_cryptoimp_ctx_t *ctx)
{
  /* No per-thread state */
  (void)ctx;
}

void ares_cryptoimp_reinit_after_restore(ares_cryptoimp_ctx_t *ctx,
                                         const unsigned char  *seed,
                                         size_t                seed_len)
{
  /* Schannel draws handshake randomness from the OS CNG CSPRNG rather than a
   * per-context userspace DRBG, and its credential handle may still be
   * referenced by retired connections finishing an in-flight handshake. */
  (void)ctx;
  (void)seed;
  (void)seed_len;
}

/* Replace the supplied CAs, taking ownership of store (NULL for none) */
static void schan_set_ca_store(ares_cryptoimp_ctx_t *ctx, HCERTSTORE store,
                               ares_bool_t exclusive)
{
  if (ctx->ca_store != NULL) {
    CertCloseStore(ctx->ca_store, 0);
  }
  ctx->ca_store     = store;
  ctx->ca_exclusive = exclusive;
}

ares_status_t ares_tlsimp_set_cadata(ares_cryptoimp_ctx_t *ctx,
                                     const unsigned char *pem, size_t len,
                                     ares_bool_t exclusive, size_t *count)
{
  /* Custom CAs are provided as PEM; convert each certificate to DER and add
   * it to an in-memory store, which certificate verification trusts in
   * addition to, or instead of, the system roots (see schan_verify_cert()).
   * It is a new store, so that a failure keeps the current one. */
  ares_buf_t          *buf;
  HCERTSTORE           store;
  const unsigned char *block     = NULL;
  size_t               block_len = 0;

  *count = 0;

  if (pem == NULL) {
    schan_set_ca_store(ctx, NULL, exclusive);
    return ARES_SUCCESS;
  }

  store =
    CertOpenStore(CERT_STORE_PROV_MEMORY, 0, (HCRYPTPROV_LEGACY)0, 0, NULL);
  if (store == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  buf = ares_buf_create_const(pem, len);
  if (buf == NULL) {
    CertCloseStore(store, 0); /* LCOV_EXCL_LINE: OutOfMemory */
    return ARES_ENOMEM;       /* LCOV_EXCL_LINE: OutOfMemory */
  }

  while (ares_tls_pem_next_cert(buf, &block, &block_len)) {
    DWORD          derlen = 0;
    unsigned char *der;

    if ((size_t)((DWORD)block_len) != block_len) {
      break; /* LCOV_EXCL_LINE: DefensiveCoding */
    }

    /* Decode the whole PEM block (header+base64+footer) to DER */
    if (!CryptStringToBinaryA((LPCSTR)block, (DWORD)block_len,
                              CRYPT_STRING_BASE64HEADER, NULL, &derlen, NULL,
                              NULL) ||
        derlen == 0) {
      /* Undecodable or empty block (and never ares_malloc(0)) */
      continue;
    }
    der = ares_malloc(derlen);
    if (der == NULL) {
      ares_buf_destroy(buf);    /* LCOV_EXCL_LINE: OutOfMemory */
      CertCloseStore(store, 0); /* LCOV_EXCL_LINE: OutOfMemory */
      return ARES_ENOMEM;       /* LCOV_EXCL_LINE: OutOfMemory */
    }
    if (CryptStringToBinaryA((LPCSTR)block, (DWORD)block_len,
                             CRYPT_STRING_BASE64HEADER, der, &derlen, NULL,
                             NULL)) {
      if (CertAddEncodedCertificateToStore(
            store, X509_ASN_ENCODING, der, derlen,
            CERT_STORE_ADD_REPLACE_EXISTING, NULL)) {
        (*count)++;
      }
    }
    ares_free(der);
  }
  ares_buf_destroy(buf);

  if (*count == 0) {
    CertCloseStore(store, 0);
    return ARES_SUCCESS;
  }

  schan_set_ca_store(ctx, store, exclusive);
  return ARES_SUCCESS;
}

/* ------------------------------------------------------------------------- *
 * Certificate verification
 * ------------------------------------------------------------------------- */

/* Build the server certificate's chain with the given chain engine (NULL for
 * the default engine, which trusts the system roots) and check it against
 * the SSL policy, including the server name when one is given. */
static ares_bool_t schan_verify_chain(PCCERT_CONTEXT   cert,
                                      HCERTCHAINENGINE engine, LPWSTR wname)
{
  PCCERT_CHAIN_CONTEXT             chain = NULL;
  CERT_CHAIN_PARA                  chainpara;
  CERT_CHAIN_POLICY_PARA           polpara;
  CERT_CHAIN_POLICY_STATUS         polstatus;
  SSL_EXTRA_CERT_CHAIN_POLICY_PARA sslpara;
  /* rgpszUsageIdentifier is an array of non-const strings */
  static CHAR                      server_auth[] = szOID_PKIX_KP_SERVER_AUTH;
  LPSTR                            usage         = server_auth;
  ares_bool_t                      ok    = ARES_FALSE;

  memset(&chainpara, 0, sizeof(chainpara));
  chainpara.cbSize                                    = sizeof(chainpara);
  chainpara.RequestedUsage.dwType                     = USAGE_MATCH_TYPE_AND;
  chainpara.RequestedUsage.Usage.cUsageIdentifier     = 1;
  chainpara.RequestedUsage.Usage.rgpszUsageIdentifier = &usage;

  /* Verification never does network I/O: CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL
   * keeps chain building from fetching missing intermediates (AIA) or roots
   * (automatic root update), like the OpenSSL backend.  The server must send
   * its full chain.  CERT_CHAIN_CACHE_END_CERT only helps the shared default
   * engine; the engine for supplied CAs is per verification. */
  if (!CertGetCertificateChain(engine, cert, NULL, cert->hCertStore, &chainpara,
                               CERT_CHAIN_CACHE_END_CERT |
                                 CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL,
                               NULL, &chain)) {
    goto done;
  }

  memset(&sslpara, 0, sizeof(sslpara));
  sslpara.cbSize         = sizeof(sslpara);
  sslpara.dwAuthType     = AUTHTYPE_SERVER;
  sslpara.pwszServerName = wname; /* NULL => skip name check (chain-only) */

  memset(&polpara, 0, sizeof(polpara));
  polpara.cbSize            = sizeof(polpara);
  polpara.pvExtraPolicyPara = &sslpara;

  memset(&polstatus, 0, sizeof(polstatus));
  polstatus.cbSize = sizeof(polstatus);

  if (!CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain, &polpara,
                                        &polstatus)) {
    goto done;
  }

  ok = (polstatus.dwError == 0) ? ARES_TRUE : ARES_FALSE;

done:
  if (chain != NULL) {
    CertFreeCertificateChain(chain);
  }
  return ok;
}

/* Compares one subjectAltName entry of the requested type with arg */
typedef ares_bool_t (*schan_san_match_t)(const CERT_ALT_NAME_ENTRY *entry,
                                         const void                *arg);

/* Whether match() accepts one of the certificate's subjectAltName entries of
 * the given type (CERT_ALT_NAME_*).  Fails closed on a missing extension or
 * decode error. */
static ares_bool_t schan_cert_find_san(PCCERT_CONTEXT cert, DWORD type,
                                       schan_san_match_t match, const void *arg)
{
  CERT_ALT_NAME_INFO *alt     = NULL;
  DWORD               alt_len = 0;
  DWORD               i;
  ares_bool_t         matched = ARES_FALSE;
  PCERT_EXTENSION     ext =
    CertFindExtension(szOID_SUBJECT_ALT_NAME2, cert->pCertInfo->cExtension,
                      cert->pCertInfo->rgExtension);

  if (ext == NULL ||
      !CryptDecodeObjectEx(X509_ASN_ENCODING, X509_ALTERNATE_NAME,
                           ext->Value.pbData, ext->Value.cbData,
                           CRYPT_DECODE_ALLOC_FLAG, NULL, &alt, &alt_len) ||
      alt == NULL) {
    return ARES_FALSE;
  }

  for (i = 0; i < alt->cAltEntry && !matched; i++) {
    /* rgAltEntry has cAltEntry entries */
    const CERT_ALT_NAME_ENTRY *e = ARES_UNSAFE_BUFFERS(&alt->rgAltEntry[i]);

    if (e->dwAltNameChoice == type) {
      matched = match(e, arg);
    }
  }

  LocalFree(alt);
  return matched;
}

/* Match the server's binary IP address (a struct ares_addr) against a
 * subjectAltName iPAddress entry (RFC 9525 sections 6.4 and 7.4): exact 4-byte
 * IPv4 or 16-byte IPv6 match only. */
static ares_bool_t schan_san_matches_ip(const CERT_ALT_NAME_ENTRY *entry,
                                        const void                *arg)
{
  size_t               iplen;
  const unsigned char *ip = ares_addr_bytes(arg, &iplen);

  if (ip == NULL) {
    return ARES_FALSE; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  return (entry->IPAddress.pbData != NULL &&
          (size_t)entry->IPAddress.cbData == iplen &&
          memcmp(entry->IPAddress.pbData, ip, iplen) == 0)
           ? ARES_TRUE
           : ARES_FALSE;
}

/* Match the authentication name (a string) against a subjectAltName dNSName
 * entry */
static ares_bool_t schan_san_matches_dnsname(const CERT_ALT_NAME_ENTRY *entry,
                                             const void                *arg)
{
  char name[256]; /* longer than any valid hostname */

  /* Fails if the entry is too long, which can't match then */
  if (entry->pwszDNSName == NULL ||
      WideCharToMultiByte(CP_UTF8, 0, entry->pwszDNSName, -1, name,
                          (int)sizeof(name), NULL, NULL) == 0) {
    return ARES_FALSE;
  }

  return ares_str_dnsname_match(name, arg);
}

static ares_conn_err_t schan_verify_cert(ares_tls_t *tls)
{
  SECURITY_STATUS  ss;
  PCCERT_CONTEXT   cert      = NULL;
  HCERTCHAINENGINE engine    = NULL;
  LPWSTR           wname     = NULL;
  ares_conn_err_t  rv        = ARES_CONN_ERR_SECURITY;
  const char      *auth_name = ares_tls_conn_auth_name(tls->conn);

  ss =
    QueryContextAttributes(&tls->ctxt, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &cert);
  if (ss != SEC_E_OK || cert == NULL) {
    return ARES_CONN_ERR_SECURITY;
  }

  if (auth_name != NULL) {
    /* CP_UTF8, not the locale-dependent CP_ACP (the name is LDH anyway) */
    int wlen = MultiByteToWideChar(CP_UTF8, 0, auth_name, -1, NULL, 0);
    if (wlen > 0) {
      wname = ares_malloc_zero_array((size_t)wlen, sizeof(WCHAR));
      if (wname != NULL) {
        MultiByteToWideChar(CP_UTF8, 0, auth_name, -1, wname, wlen);
      }
    }
    if (wname == NULL) {
      /* Fail closed: a NULL pwszServerName would skip the name check */
      rv = ARES_CONN_ERR_SECURITY;
      goto done;
    }
    /* CERT_CHAIN_POLICY_SSL also accepts the name in the subject CN if there is
     * no dNSName entry, and partial wildcards such as "d*.example.com".
     * Neither identifies a DoT server (RFC 8310 section 8.1, RFC 9525 section
     * 6.3), and the OpenSSL backend refuses both, so require a matching dNSName
     * entry as well. */
    if (!schan_cert_find_san(cert, CERT_ALT_NAME_DNS_NAME,
                             schan_san_matches_dnsname, auth_name)) {
      rv = ARES_CONN_ERR_SECURITY;
      goto done;
    }
  } else if (!schan_cert_find_san(cert, CERT_ALT_NAME_IP_ADDRESS,
                                  schan_san_matches_ip,
                                  &tls->conn->server->addr)) {
    /* Strict without hostname: require an exact SAN iPAddress match before
     * running chain validation with pwszServerName = NULL */
    rv = ARES_CONN_ERR_SECURITY;
    goto done;
  }

  /* System roots first, through the default chain engine (roots already in
   * the store only: see schan_verify_chain()) */
  if (!tls->ctx->ca_exclusive && schan_verify_chain(cert, NULL, wname)) {
    rv = ARES_CONN_ERR_SUCCESS;
    goto done;
  }

  /* Supplied CAs may be trusted in addition to the system roots.  One engine
   * can't do both (hExclusiveRoot is the only trust; rghAdditionalStore never
   * supplies trust), so try a second engine whose exclusive roots they are. */
  if (tls->ctx->ca_store != NULL) {
    CERT_CHAIN_ENGINE_CONFIG cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.cbSize         = sizeof(cfg);
    cfg.hExclusiveRoot = tls->ctx->ca_store;
    if (!CertCreateCertificateChainEngine(&cfg, &engine)) {
      /* Fail closed */
      engine = NULL;
      rv     = ARES_CONN_ERR_SECURITY;
      goto done;
    }
    if (schan_verify_chain(cert, engine, wname)) {
      rv = ARES_CONN_ERR_SUCCESS;
    }
  }

done:
  ares_free(wname);
  if (engine != NULL) {
    CertFreeCertificateChainEngine(engine);
  }
  if (cert != NULL) {
    CertFreeCertificateContext(cert);
  }
  return rv;
}

/* Some SDKs guard these behind newer feature levels; the values are fixed by
 * the TLS wire protocol. */
#  ifndef TLS1_ALERT_FATAL
#    define TLS1_ALERT_FATAL 2
#  endif
#  ifndef TLS1_ALERT_BAD_CERTIFICATE
#    define TLS1_ALERT_BAD_CERTIFICATE 42
#  endif

/* Queue an SSPI-allocated output buffer that holds a record (and free it).
 * Returns ARES_TRUE only if it held one and it was queued. */
static ares_bool_t schan_queue_record(ares_tls_t *tls, const SecBuffer *sb)
{
  if (sb->cbBuffer == 0 || sb->pvBuffer == NULL) {
    return ARES_FALSE;
  }
  return schan_queue_output(tls, sb);
}

/* Apply a control token (an alert, or SCHANNEL_SHUTDOWN for close_notify) to
 * the context and queue the record Schannel generates for it.  Returns
 * ARES_TRUE if a record was queued. */
static ares_bool_t schan_queue_control_token(ares_tls_t *tls, void *token,
                                             unsigned long token_len)
{
  SecBuffer     inbuf[1];
  SecBufferDesc indesc;
  SecBuffer     outbuf[2];
  SecBufferDesc outdesc;
  unsigned long ret_flags = 0;
  ares_bool_t   queued;
  char          target[ARES_SCHAN_TARGET_LEN];

  inbuf[0].BufferType = SECBUFFER_TOKEN;
  inbuf[0].pvBuffer   = token;
  inbuf[0].cbBuffer   = token_len;
  indesc.ulVersion    = SECBUFFER_VERSION;
  indesc.cBuffers     = 1;
  indesc.pBuffers     = inbuf;

  if (ApplyControlToken(&tls->ctxt, &indesc) != SEC_E_OK) {
    return ARES_FALSE;
  }

  outbuf[0].BufferType = SECBUFFER_TOKEN;
  outbuf[0].pvBuffer   = NULL;
  outbuf[0].cbBuffer   = 0;
  outbuf[1].BufferType = SECBUFFER_ALERT;
  outbuf[1].pvBuffer   = NULL;
  outbuf[1].cbBuffer   = 0;
  outdesc.ulVersion    = SECBUFFER_VERSION;
  outdesc.cBuffers     = 2;
  outdesc.pBuffers     = outbuf;

  /* One ISC call turns the applied token into an outbound record */
  (void)InitializeSecurityContextA(
    &tls->ctx->cred, &tls->ctxt, schan_target_name(tls, target),
    ARES_SCHAN_ISC_FLAGS, 0, 0, NULL, 0, NULL, &outdesc, &ret_flags, NULL);

  /* The record may come back in either buffer */
  queued = schan_queue_record(tls, &outbuf[0]);
  if (outbuf[1].BufferType == SECBUFFER_ALERT &&
      schan_queue_record(tls, &outbuf[1])) {
    queued = ARES_TRUE;
  }
  return queued;
}

/* Best effort fatal alert for a locally-detected failure (our manual
 * certificate rejection, after Schannel's handshake completed) */
static void schan_send_alert(ares_tls_t *tls, DWORD alert_number)
{
  SCHANNEL_ALERT_TOKEN token;

  memset(&token, 0, sizeof(token));
  token.dwTokenType   = SCHANNEL_ALERT;
  token.dwAlertType   = TLS1_ALERT_FATAL;
  token.dwAlertNumber = alert_number;

  (void)schan_queue_control_token(tls, &token, (unsigned long)sizeof(token));
  (void)schan_flush(tls);
}

static ares_conn_err_t schan_finish_handshake(ares_tls_t *tls)
{
  SECURITY_STATUS ss;
  ares_conn_err_t verr;

  ss =
    QueryContextAttributes(&tls->ctxt, SECPKG_ATTR_STREAM_SIZES, &tls->sizes);
  if (ss != SEC_E_OK) {
    tls->state = ARES_TLS_STATE_ERROR;
    return ARES_CONN_ERR_CONNRESET;
  }

  /* Verify the peer certificate unless opportunistic.  This is the only
   * check needed: a renegotiation, which could present another certificate,
   * is refused (see schan_reneg_must_refuse()). */
  if (tls->verify != ARES_TLS_VERIFY_OPPORTUNISTIC) {
    verr = schan_verify_cert(tls);
    if (verr != ARES_CONN_ERR_SUCCESS) {
      schan_send_alert(tls, TLS1_ALERT_BAD_CERTIFICATE);
      tls->state = ARES_TLS_STATE_ERROR;
      return verr;
    }
  }

#  ifdef ARES_SCHAN_ALPN
  if (tls->conn->flags & ARES_CONN_FLAG_DESIGNATED) {
    SecPkgContext_ApplicationProtocol proto;
    if (QueryContextAttributes(&tls->ctxt, SECPKG_ATTR_APPLICATION_PROTOCOL,
                               &proto) != SEC_E_OK ||
        (proto.ProtoNegoStatus !=
           SecApplicationProtocolNegotiationStatus_None &&
         (proto.ProtoNegoStatus !=
            SecApplicationProtocolNegotiationStatus_Success ||
          proto.ProtoNegoExt != SecApplicationProtocolNegotiationExt_ALPN ||
          proto.ProtocolIdSize == 0 ||
          !ares_tls_alpn_valid(proto.ProtocolId, proto.ProtocolIdSize)))) {
      tls->state = ARES_TLS_STATE_ERROR;
      return ARES_CONN_ERR_SECURITY;
    }
  }
#  endif
  tls->state       = ARES_TLS_STATE_ESTABLISHED;
  tls->hs_complete = ARES_FALSE;
  return ARES_CONN_ERR_SUCCESS;
}

/* Older SDKs (legacy SCHANNEL_CRED path, TLS 1.2 only) don't define this. */
#  ifndef SP_PROT_TLS1_3_CLIENT
#    define SP_PROT_TLS1_3_CLIENT 0x00002000
#  endif

/* Whether a SEC_I_RENEGOTIATE must be refused: anything but a TLS 1.3
 * post-handshake flight.  TLS 1.3 post-handshake messages (NewSessionTicket,
 * KeyUpdate, a CertificateRequest) can't change the server certificate
 * (RFC 8446 section 4.6), so processing them needs no new verification.  A
 * pre-1.3 renegotiation, which a DoT client never needs and which could
 * present another certificate, is refused, and so is a flight whose
 * protocol version can't be determined (fail closed). */
static ares_bool_t schan_reneg_must_refuse(ares_tls_t *tls)
{
  SecPkgContext_ConnectionInfo ci;

  memset(&ci, 0, sizeof(ci));
  if (QueryContextAttributes(&tls->ctxt, SECPKG_ATTR_CONNECTION_INFO, &ci) !=
      SEC_E_OK) {
    return ARES_TRUE;
  }
  return (ci.dwProtocol & SP_PROT_TLS1_3_CLIENT) ? ARES_FALSE : ARES_TRUE;
}

/* ------------------------------------------------------------------------- *
 * Handshake driver
 * ------------------------------------------------------------------------- */

#  ifdef ARES_SCHAN_ALPN
/*! Build the SEC_APPLICATION_PROTOCOLS input offering DNS over TLS as the only
 *  ALPN protocol.
 *
 *  \param[out] len  Length of the input
 *  \return Input to release with ares_free(), or NULL on allocation failure
 */
static unsigned char *schan_alpn_input(size_t *len)
{
  SEC_APPLICATION_PROTOCOLS hdr;
  ares_buf_t               *names = ares_buf_create();
  ares_buf_t               *input = ares_buf_create();
  const unsigned char      *list;
  size_t                    list_len = 0;
  size_t                    list_hdr_len;
  size_t                    hdr_len;

  if (names == NULL || input == NULL ||
      ares_tls_alpn_append(names, ARES_TLS_ALPN_DOT) != ARES_SUCCESS) {
    goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
  }
  list = ares_buf_peek(names, &list_len);

  /* Neither the lengths nor the input include the padding after the list */
  list_hdr_len = offsetof(SEC_APPLICATION_PROTOCOL_LIST, ProtocolList);
  hdr_len = offsetof(SEC_APPLICATION_PROTOCOLS, ProtocolLists) + list_hdr_len;

  memset(&hdr, 0, sizeof(hdr));
  hdr.ProtocolListsSize             = (ULONG)(list_hdr_len + list_len);
  hdr.ProtocolLists[0].ProtoNegoExt = SecApplicationProtocolNegotiationExt_ALPN;
  hdr.ProtocolLists[0].ProtocolListSize = (USHORT)list_len;

  if (ares_buf_append(input, (const unsigned char *)&hdr, hdr_len) !=
        ARES_SUCCESS ||
      ares_buf_append(input, list, list_len) != ARES_SUCCESS) {
    goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  ares_buf_destroy(names);
  return ares_buf_finish_bin(input, len);

fail:
  /* LCOV_EXCL_START: OutOfMemory */
  ares_buf_destroy(names);
  ares_buf_destroy(input);
  return NULL;
  /* LCOV_EXCL_STOP */
}
#  endif

/* Drive the (initial or post-handshake) negotiation using non-blocking socket
 * I/O.  `post` is TRUE when processing a post-handshake flight triggered by
 * SEC_I_RENEGOTIATE from DecryptMessage: on completion it returns SUCCESS
 * without re-validating the certificate or changing the established state. */
static ares_conn_err_t schan_handshake(ares_tls_t *tls, ares_bool_t post)
{
  /* Set when ISC returned SEC_I_MESSAGE_FRAGMENT: the next iteration must
   * re-invoke ISC to emit the next output fragment without waiting to read
   * the server (which would otherwise deadlock on WANTREAD). */
  ares_bool_t fragment_pending = ARES_FALSE;

  /* If the final flight was produced but not yet fully flushed, just finish
   * flushing and complete. */
  if (tls->hs_complete) {
    ares_conn_err_t ferr = schan_hs_flush(tls);
    if (ferr != ARES_CONN_ERR_SUCCESS) {
      return ferr;
    }
    if (post) {
      /* Post-handshake flight done (e.g. a TLS 1.3 NewSessionTicket); reset
       * so the next SEC_I_RENEGOTIATE isn't short-circuited by the guard. */
      tls->hs_complete = ARES_FALSE;
      return ARES_CONN_ERR_SUCCESS;
    }
    return schan_finish_handshake(tls);
  }

  for (;;) {
    SecBuffer       inbuf[2];
    SecBufferDesc   indesc;
    SecBufferDesc  *input = NULL;
    SecBuffer       outbuf[2];
    SecBufferDesc   outdesc;
    SECURITY_STATUS ss;
    unsigned long   ret_flags = 0;
    ares_bool_t     initial   = (tls->have_ctxt ? ARES_FALSE : ARES_TRUE);
    char            target[ARES_SCHAN_TARGET_LEN];
    ares_conn_err_t ferr;
    ares_conn_err_t rerr;
#  ifdef ARES_SCHAN_ALPN
    unsigned char *alpn = NULL;
#  endif

    /* Flush any pending output before generating more */
    ferr = schan_hs_flush(tls);
    if (ferr != ARES_CONN_ERR_SUCCESS) {
      return ferr;
    }

    /* Every non-initial step needs inbound data -- unless we're re-invoking
     * ISC only to emit a further output fragment (no server read). */
    if (!initial && !fragment_pending && tls->enc_in_len == 0) {
      rerr = schan_hs_fill(tls);
      if (rerr != ARES_CONN_ERR_SUCCESS) {
        return rerr;
      }
    }

    if (!initial) {
      inbuf[0].BufferType = SECBUFFER_TOKEN;
      inbuf[0].pvBuffer   = tls->enc_in;
      inbuf[0].cbBuffer   = (unsigned long)tls->enc_in_len;
      inbuf[1].BufferType = SECBUFFER_EMPTY;
      inbuf[1].pvBuffer   = NULL;
      inbuf[1].cbBuffer   = 0;
      indesc.cBuffers     = 2;
      input               = &indesc;
    }
#  ifdef ARES_SCHAN_ALPN
    else if (tls->conn->flags & ARES_CONN_FLAG_DESIGNATED) {
      size_t alpn_len = 0;

      alpn = schan_alpn_input(&alpn_len);
      if (alpn == NULL) {
        return ARES_CONN_ERR_NOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
      }
      inbuf[0].BufferType = SECBUFFER_APPLICATION_PROTOCOLS;
      inbuf[0].pvBuffer   = alpn;
      inbuf[0].cbBuffer   = (ULONG)alpn_len;
      indesc.cBuffers     = 1;
      input               = &indesc;
    }
#  endif
    if (input != NULL) {
      indesc.ulVersion    = SECBUFFER_VERSION;
      indesc.pBuffers     = inbuf;
    }

    outbuf[0].BufferType = SECBUFFER_TOKEN;
    outbuf[0].pvBuffer   = NULL;
    outbuf[0].cbBuffer   = 0;
    /* A SECBUFFER_ALERT output buffer lets Schannel hand back a TLS alert it
     * generated for a handshake-level failure (under ISC_REQ_EXTENDED_ERROR),
     * so it can be written to the peer instead of silently closing. */
    outbuf[1].BufferType = SECBUFFER_ALERT;
    outbuf[1].pvBuffer   = NULL;
    outbuf[1].cbBuffer   = 0;
    outdesc.ulVersion    = SECBUFFER_VERSION;
    outdesc.cBuffers     = 2;
    outdesc.pBuffers     = outbuf;

    ss = InitializeSecurityContextA(
      &tls->ctx->cred, initial ? NULL : &tls->ctxt,
      schan_target_name(tls, target),
      ARES_SCHAN_ISC_FLAGS |
        (tls->use_supplied_creds ? ISC_REQ_USE_SUPPLIED_CREDS : 0),
      0, 0, input, 0, initial ? &tls->ctxt : NULL, &outdesc, &ret_flags, NULL);
#  ifdef ARES_SCHAN_ALPN
    ares_free(alpn);
#  endif

    /* A hard error on the initial call leaves the context handle invalid, so
     * it must not reach DeleteSecurityContext() */
    if (!initial || ss == SEC_E_OK || ss == SEC_I_CONTINUE_NEEDED ||
        ss == SEC_I_MESSAGE_FRAGMENT || ss == SEC_I_INCOMPLETE_CREDENTIALS) {
      tls->have_ctxt = ARES_TRUE;
    }

    if (!schan_queue_output(tls, &outbuf[0])) {
      return ARES_CONN_ERR_NOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    }
    /* A generated alert is flushed by the fatal branch below (best effort) */
    if (outbuf[1].BufferType == SECBUFFER_ALERT) {
      (void)schan_queue_output(tls, &outbuf[1]);
    }

    if (ss == SEC_E_INCOMPLETE_MESSAGE) {
      /* Keep enc_in intact: flush anything queued, then read more */
      ferr = schan_hs_flush(tls);
      if (ferr != ARES_CONN_ERR_SUCCESS) {
        return ferr;
      }
      rerr = schan_hs_fill(tls);
      if (rerr != ARES_CONN_ERR_SUCCESS) {
        return rerr;
      }
      continue;
    }

    if (ss == SEC_E_OK || ss == SEC_I_CONTINUE_NEEDED ||
        ss == SEC_I_MESSAGE_FRAGMENT) {
      /* Consume input, preserving any SECBUFFER_EXTRA remainder */
      if (!initial) {
        schan_enc_in_keep_tail(tls, inbuf[1].BufferType == SECBUFFER_EXTRA
                                      ? (size_t)inbuf[1].cbBuffer
                                      : 0);
      }

      if (ss == SEC_E_OK) {
        tls->hs_complete = ARES_TRUE;
      }

      ferr = schan_hs_flush(tls);
      if (ferr != ARES_CONN_ERR_SUCCESS) {
        return ferr;
      }

      if (ss == SEC_E_OK) {
        if (post) {
          tls->hs_complete = ARES_FALSE;
          return ARES_CONN_ERR_SUCCESS;
        }
        return schan_finish_handshake(tls);
      }

      /* SEC_I_MESSAGE_FRAGMENT: the output token was fragmented -- loop to
       * re-invoke ISC and emit the next fragment without reading the server.
       * SEC_I_CONTINUE_NEEDED: read the server's next flight. */
      fragment_pending =
        (ss == SEC_I_MESSAGE_FRAGMENT) ? ARES_TRUE : ARES_FALSE;
      continue;
    }

    if (ss == SEC_I_INCOMPLETE_CREDENTIALS && !tls->use_supplied_creds) {
      /* The server requested a client certificate, which we don't have:
       * continue anonymously on the same server flight.  A repeat is fatal. */
      tls->use_supplied_creds = ARES_TRUE;
      fragment_pending        = ARES_TRUE; /* re-invoke; no server read */
      continue;
    }

    /* Any other status is fatal.  Best-effort flush of a queued alert (above)
     * so the peer sees why we're closing, then surface the error. */
    (void)schan_flush(tls);
    tls->state = ARES_TLS_STATE_ERROR;
    return schan_map_error(tls, ss);
  }
}

/* ------------------------------------------------------------------------- *
 * Provider entry points
 * ------------------------------------------------------------------------- */

ares_status_t ares_tlsimp_create(ares_tls_t          **tls,
                                 ares_cryptoimp_ctx_t *crypto_ctx,
                                 ares_conn_t          *conn)
{
  ares_tls_t *state;

#  ifndef ARES_SCHAN_ALPN
  /* An older SDK cannot offer and check the designated protocol. */
  if (conn->flags & ARES_CONN_FLAG_DESIGNATED) {
    return ARES_ENOTIMP;
  }
#  endif

  state = ares_malloc_zero(sizeof(*state));
  if (state == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  state->conn    = conn;
  state->ctx     = crypto_ctx;
  state->state   = ARES_TLS_STATE_INIT;
  state->enc_out = ares_buf_create();
  state->dec_in  = ares_buf_create();
  if (state->enc_out == NULL || state->dec_in == NULL) {
    ares_tlsimp_destroy(state); /* LCOV_EXCL_LINE: OutOfMemory */
    return ARES_ENOMEM;         /* LCOV_EXCL_LINE: OutOfMemory */
  }

  state->verify = ares_tls_effective_verify(conn);

  *tls = state;
  return ARES_SUCCESS;
}

void ares_tlsimp_destroy(ares_tls_t *tls)
{
  if (tls == NULL) {
    return;
  }
  if (tls->have_ctxt) {
    DeleteSecurityContext(&tls->ctxt);
  }
  ares_free(tls->enc_in);
  ares_buf_destroy(tls->enc_out);
  ares_buf_destroy(tls->dec_in);
  ares_free(tls);
}

ares_conn_err_t ares_tlsimp_connect(ares_tls_t *tls)
{
  tls->state  = ARES_TLS_STATE_CONNECT;
  tls->flags &= ~((unsigned int)(ARES_TLS_SF_READ | ARES_TLS_SF_WRITE));

  return schan_handshake(tls, ARES_FALSE);
}

/* Process (or resume processing) a post-handshake flight that
 * DecryptMessage() reported with SEC_I_RENEGOTIATE */
static ares_conn_err_t schan_post_handshake(ares_tls_t *tls)
{
  ares_conn_err_t herr;

  tls->in_post_handshake = ARES_TRUE;
  herr                   = schan_handshake(tls, ARES_TRUE);
  if (herr == ARES_CONN_ERR_SUCCESS) {
    tls->in_post_handshake = ARES_FALSE;
  }
  return herr;
}

ares_conn_err_t ares_tlsimp_read(ares_tls_t *tls, unsigned char *buf,
                                 size_t *buf_len)
{
  size_t want;

  /* Serve buffered plaintext first */
  if (ares_buf_len(tls->dec_in) == 0) {
    ares_conn_err_t err = tls->read_err;

    tls->flags &= ~((unsigned int)ARES_TLS_SF_READ);

    /* Resume any in-flight post-handshake negotiation before touching app
     * data */
    if (err == ARES_CONN_ERR_SUCCESS && tls->in_post_handshake) {
      err = schan_post_handshake(tls);
    }

    /* Decrypt all the complete records in enc_in, not only up to the first
     * plaintext: no read event will follow for the others.  Ends with
     * WOULDBLOCK once the next one has to come from the socket. */
    while (err == ARES_CONN_ERR_SUCCESS) {
      SecBuffer       bufs[4];
      SecBufferDesc   desc;
      SECURITY_STATUS ss;
      size_t          i;
      SecBuffer      *pdata;
      SecBuffer      *pextra;

      /* Read on past records without application data, as the socket is always
       * drained, but give up on a server that sends nothing else: nothing on
       * the channel, including timeouts, is processed until this returns.
       * Counted across calls, so sending them slowly does not help. */
      if (tls->nonapp_records > ARES_TLS_MAX_NONAPP_RECORDS) {
        err = ARES_CONN_ERR_CONNRESET;
        break;
      }

      if (tls->enc_in_len == 0) {
        err = schan_read_fill(tls);
        if (err != ARES_CONN_ERR_SUCCESS) {
          break;
        }
      }

      bufs[0].BufferType = SECBUFFER_DATA;
      bufs[0].pvBuffer   = tls->enc_in;
      bufs[0].cbBuffer   = (unsigned long)tls->enc_in_len;
      for (i = 1; i < 4; i++) {
        /* bufs has 4 entries */
        SecBuffer *sb  = ARES_UNSAFE_BUFFERS(&bufs[i]);
        sb->BufferType = SECBUFFER_EMPTY;
        sb->pvBuffer   = NULL;
        sb->cbBuffer   = 0;
      }
      desc.ulVersion = SECBUFFER_VERSION;
      desc.cBuffers  = 4;
      desc.pBuffers  = bufs;

      ss = DecryptMessage(&tls->ctxt, &desc, 0, NULL);

      if (ss == SEC_E_INCOMPLETE_MESSAGE) {
        err = schan_read_fill(tls);
        continue;
      }

      if (ss == SEC_I_CONTEXT_EXPIRED) {
        /* Peer sent close_notify */
        err = ARES_CONN_ERR_CONNCLOSED;
        break;
      }

      if (ss == SEC_I_RENEGOTIATE) {
        /* Both a TLS 1.3 post-handshake message and a pre-1.3 renegotiation,
         * which a DoT client never needs and refuses fail-closed */
        if (schan_reneg_must_refuse(tls)) {
          err = ARES_CONN_ERR_SECURITY;
          break;
        }
        pextra = schan_find_secbuf(&bufs[1], 3, SECBUFFER_EXTRA);
        schan_enc_in_keep_tail(tls,
                               pextra != NULL ? (size_t)pextra->cbBuffer : 0);
        tls->nonapp_records++;
        err = schan_post_handshake(tls);
        continue;
      }

      if (ss != SEC_E_OK) {
        err = schan_map_error(tls, ss);
        break;
      }

      /* Locate decrypted data and any leftover ciphertext */
      pdata  = schan_find_secbuf(&bufs[1], 3, SECBUFFER_DATA);
      pextra = schan_find_secbuf(&bufs[1], 3, SECBUFFER_EXTRA);

      /* Copy plaintext out before we disturb enc_in (SECBUFFER_DATA and
       * SECBUFFER_EXTRA both point inside enc_in). */
      if (pdata != NULL && pdata->cbBuffer > 0 &&
          ares_buf_append(tls->dec_in, pdata->pvBuffer,
                          (size_t)pdata->cbBuffer) != ARES_SUCCESS) {
        err = ARES_CONN_ERR_NOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
        break;                     /* LCOV_EXCL_LINE: OutOfMemory */
      }

      /* The leftover ciphertext is the tail of enc_in */
      schan_enc_in_keep_tail(tls,
                             pextra != NULL ? (size_t)pextra->cbBuffer : 0);

      if (pdata != NULL && pdata->cbBuffer > 0) {
        tls->nonapp_records = 0;
      } else {
        /* Zero-length app record (e.g. a lone ticket already consumed) */
        tls->nonapp_records++;
      }
    }

    if (ares_buf_len(tls->dec_in) == 0) {
      if (err == ARES_CONN_ERR_CONNCLOSED) {
        tls->state = ARES_TLS_STATE_DISCONNECTED;
      } else if (err != ARES_CONN_ERR_WOULDBLOCK) {
        tls->state = ARES_TLS_STATE_ERROR;
      }
      return err;
    }

    /* The plaintext came before a close or an error, so it is still good.  The
     * next call reports that instead of decrypting on. */
    if (err != ARES_CONN_ERR_WOULDBLOCK) {
      tls->read_err = err;
    }
  }

  want = ares_buf_len(tls->dec_in);
  if (want > *buf_len) {
    want = *buf_len;
  }
  /* Can't fail: want is at most what is buffered */
  (void)ares_buf_fetch_bytes(tls->dec_in, buf, want);
  *buf_len = want;
  return ARES_CONN_ERR_SUCCESS;
}

ares_conn_err_t ares_tlsimp_write(ares_tls_t *tls, const unsigned char *buf,
                                  size_t *buf_len)
{
  size_t          consumed = 0;
  ares_conn_err_t ferr;

  tls->flags &= ~((unsigned int)ARES_TLS_SF_WRITE);

  /* Flush any ciphertext left over from a prior partial write first.  Its
   * plaintext (the leading encrypted_prefix_len bytes of buf) was already
   * encrypted on a prior call; only once that ciphertext fully drains are
   * those bytes on the wire. */
  ferr = schan_flush(tls);
  if (ferr == ARES_CONN_ERR_WOULDBLOCK) {
    tls->flags |= ARES_TLS_SF_WRITE_WANTWRITE;
    *buf_len    = 0;
    return ferr;
  }
  if (ferr != ARES_CONN_ERR_SUCCESS) {
    *buf_len = 0; /* consistent post-condition with the WOULDBLOCK branch */
    return ferr;
  }

  /* Resume after the already-encrypted-and-now-flushed prefix; the caller
   * re-presents the identical buffer, so we must not re-encrypt it. */
  consumed = tls->encrypted_prefix_len;

  while (consumed < *buf_len) {
    size_t          chunk = *buf_len - consumed;
    size_t          avail;
    unsigned char  *rec;
    SecBuffer       bufs[4];
    SecBufferDesc   desc;
    SECURITY_STATUS ss;

    if (chunk > tls->sizes.cbMaximumMessage) {
      chunk = tls->sizes.cbMaximumMessage;
    }

    /* Encrypt the record in place in enc_out's free space */
    avail = (size_t)tls->sizes.cbHeader + chunk + (size_t)tls->sizes.cbTrailer;
    rec   = ares_buf_append_start(tls->enc_out, &avail);
    if (rec == NULL) {
      return ARES_CONN_ERR_NOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    }
    /* rec has room for avail bytes, and consumed + chunk is at most *buf_len,
     * the length of buf */
    memcpy(ARES_UNSAFE_BUFFERS(rec + tls->sizes.cbHeader),
           ARES_UNSAFE_BUFFERS(buf + consumed), chunk);

    bufs[0].BufferType = SECBUFFER_STREAM_HEADER;
    bufs[0].pvBuffer   = rec;
    bufs[0].cbBuffer   = tls->sizes.cbHeader;
    bufs[1].BufferType = SECBUFFER_DATA;
    bufs[1].pvBuffer   = ARES_UNSAFE_BUFFERS(rec + tls->sizes.cbHeader);
    bufs[1].cbBuffer   = (unsigned long)chunk;
    bufs[2].BufferType = SECBUFFER_STREAM_TRAILER;
    bufs[2].pvBuffer   = ARES_UNSAFE_BUFFERS(rec + tls->sizes.cbHeader + chunk);
    bufs[2].cbBuffer   = tls->sizes.cbTrailer;
    bufs[3].BufferType = SECBUFFER_EMPTY;
    bufs[3].pvBuffer   = NULL;
    bufs[3].cbBuffer   = 0;
    desc.ulVersion     = SECBUFFER_VERSION;
    desc.cBuffers      = 4;
    desc.pBuffers      = bufs;

    ss = EncryptMessage(&tls->ctxt, 0, &desc, 0);
    if (ss != SEC_E_OK) {
      ares_buf_append_finish(tls->enc_out, 0);
      tls->state = ARES_TLS_STATE_ERROR;
      return schan_map_error(tls, ss);
    }

    /* Header, data and trailer are contiguous; the trailer may have come out
     * shorter than reserved */
    ares_buf_append_finish(tls->enc_out, (size_t)bufs[0].cbBuffer +
                                           (size_t)bufs[1].cbBuffer +
                                           (size_t)bufs[2].cbBuffer);

    /* This chunk's plaintext is now encrypted into enc_out.  Record it so a
     * WOULDBLOCK retry skips it instead of re-encrypting (which would put a
     * duplicate copy on the wire). */
    consumed                  += chunk;
    tls->encrypted_prefix_len  = consumed;

    ferr = schan_flush(tls);
    if (ferr == ARES_CONN_ERR_WOULDBLOCK) {
      tls->flags |= ARES_TLS_SF_WRITE_WANTWRITE;
      /* Report nothing consumed: the caller keeps the full buffer and
       * re-presents it; encrypted_prefix_len tracks the already-encrypted
       * prefix. */
      *buf_len = 0;
      return ferr;
    }
    if (ferr != ARES_CONN_ERR_SUCCESS) {
      return ferr;
    }
  }

  /* Whole buffer encrypted and flushed. */
  *buf_len                  = consumed;
  tls->encrypted_prefix_len = 0;
  return ARES_CONN_ERR_SUCCESS;
}

ares_conn_err_t ares_tlsimp_shutdown(ares_tls_t *tls)
{
  DWORD           token = SCHANNEL_SHUTDOWN;
  ares_conn_err_t ferr;

  tls->state  = ARES_TLS_STATE_SHUTDOWN;
  tls->flags &= ~((unsigned int)(ARES_TLS_SF_READ | ARES_TLS_SF_WRITE));

  /* Flush what enc_out holds first.  If the close_notify was generated by a
   * prior call, that completes the shutdown.  Otherwise it is the rest of an
   * application record whose write returned WOULDBLOCK: the record must be
   * completed before an alert can follow it, as the peer would otherwise
   * parse the alert as the rest of that record (RFC 8446 section 5.1), and
   * the close_notify is generated below. */
  if (ares_buf_len(tls->enc_out) > 0) {
    ferr = schan_hs_flush(tls);
    if (ferr != ARES_CONN_ERR_SUCCESS) {
      return ferr;
    }
  }
  if (tls->close_notify_queued) {
    tls->state = ARES_TLS_STATE_DISCONNECTED;
    return ARES_CONN_ERR_SUCCESS;
  }

  if (schan_queue_control_token(tls, &token, (unsigned long)sizeof(token))) {
    tls->close_notify_queued = ARES_TRUE;
  }

  /* Best-effort: nothing to send if no close_notify could be produced */
  if (!tls->close_notify_queued) {
    tls->state = ARES_TLS_STATE_DISCONNECTED;
    return ARES_CONN_ERR_SUCCESS;
  }

  ferr = schan_hs_flush(tls);
  if (ferr != ARES_CONN_ERR_SUCCESS) {
    return ferr;
  }

  tls->state = ARES_TLS_STATE_DISCONNECTED;
  return ARES_CONN_ERR_SUCCESS;
}

ares_bool_t ares_tlsimp_get_read_pending(ares_tls_t *tls)
{
  /* Not enc_in: ares_tlsimp_read() decrypts it until the next record is
   * incomplete or a post-handshake flight is stalled, and going on with either
   * of these needs the socket */
  return (ares_buf_len(tls->dec_in) > 0 ||
          tls->read_err != ARES_CONN_ERR_SUCCESS)
           ? ARES_TRUE
           : ARES_FALSE;
}

/* Schannel has no client-side early data (0-RTT) primitive.  A zero size makes
 * the connection layer skip early data. */

size_t ares_tlsimp_get_earlydata_size(ares_tls_t *tls)
{
  (void)tls;
  return 0;
}

ares_conn_err_t ares_tlsimp_earlydata_write(ares_tls_t          *tls,
                                            const unsigned char *buf,
                                            size_t              *buf_len)
{
  (void)tls;
  (void)buf;
  (void)buf_len;
  return ARES_CONN_ERR_NOTIMP;
}

ares_bool_t ares_tlsimp_earlydata_accepted(ares_tls_t *tls)
{
  (void)tls;
  return ARES_FALSE;
}

ares_tls_state_t ares_tlsimp_get_state(ares_tls_t *tls)
{
  return tls->state;
}

ares_tls_stateflag_t ares_tlsimp_get_stateflag(ares_tls_t *tls)
{
  return tls->flags;
}

void ares_tlsimp_session_free(void *arg)
{
  /* Schannel resumes sessions through the credential handle; the session
   * cache is unused */
  (void)arg;
}

#endif /* CARES_CRYPTO_SCHANNEL */
