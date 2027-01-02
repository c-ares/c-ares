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

#ifdef CARES_CRYPTO_OPENSSL
#  include <openssl/crypto.h>
#  include <openssl/provider.h>
#  include <openssl/ssl.h>
#  include <openssl/bio.h>
#  include <openssl/pem.h>
#  include <openssl/err.h>
#  include <openssl/x509v3.h> /* X509_CHECK_FLAG_NEVER_CHECK_SUBJECT */

/* The Security framework's trust-anchor enumeration
 * (SecTrustCopyAnchorCertificates()) only exists on macOS.  The embedded
 * Apple platforms (iOS, tvOS, watchOS, visionOS, and Mac Catalyst, all of
 * which set TARGET_OS_IPHONE) don't expose the system anchors to OpenSSL at
 * all, so they use the generic file/directory search below. */
#  ifdef __APPLE__
#    include <TargetConditionals.h>
#    if !TARGET_OS_IPHONE
#      define ARES_OSSL_APPLE_ANCHORS
#      include <Security/Security.h>
#    endif
#  endif
#  ifdef _WIN32
#    include <wincrypt.h>
/* Older SDKs don't define this. */
#    ifndef CERT_DISALLOWED_ENHKEY_USAGE_PROP_ID
#      define CERT_DISALLOWED_ENHKEY_USAGE_PROP_ID 122
#    endif
#  endif
#  if !defined(_WIN32) && defined(HAVE_DIRENT_H)
#    include <dirent.h>
#  endif

/* The server is not verified again when a session is resumed, and every resumed
 * TLS 1.3 connection gets new tickets.  RFC 8446 section 4.6.1 doesn't allow
 * caching a ticket for longer than 7 days, and recommends limiting the total
 * lifetime across such a chain of tickets.  So this counts from the full
 * handshake, not from the last ticket. */
#  define ARES_OSSL_SESSION_LIFETIME_MS ((size_t)7 * 24 * 60 * 60 * 1000)

typedef STACK_OF(X509) ares_ossl_certs_t;

struct ares_cryptoimp_ctx {
  OSSL_LIB_CTX      *libctx;
  OSSL_PROVIDER     *default_provider;
  SSL_CTX           *sslctx;
  BIO_METHOD        *bio_method;
  ares_crypto_ctx_t *crypto; /* Owning channel crypto context */

  /* Client certificate with its private key and the intermediate certificates,
   * all NULL if there is none.  Not set on sslctx, as only some connections may
   * use it. */
  X509              *client_cert;
  EVP_PKEY          *client_key;
  ares_ossl_certs_t *client_chain;
};

struct ares_tls {
  ares_conn_t          *conn;
  ares_cryptoimp_ctx_t *ctx;
  SSL                  *ssl;
  ares_conn_err_t       last_io_error;
  /* Records without application data in a row, see ares_tlsimp_read() */
  size_t                nonapp_records;
  /* Bytes received before the session was established, see
   * ARES_TLS_MAX_HANDSHAKE_BYTES */
  size_t                handshake_bytes;
  /* When sessions from a full handshake on this connection expire, and when
   * the cached session it offered does */
  ares_timeval_t        full_expire;
  ares_timeval_t        resume_expire;
  ares_tls_state_t      state;
  ares_tls_stateflag_t  flags;
};

#  ifndef _WIN32
/*! Whether path exists and its file type is \p type (S_IFREG, S_IFDIR) */
static ares_bool_t ares_ossl_is_file_type(const char *path, mode_t type)
{
#    ifdef HAVE_STAT
  struct stat st;
  if (stat(path, &st) != 0) {
    return ARES_FALSE;
  }
#    else
#      error "Need stat() function for crypto subsystem with OpenSSL."
#    endif
  /* The file type is a field selected by S_IFMT, not independent bits: a
   * socket (S_IFSOCK) has both the S_IFDIR and S_IFREG bits set */
  return ((st.st_mode & S_IFMT) == type) ? ARES_TRUE : ARES_FALSE;
}

static ares_bool_t ares_ossl_is_regular_file(const char *path)
{
  return ares_ossl_is_file_type(path, S_IFREG);
}

static ares_bool_t ares_ossl_is_directory(const char *path)
{
  return ares_ossl_is_file_type(path, S_IFDIR);
}

/*! Load the certificates in one PEM file into the store.
 *  \return ARES_TRUE if at least one certificate (or CRL) was loaded */
static ares_bool_t ares_ossl_load_cafile(X509_STORE   *store,
                                         OSSL_LIB_CTX *libctx, const char *path)
{
  if (!ares_ossl_is_regular_file(path)) {
    return ARES_FALSE;
  }
  /* Reports success only if the file held at least one certificate or CRL */
  if (X509_STORE_load_file_ex(store, path, libctx, NULL) != 1) {
    ERR_clear_error();
    return ARES_FALSE;
  }
  return ARES_TRUE;
}

/*! Load every file in a directory as a PEM file into the store, regardless
 *  of how the files are named.
 *  \return number of files that yielded at least one certificate */
static size_t ares_ossl_load_cadir(X509_STORE *store, OSSL_LIB_CTX *libctx,
                                   const char *path)
{
#    ifdef HAVE_DIRENT_H
  DIR           *dir;
  struct dirent *ent;
  ares_buf_t    *buf   = NULL;
  size_t         count = 0;
  size_t         prefix_len;

  if (!ares_ossl_is_directory(path)) {
    return 0;
  }

  buf = ares_buf_create();
  if (buf == NULL || ares_buf_append_str(buf, path) != ARES_SUCCESS ||
      ares_buf_append_byte(buf, '/') != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: OutOfMemory */
  }
  prefix_len = ares_buf_len(buf);

  dir = opendir(path);
  if (dir == NULL) {
    goto done; /* LCOV_EXCL_LINE: UntestablePath */
  }

  while ((ent = readdir(dir)) != NULL) {
    const unsigned char *fullpath;
    size_t               len;

    if (ares_streq(ent->d_name, ".") || ares_streq(ent->d_name, "..")) {
      continue;
    }

    /* dir + '/' + name + NUL terminator */
    if (ares_buf_truncate(buf, prefix_len) != ARES_SUCCESS ||
        ares_buf_append_str(buf, ent->d_name) != ARES_SUCCESS ||
        ares_buf_append_byte(buf, 0) != ARES_SUCCESS) {
      break; /* LCOV_EXCL_LINE: OutOfMemory */
    }
    fullpath = ares_buf_peek(buf, &len);

    /* Non-regular entries and files without certificates are skipped */
    if (ares_ossl_load_cafile(store, libctx, (const char *)fullpath)) {
      count++;
    }
  }
  closedir(dir);

done:
  ares_buf_destroy(buf);
  return count;
#    else
  /* No portable way to list a directory */
  (void)store;
  (void)libctx;
  (void)path;
  return 0;
#    endif
}

/*! Load trust anchors from the first bundle file in \p files that yields
 *  certificates, else from the first directory in \p dirs that does.  Both
 *  are ':' separated lists.  \return ARES_SUCCESS if anything was loaded,
 *  ARES_ENOTFOUND if nothing was, or ARES_ENOMEM */
static ares_status_t ares_ossl_load_ca_paths(X509_STORE   *store,
                                             OSSL_LIB_CTX *libctx,
                                             const char   *files,
                                             const char   *dirs)
{
  ares_array_t *arr = NULL;
  size_t        i;
  ares_bool_t   loaded = ARES_FALSE;
  ares_status_t status;

  /* Bundle files first: an empty, unhashed or differently-hashed directory
   * earlier in the search must never shadow a usable bundle */
  status = ares_array_strsplit(files, ":", &arr);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }
  for (i = 0; !loaded && i < ares_array_len(arr); i++) {
    loaded = ares_ossl_load_cafile(store, libctx, ares_array_at_str(arr, i));
  }
  ares_array_destroy(arr);
  arr = NULL;

  /* A directory only counts once it actually yielded certificates */
  status = ares_array_strsplit(dirs, ":", &arr);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }
  for (i = 0; !loaded && i < ares_array_len(arr); i++) {
    if (ares_ossl_load_cadir(store, libctx, ares_array_at_str(arr, i)) > 0) {
      loaded = ARES_TRUE;
    }
  }
  ares_array_destroy(arr);

  return loaded ? ARES_SUCCESS : ARES_ENOTFOUND;
}

ares_status_t ares_tlsimp_load_ca_paths(ares_cryptoimp_ctx_t *ctx,
                                        const char *files, const char *dirs)
{
  return ares_ossl_load_ca_paths(SSL_CTX_get_cert_store(ctx->sslctx),
                                 ctx->libctx, files, dirs);
}
#  endif

#  if defined(ARES_OSSL_APPLE_ANCHORS) || defined(_WIN32)
/*! Decode one DER certificate in the private library context and add it to
 *  the store.
 *  \return ARES_TRUE if it was added */
static ares_bool_t ares_ossl_store_add_der(X509_STORE          *store,
                                           OSSL_LIB_CTX        *libctx,
                                           const unsigned char *der, long len)
{
  /* Allocated first so the certificate belongs to libctx; d2i_X509() frees
   * it and clears the pointer on failure */
  X509       *x509  = X509_new_ex(libctx, NULL);
  ares_bool_t added = ARES_FALSE;

  if (x509 == NULL) {
    return ARES_FALSE; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* d2i_X509() advances the pointer it is given; der is a local copy */
  if (d2i_X509(&x509, &der, len) != NULL && X509_STORE_add_cert(store, x509)) {
    added = ARES_TRUE;
  }
  X509_free(x509);
  return added;
}
#  endif

#  if defined(ARES_OSSL_APPLE_ANCHORS)
static ares_status_t ares_ossl_load_caroots(X509_STORE   *store,
                                            OSSL_LIB_CTX *libctx,
                                            ares_bool_t   ignore_env)
{
  CFArrayRef  anchors;
  OSStatus    ret;
  CFIndex     i;
  CFIndex     num;
  size_t      count = 0;

  (void)ignore_env; /* The system store does not depend on it */

  ret = SecTrustCopyAnchorCertificates(&anchors);
  if (ret != errSecSuccess) {
    return ARES_ESERVFAIL; /* LCOV_EXCL_LINE: UntestablePath */
  }

  num = CFArrayGetCount(anchors);
  for (i = 0; i < num; i++) {
    const void       *ptr = CFArrayGetValueAtIndex(anchors, i);
    /* CFArrayGetValueAtIndex() returns const void * because CoreFoundation
     * containers store every element that way, but SecCertificateRef is a
     * non-const pointer type.  The certificate is only read here.  A direct
     * cast would trip -Wcast-qual, so go through an integer, as
     * ares_set_socket_functions.c does. */
    SecCertificateRef cr = (SecCertificateRef)((void *)((size_t)ptr));
    CFDataRef         dref;

    dref = SecCertificateCopyData(cr);
    if (dref == NULL) {
      continue; /* LCOV_EXCL_LINE: UntestablePath */
    }

    /* DER-encoded.  CFDataGetLength() returns a CFIndex, which is a long. */
    if (ares_ossl_store_add_der(store, libctx, CFDataGetBytePtr(dref),
                                CFDataGetLength(dref))) {
      count++;
    }
    CFRelease(dref);
  }
  CFRelease(anchors);

  if (!count) {
    return ARES_ENOTFOUND; /* LCOV_EXCL_LINE: UntestablePath */
  }

  return ARES_SUCCESS;
}

#  elif defined(_WIN32)

/*! Read a list of purposes that Windows keeps in a property of a certificate.
 *  It is encoded like an extended key usage extension.
 *  \param[in]  cert     Certificate
 *  \param[in]  prop_id  Property that holds the list
 *  \param[out] purposes The list, or NULL if there is none.  Free it with
 *                       EXTENDED_KEY_USAGE_free().
 *  \return ARES_FALSE if there is a list that can't be read */
static ares_bool_t ares_ossl_read_purposes(PCCERT_CONTEXT cert, DWORD prop_id,
                                           EXTENDED_KEY_USAGE **purposes)
{
  unsigned char       *buf;
  const unsigned char *der;
  DWORD                len = 0;

  *purposes = NULL;
  if (!CertGetCertificateContextProperty(cert, prop_id, NULL, &len) ||
      len == 0) {
    return ARES_TRUE;
  }

  buf = ares_malloc(len);
  if (buf == NULL) {
    return ARES_FALSE; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* d2i_EXTENDED_KEY_USAGE() advances the pointer it is given */
  der = buf;
  if (CertGetCertificateContextProperty(cert, prop_id, buf, &len)) {
    *purposes = d2i_EXTENDED_KEY_USAGE(NULL, &der, (long)len);
  }
  ares_free(buf);
  if (*purposes == NULL) {
    ERR_clear_error();
    return ARES_FALSE;
  }
  return ARES_TRUE;
}

/*! Whether a list of purposes, which may be NULL, has the given one in it */
static ares_bool_t ares_ossl_has_purpose(const EXTENDED_KEY_USAGE *purposes,
                                         int                       nid)
{
  int i;

  for (i = 0; i < sk_ASN1_OBJECT_num(purposes); i++) {
    if (OBJ_obj2nid(sk_ASN1_OBJECT_value(purposes, i)) == nid) {
      return ARES_TRUE;
    }
  }
  return ARES_FALSE;
}

/*! Whether Windows trusts a root for TLS servers.  It keeps the limits of a
 *  root in properties next to the certificate, which OpenSSL can't see.  Limits
 *  in the certificate's own extensions are left to OpenSSL.  Not checked: dates
 *  after which Windows no longer trusts new certificates of a root, and the
 *  Untrusted Certificates store. */
static ares_bool_t ares_ossl_is_tls_server_root(PCCERT_CONTEXT cert)
{
  EXTENDED_KEY_USAGE *allowed    = NULL;
  EXTENDED_KEY_USAGE *disallowed = NULL;
  DWORD               len        = 0;
  ares_bool_t         trusted    = ARES_FALSE;

  /* Microsoft disables a root by giving it a date (the "Disable" mechanism in
   * the Trusted Root Program's Deprecation Definitions).  Only signatures that
   * were time stamped before it stay valid, so nothing in TLS does. */
  if (CertGetCertificateContextProperty(cert, CERT_DISALLOWED_FILETIME_PROP_ID,
                                        NULL, &len) &&
      len != 0) {
    return ARES_FALSE;
  }

  if (!ares_ossl_read_purposes(cert, CERT_ENHKEY_USAGE_PROP_ID, &allowed)) {
    return ARES_FALSE;
  }

  if (allowed == NULL ||
      ares_ossl_has_purpose(allowed, NID_anyExtendedKeyUsage)) {
    /* Good for every purpose.  Windows then ignores the second list, as
     * observed with CertGetCertificateChain(); it is not documented. */
    trusted = ARES_TRUE;
  } else if (ares_ossl_has_purpose(allowed, NID_server_auth) &&
             ares_ossl_read_purposes(cert, CERT_DISALLOWED_ENHKEY_USAGE_PROP_ID,
                                     &disallowed) &&
             !ares_ossl_has_purpose(disallowed, NID_server_auth)) {
    trusted = ARES_TRUE;
  }

  EXTENDED_KEY_USAGE_free(allowed);
  EXTENDED_KEY_USAGE_free(disallowed);
  return trusted;
}

/*! Load the trust anchors from a Windows certificate store, except for the
 *  roots that Windows doesn't trust for TLS servers.
 *  \return ARES_SUCCESS if anything was loaded, ARES_ENOTFOUND if not */
static ares_status_t ares_ossl_load_ca_store(X509_STORE   *store,
                                             OSSL_LIB_CTX *libctx,
                                             HCERTSTORE    hStore)
{
  PCCERT_CONTEXT pContext = NULL;
  size_t         count    = 0;

  while ((pContext = CertEnumCertificatesInStore(hStore, pContext)) != NULL) {
    if (ares_ossl_is_tls_server_root(pContext) &&
        ares_ossl_store_add_der(store, libctx, pContext->pbCertEncoded,
                                (long)pContext->cbCertEncoded)) {
      count++;
    }
  }

  /* The enumeration freed the last context when it returned NULL */
  return count ? ARES_SUCCESS : ARES_ENOTFOUND;
}

ares_status_t ares_tlsimp_load_ca_store(ares_cryptoimp_ctx_t *ctx, void *hstore)
{
  return ares_ossl_load_ca_store(SSL_CTX_get_cert_store(ctx->sslctx),
                                 ctx->libctx, hstore);
}

static ares_status_t ares_ossl_load_caroots(X509_STORE   *store,
                                            OSSL_LIB_CTX *libctx,
                                            ares_bool_t   ignore_env)
{
  HCERTSTORE    hStore;
  ares_status_t status;

  (void)ignore_env; /* The system store does not depend on it */

  hStore = CertOpenSystemStoreA(0, "ROOT");
  if (hStore == NULL) {
    return ARES_ESERVFAIL; /* LCOV_EXCL_LINE: UntestablePath */
  }

  status = ares_ossl_load_ca_store(store, libctx, hStore);
  CertCloseStore(hStore, 0);
  return status;
}

#  else

/*! Number of objects (certificates and CRLs) loaded into a store */
static size_t ares_ossl_store_count(X509_STORE *store)
{
  STACK_OF(X509_OBJECT) * objs;
  int cnt;

#    if OPENSSL_VERSION_NUMBER >= 0x30300000L
  /* X509_STORE_get0_objects() is deprecated as of OpenSSL 4.0 */
  objs = X509_STORE_get1_objects(store);
  if (objs == NULL) {
    return 0; /* LCOV_EXCL_LINE: OutOfMemory */
  }
  cnt = sk_X509_OBJECT_num(objs);
  sk_X509_OBJECT_pop_free(objs, X509_OBJECT_free);
#    else
  objs = X509_STORE_get0_objects(store);
  cnt  = sk_X509_OBJECT_num(objs);
#    endif
  return cnt > 0 ? (size_t)cnt : 0;
}

static ares_status_t ares_ossl_load_caroots(X509_STORE   *store,
                                            OSSL_LIB_CTX *libctx,
                                            ares_bool_t   ignore_env)
{
  /* CA bundles, tried in order; the first one that yields certificates
   * wins.  A bundle is a single file with the complete set, so it is far
   * cheaper to load than a directory and is preferred. */
  static const char cafiles[] =
    "/etc/ssl/certs/ca-certificates.crt" /* Debian, Ubuntu, Arch, Alpine */
    ":/etc/pki/tls/certs/ca-bundle.crt"  /* Fedora, RHEL, CentOS */
    ":/etc/pki/tls/cert.pem"             /* Fedora, RHEL (link to above) */
    ":/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem" /* RHEL 7+ */
    ":/etc/ssl/ca-bundle.pem"                            /* openSUSE */
    ":/etc/ssl/cert.pem"                       /* OpenBSD, FreeBSD, Alpine */
    ":/usr/local/share/certs/ca-root-nss.crt"  /* FreeBSD ca_root_nss */
    ":/usr/share/ssl/certs/ca-bundle.crt"      /* old RHEL */
    ":/etc/pki/tls/certs/ca-bundle.trust.crt"; /* old RHEL */
  /* Certificate directories, only used when no bundle was found.  Each file
   * is loaded individually: Android names its files by the legacy (pre
   * OpenSSL 1.0) subject hash, which OpenSSL's hashed-directory lookup can't
   * find, and an unhashed directory would never match at all. */
  static const char cadirs[] =
    "/etc/ssl/certs"
    ":/apex/com.android.conscrypt/cacerts" /* Android 14+ (updatable) */
    ":/system/etc/security/cacerts";       /* Android before 14 */
  size_t before;

  /* OpenSSL's own defaults first (SSL_CERT_FILE and SSL_CERT_DIR, which
   * ARES_FLAG_NOENV turns off, and OPENSSLDIR).
   * This always reports success and the directory part is a lazy lookup, so
   * judge it by whether any certificate was actually loaded. */
  before = ares_ossl_store_count(store);
  if (ignore_env) {
    /* The same built-in locations, without the variables that override them */
    (void)ares_ossl_load_cafile(store, libctx, X509_get_default_cert_file());
    (void)X509_STORE_load_path(store, X509_get_default_cert_dir());
  } else {
    (void)X509_STORE_set_default_paths_ex(store, libctx, NULL);
  }
  ERR_clear_error();
  if (ares_ossl_store_count(store) > before) {
    return ARES_SUCCESS;
  }

  /* The search below is for an OpenSSL whose built-in locations don't match
   * the system.  It must not add to trust anchors chosen through the
   * environment: nothing being loaded yet can also mean a directory, which is
   * only read on lookup, or an unusable file. */
  if (!ignore_env && (ares_getenv(X509_get_default_cert_file_env()) != NULL ||
                      ares_getenv(X509_get_default_cert_dir_env()) != NULL)) {
    return ARES_ENOTFOUND;
  }

  return ares_ossl_load_ca_paths(store, libctx, cafiles, cadirs);
}
#  endif

/*! Decode one certificate found by ares_tls_pem_next_cert().
 *  \return ARES_SUCCESS, ARES_EBADSTR if it can't be decoded, or ARES_ENOMEM */
static ares_status_t ares_ossl_pem_cert(OSSL_LIB_CTX        *libctx,
                                        const unsigned char *block,
                                        size_t block_len, X509 **cert)
{
  /* Allocated first so the certificate belongs to the private library
   * context.  A failed decode frees it and clears the pointer. */
  X509         *x509   = X509_new_ex(libctx, NULL);
  BIO          *bio    = BIO_new_mem_buf(block, (int)block_len);
  ares_status_t status = ARES_SUCCESS;

  if (x509 == NULL || bio == NULL) {
    X509_free(x509);    /* LCOV_EXCL_LINE: OutOfMemory */
    BIO_free(bio);      /* LCOV_EXCL_LINE: OutOfMemory */
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }
  if (PEM_read_bio_X509(bio, &x509, NULL, NULL) == NULL) {
    status = ARES_EBADSTR;
  }
  BIO_free(bio);

  *cert = x509;
  return status;
}

/*! Add the PEM certificates to the store.  Sets count to the number added. */
static ares_status_t ares_ossl_store_add_pem(X509_STORE          *store,
                                             OSSL_LIB_CTX        *libctx,
                                             const unsigned char *pem,
                                             size_t len, size_t *count)
{
  ares_buf_t          *buf;
  const unsigned char *block     = NULL;
  size_t               block_len = 0;
  ares_status_t        status    = ARES_SUCCESS;

  /* A memory BIO takes an int length */
  if (len > INT_MAX) {
    return ARES_EFORMERR;
  }

  buf = ares_buf_create_const(pem, len);
  if (buf == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  while (ares_tls_pem_next_cert(buf, &block, &block_len)) {
    X509 *x509 = NULL;

    status = ares_ossl_pem_cert(libctx, block, block_len, &x509);
    if (status == ARES_ENOMEM) {
      break; /* LCOV_EXCL_LINE: OutOfMemory */
    }
    if (status == ARES_SUCCESS && X509_STORE_add_cert(store, x509)) {
      (*count)++;
    }
    X509_free(x509);
    status = ARES_SUCCESS;
  }
  ERR_clear_error();
  ares_buf_destroy(buf);

  return status;
}

ares_status_t ares_tlsimp_set_cadata(ares_cryptoimp_ctx_t *ctx,
                                     const unsigned char *pem, size_t len,
                                     ares_bool_t exclusive, size_t *count)
{
  ares_status_t status;
  X509_STORE   *store;

  *count = 0;

  /* Certificates can't be taken out of a store.  Fill a new one and replace the
   * current one when nothing can fail any more, so that a failed call doesn't
   * change anything. */
  store = X509_STORE_new();
  if (store == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  if (pem != NULL) {
    status = ares_ossl_store_add_pem(store, ctx->libctx, pem, len, count);
    if (status != ARES_SUCCESS || *count == 0) {
      /* Keep the current store */
      X509_STORE_free(store);
      return status;
    }
  }

  if (!exclusive) {
    /* Missing system roots are not fatal, see ares_cryptoimp_ctx_init() */
    (void)ares_ossl_load_caroots(store, ctx->libctx,
                                 ares_crypto_ctx_get_ignore_env(ctx->crypto));
  }

  /* Takes ownership of the new store and releases the previous one */
  SSL_CTX_set_cert_store(ctx->sslctx, store);

  return ARES_SUCCESS;
}

/*! Decode the client certificate and the intermediate certificates after it.
 *  Unlike a CA certificate, one that can't be decoded is not skipped.  The
 *  server would get another certificate than intended, or an incomplete
 *  chain. */
static ares_status_t ares_ossl_client_certs(OSSL_LIB_CTX        *libctx,
                                            const unsigned char *pem,
                                            size_t len, X509 **cert,
                                            ares_ossl_certs_t **chain)
{
  ares_buf_t          *buf;
  const unsigned char *block     = NULL;
  size_t               block_len = 0;
  ares_status_t        status    = ARES_SUCCESS;

  /* A memory BIO takes an int length */
  if (len > INT_MAX) {
    return ARES_EFORMERR;
  }

  buf    = ares_buf_create_const(pem, len);
  *chain = sk_X509_new_null();
  if (buf == NULL || *chain == NULL) {
    ares_buf_destroy(buf); /* LCOV_EXCL_LINE: OutOfMemory */
    return ARES_ENOMEM;    /* LCOV_EXCL_LINE: OutOfMemory */
  }

  while (status == ARES_SUCCESS &&
         ares_tls_pem_next_cert(buf, &block, &block_len)) {
    X509 *x509 = NULL;

    status = ares_ossl_pem_cert(libctx, block, block_len, &x509);
    if (status != ARES_SUCCESS) {
      break;
    }
    if (*cert == NULL) {
      *cert = x509;
    } else if (sk_X509_push(*chain, x509) <= 0) {
      X509_free(x509);      /* LCOV_EXCL_LINE: OutOfMemory */
      status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }
  ares_buf_destroy(buf);

  if (status == ARES_SUCCESS && *cert == NULL) {
    status = ARES_EBADSTR;
  }
  return status;
}

typedef struct {
  const char *password; /* NULL if there is none */
} ares_ossl_password_t;

/* Without a callback of its own, OpenSSL asks for the password of an encrypted
 * key on the terminal */
static int ares_ossl_password_cb(char *buf, int size, int rwflag, void *arg)
{
  const ares_ossl_password_t *pw  = arg;
  size_t                      len = ares_strlen(pw->password);

  (void)rwflag;
  if (pw->password == NULL || size < 0 || len > (size_t)size) {
    return -1;
  }
  memcpy(buf, pw->password, len);
  return (int)len;
}

static ares_status_t ares_ossl_client_key(OSSL_LIB_CTX        *libctx,
                                          const unsigned char *pem, size_t len,
                                          const char *password, EVP_PKEY **key)
{
  ares_ossl_password_t pw;
  BIO                 *bio;

  if (len > INT_MAX) {
    return ARES_EFORMERR;
  }

  bio = BIO_new_mem_buf(pem, (int)len);
  if (bio == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  pw.password = password;
  *key = PEM_read_bio_PrivateKey_ex(bio, NULL, ares_ossl_password_cb, &pw,
                                    libctx, NULL);
  BIO_free(bio);
  return *key == NULL ? ARES_EBADSTR : ARES_SUCCESS;
}

static void ares_ossl_clear_client_cert(ares_cryptoimp_ctx_t *ctx)
{
  X509_free(ctx->client_cert);
  ctx->client_cert = NULL;
  /* OpenSSL overwrites the private key before it frees the memory */
  EVP_PKEY_free(ctx->client_key);
  ctx->client_key = NULL;
  sk_X509_pop_free(ctx->client_chain, X509_free);
  ctx->client_chain = NULL;
}

ares_status_t ares_tlsimp_set_client_cert(ares_cryptoimp_ctx_t *ctx,
                                          const unsigned char  *cert,
                                          size_t                cert_len,
                                          const unsigned char  *key,
                                          size_t key_len, const char *password)
{
  ares_status_t      status;
  SSL               *ssl   = NULL;
  X509              *x509  = NULL;
  EVP_PKEY          *pkey  = NULL;
  ares_ossl_certs_t *chain = NULL;

  if (cert == NULL) {
    ares_ossl_clear_client_cert(ctx);
    return ARES_SUCCESS;
  }

  status = ares_ossl_client_certs(ctx->libctx, cert, cert_len, &x509, &chain);
  if (status != ARES_SUCCESS) {
    goto done;
  }
  status = ares_ossl_client_key(ctx->libctx, key, key_len, password, &pkey);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  /* Try it out, so that an unusable certificate is reported here and doesn't
   * fail each connection: the key may belong to another certificate, or be too
   * weak for the security level */
  ssl = SSL_new(ctx->sslctx);
  if (ssl == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }
  if (SSL_use_cert_and_key(ssl, x509, pkey, chain, 1) != 1) {
    status = ARES_EBADSTR;
    goto done;
  }

  ares_ossl_clear_client_cert(ctx);
  ctx->client_cert  = x509;
  ctx->client_key   = pkey;
  ctx->client_chain = chain;
  x509              = NULL;
  pkey              = NULL;
  chain             = NULL;

done:
  ERR_clear_error();
  SSL_free(ssl);
  X509_free(x509);
  EVP_PKEY_free(pkey);
  sk_X509_pop_free(chain, X509_free);
  return status;
}

ares_bool_t ares_tlsimp_has_client_cert(const ares_cryptoimp_ctx_t *ctx)
{
  return ctx->client_cert != NULL ? ARES_TRUE : ARES_FALSE;
}

/*! Copy a certificate into another library context */
static X509 *ares_ossl_dup_cert(OSSL_LIB_CTX *libctx, const X509 *cert)
{
  X509                *copy = X509_new_ex(libctx, NULL);
  unsigned char       *der  = NULL;
  const unsigned char *ptr;
  int                  len = i2d_X509(cert, &der);

  if (len > 0) {
    ptr = der;
    /* Frees copy and clears the pointer on failure */
    (void)d2i_X509(&copy, &ptr, len);
    OPENSSL_free(der);
  }
  return copy;
}

/*! Copy a private key into another library context */
static EVP_PKEY *ares_ossl_dup_key(OSSL_LIB_CTX *libctx, const EVP_PKEY *key)
{
  EVP_PKEY            *copy = NULL;
  unsigned char       *der  = NULL;
  const unsigned char *ptr;
  int                  len = i2d_PrivateKey(key, &der);

  if (len > 0) {
    ptr  = der;
    copy = d2i_AutoPrivateKey_ex(NULL, &ptr, len, libctx, NULL);
    OPENSSL_clear_free(der, (size_t)len);
  }
  return copy;
}

ares_status_t ares_tlsimp_dup_client_cert(ares_cryptoimp_ctx_t       *dest,
                                          const ares_cryptoimp_ctx_t *src)
{
  ares_status_t status = ARES_ENOMEM;
  int           i;

  /* Not shared by reference: the objects belong to the library context of src,
   * which may be destroyed first */
  dest->client_cert  = ares_ossl_dup_cert(dest->libctx, src->client_cert);
  dest->client_key   = ares_ossl_dup_key(dest->libctx, src->client_key);
  dest->client_chain = sk_X509_new_null();
  if (dest->client_cert == NULL || dest->client_key == NULL ||
      dest->client_chain == NULL) {
    goto done; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  for (i = 0; i < sk_X509_num(src->client_chain); i++) {
    X509 *x509 =
      ares_ossl_dup_cert(dest->libctx, sk_X509_value(src->client_chain, i));
    if (x509 == NULL || sk_X509_push(dest->client_chain, x509) <= 0) {
      X509_free(x509); /* LCOV_EXCL_LINE: OutOfMemory */
      goto done;       /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }
  status = ARES_SUCCESS;

done:
  ERR_clear_error();
  if (status != ARES_SUCCESS) {
    ares_ossl_clear_client_cert(dest); /* LCOV_EXCL_LINE: OutOfMemory */
  }
  return status;
}

void ares_cryptoimp_cleanse(void *ptr, size_t len)
{
  OPENSSL_cleanse(ptr, len);
}

void ares_cryptoimp_ctx_destroy(ares_cryptoimp_ctx_t *ctx)
{
  if (ctx == NULL) {
    return;
  }
  ares_ossl_clear_client_cert(ctx);
  BIO_meth_free(ctx->bio_method);
  SSL_CTX_free(ctx->sslctx);
  if (ctx->default_provider != NULL) {
    OSSL_PROVIDER_unload(ctx->default_provider);
  }
  OSSL_LIB_CTX_free(ctx->libctx);
  ares_free(ctx);
}

void ares_cryptoimp_thread_cleanup(ares_cryptoimp_ctx_t *ctx)
{
  /* Per-thread state tied to a non-default OSSL_LIB_CTX is not released
   * automatically on thread exit */
  OPENSSL_thread_stop_ex(ctx->libctx);
}

static int ares_ossl_bio_read_ex(BIO *b, char *buf, size_t len,
                                 size_t *readbytes)
{
  ares_tls_t *tls = BIO_get_data(b);
  BIO_clear_retry_flags(b);

  /* SSL_connect() only returns once the handshake needs something it doesn't
   * have, so a server that keeps sending messages OpenSSL skips would keep it
   * from returning.  Only failing the read ends it. */
  if (tls->state != ARES_TLS_STATE_ESTABLISHED &&
      tls->handshake_bytes >= ARES_TLS_MAX_HANDSHAKE_BYTES) {
    tls->last_io_error = ARES_CONN_ERR_CONNRESET;
    return 0;
  }

  tls->last_io_error = ares_conn_read_raw(tls->conn, buf, len, readbytes);
  if (tls->last_io_error == ARES_CONN_ERR_SUCCESS) {
    if (tls->state != ARES_TLS_STATE_ESTABLISHED) {
      tls->handshake_bytes += *readbytes;
    }
    return 1;
  }

  if (tls->last_io_error == ARES_CONN_ERR_WOULDBLOCK) {
    /* Error is non-fatal, set the reason as need to retry read events */
    BIO_set_retry_read(b);
  }

  return 0;
}

/* The classic BIO write callback rather than the _ex one, so that a fatal
 * transport error can be reported as -1: the OpenSSL 3.2 to 3.6 record layer
 * treats a BIO_write() of 0 without a retry flag -- all an _ex callback can
 * report -- as success, so a failed write would be reported as sent and the
 * failure only noticed on the next one. */
static int ares_ossl_bio_write(BIO *b, const char *buf, int len)
{
  ares_tls_t *tls     = BIO_get_data(b);
  size_t      written = 0;
  /* A stale retry bit from a prior WOULDBLOCK would turn a fatal error below
   * into SSL_ERROR_WANT_WRITE.  BIO_write() never passes a negative len. */
  BIO_clear_retry_flags(b);

  tls->last_io_error =
    ares_conn_write_raw(tls->conn, buf, (size_t)len, &written);
  if (tls->last_io_error == ARES_CONN_ERR_SUCCESS) {
    return (int)written;
  }

  if (tls->last_io_error == ARES_CONN_ERR_WOULDBLOCK) {
    /* Error is non-fatal, set the reason as need to retry write events */
    BIO_set_retry_write(b);
  }

  return -1;
}

static long ares_ossl_bio_ctrl(BIO *b, int cmd, long num, void *ptr)
{
  (void)b;
  (void)num;
  (void)ptr;
  /* The TLS layer flushes its transport BIO; nothing else is supported */
  return cmd == BIO_CTRL_FLUSH ? 1 : 0;
}

static int ares_ossl_bio_create(BIO *b)
{
  /* BIO_new() zeroes the data pointer and flags */
  BIO_set_init(b, 1);
  return 1;
}

static BIO_METHOD *ares_ossl_create_bio_method(void)
{
  BIO_METHOD *bio_method;

  /* A fixed type, not BIO_get_new_index(): OpenSSL hands out only ~127
   * dynamic indices per process and never returns them.  The type is only a
   * label; it does not affect dispatch. */
  bio_method = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "c-ares tls io glue");
  if (bio_method == NULL) {
    return NULL; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  BIO_meth_set_write(bio_method, ares_ossl_bio_write);
  BIO_meth_set_read_ex(bio_method, ares_ossl_bio_read_ex);
  BIO_meth_set_ctrl(bio_method, ares_ossl_bio_ctrl);
  BIO_meth_set_create(bio_method, ares_ossl_bio_create);

  return bio_method;
}

static int ares_ossl_sslsess_new_cb(SSL *ssl, SSL_SESSION *sess)
{
  /* Set by ares_tlsimp_create() before any handshake can run */
  ares_tls_t *tls = SSL_get_app_data(ssl);

  /* A ticket issued on a resumed connection doesn't extend the lifetime */
  if (ares_tls_session_insert(tls->ctx->crypto, tls->conn, sess,
                              SSL_session_reused(ssl)
                                ? &tls->resume_expire
                                : &tls->full_expire) != ARES_SUCCESS) {
    return 0; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  return 1;
}

static void ares_ossl_sslsess_remove_cb(SSL_CTX *ctx, SSL_SESSION *sess)
{
  ares_cryptoimp_ctx_t *crypto_ctx = SSL_CTX_get_app_data(ctx);

  ares_tls_session_remove(crypto_ctx->crypto, sess);
}

ares_status_t ares_cryptoimp_ctx_init(ares_cryptoimp_ctx_t **ctx,
                                      ares_crypto_ctx_t     *crypto)
{
  ares_status_t status;

  *ctx = ares_malloc_zero(sizeof(**ctx));
  if (*ctx == NULL) {
    return ARES_ENOMEM;
  }

  (*ctx)->crypto = crypto;

  /* A private library context isolates c-ares from the host application's
   * OpenSSL configuration.  Accepted tradeoffs: only the "default" provider is
   * loaded, so openssl.cnf and system providers (notably FIPS) do not apply;
   * and each thread that used it must call OPENSSL_thread_stop_ex() before it
   * is freed (see ares_cryptoimp_thread_cleanup(), done on the event thread).
   * Switch to the default (NULL) library context if FIPS is required. */
  (*ctx)->libctx = OSSL_LIB_CTX_new();
  if ((*ctx)->libctx == NULL) {
    /* Also fails when the process runs out of pthread keys: OpenSSL before
     * 3.6 takes three per library context, and musl allows only 128 */
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: UntestablePath */
    goto done;            /* LCOV_EXCL_LINE: UntestablePath */
  }
  (*ctx)->default_provider = OSSL_PROVIDER_load((*ctx)->libctx, "default");
  if ((*ctx)->default_provider == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }

  (*ctx)->sslctx = SSL_CTX_new_ex((*ctx)->libctx, NULL, TLS_client_method());
  if ((*ctx)->sslctx == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* Missing trust anchors are not fatal (minimal containers often have none):
   * a connection that needs verification fails at connect time instead */
  (void)ares_ossl_load_caroots(SSL_CTX_get_cert_store((*ctx)->sslctx),
                               (*ctx)->libctx,
                               ares_crypto_ctx_get_ignore_env(crypto));

  SSL_CTX_set_app_data((*ctx)->sslctx, *ctx);
  SSL_CTX_set_min_proto_version((*ctx)->sslctx, TLS1_2_VERSION);
  /* Resumption is managed by c-ares' own session cache; OpenSSL's internal
   * store would retain every session and evict c-ares entries on timeout.  The
   * new/remove callbacks still fire with the store off. */
  SSL_CTX_set_session_cache_mode(
    (*ctx)->sslctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL_STORE);
  /* Level 2 (112-bit).  Level 3 disables session tickets, and so 0-RTT, and
   * rejects the RSA-2048 certificates common on public resolvers. */
  SSL_CTX_set_security_level((*ctx)->sslctx, 2);
  /* TLS 1.2 only with ECDHE and authenticated encryption.  RFC 9325 section
   * 4.1 says not to negotiate RSA key transport or finite-field DHE (no
   * forward secrecy, fragile), and section 4.2 recommends the ECDHE AES-GCM
   * suites.  ChaCha20-Poly1305 is added for hosts without AES hardware, and
   * CBC is left out entirely even though section 4.2 allows it with
   * encrypt-then-MAC.  TLS 1.3 suites are configured separately and all
   * qualify. */
  if (SSL_CTX_set_cipher_list((*ctx)->sslctx,
                              "ECDHE-ECDSA-AES128-GCM-SHA256:"
                              "ECDHE-RSA-AES128-GCM-SHA256:"
                              "ECDHE-ECDSA-AES256-GCM-SHA384:"
                              "ECDHE-RSA-AES256-GCM-SHA384:"
                              "ECDHE-ECDSA-CHACHA20-POLY1305:"
                              "ECDHE-RSA-CHACHA20-POLY1305") != 1) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }
  SSL_CTX_set_mode((*ctx)->sslctx, SSL_MODE_ENABLE_PARTIAL_WRITE |
                                     SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
  /* On by default.  With it SSL_read_ex() only returns for application data or
   * a drained socket, so a server that keeps sending session tickets would
   * keep it from returning; ares_tlsimp_read() retries, with a limit. */
  SSL_CTX_clear_mode((*ctx)->sslctx, SSL_MODE_AUTO_RETRY);
  /* A DoT client never needs TLS 1.2 renegotiation (also a DoS vector) */
  SSL_CTX_set_options((*ctx)->sslctx, SSL_OP_NO_RENEGOTIATION);
  SSL_CTX_set_verify((*ctx)->sslctx, SSL_VERIFY_PEER, NULL);
  SSL_CTX_sess_set_new_cb((*ctx)->sslctx, ares_ossl_sslsess_new_cb);
  SSL_CTX_sess_set_remove_cb((*ctx)->sslctx, ares_ossl_sslsess_remove_cb);

  (*ctx)->bio_method = ares_ossl_create_bio_method();
  if ((*ctx)->bio_method == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ARES_SUCCESS;

done:
  /* LCOV_EXCL_START: OutOfMemory */
  if (status != ARES_SUCCESS) {
    ares_cryptoimp_ctx_destroy(*ctx);
    *ctx = NULL;
    ERR_clear_error();
  }
  /* LCOV_EXCL_STOP */
  return status;
}

/*! Set the DNS name the peer certificate must match.  OpenSSL 4.0 deprecated
 *  SSL_set1_host() for SSL_set1_dnsname(); configuration only accepts LDH
 *  hostnames, which both treat the same. */
static int ares_ossl_set_peer_dnsname(SSL *ssl, const char *name)
{
#  if OPENSSL_VERSION_NUMBER >= 0x40000000L
  return SSL_set1_dnsname(ssl, name);
#  else
  return SSL_set1_host(ssl, name);
#  endif
}

/*! Offer DNS over TLS as the only ALPN protocol. */
static ares_status_t ares_ossl_offer_alpn(SSL *ssl)
{
  ares_buf_t          *buf = ares_buf_create();
  const unsigned char *list;
  size_t               len = 0;
  ares_status_t        status;

  if (buf == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ares_tls_alpn_append(buf, ARES_TLS_ALPN_DOT);
  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* Copies the list.  Unlike most of the API it returns 0 on success. */
  list = ares_buf_peek(buf, &len);
  if (SSL_set_alpn_protos(ssl, list, (unsigned int)len) != 0) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

done:
  ares_buf_destroy(buf);
  return status;
}

/*! Whether the server certificate a session was established with is still
 *  valid.  The session keeps it, also across resumptions.  Compared with the
 *  current time here because notAfter is in wall-clock time, unlike the expiry
 *  in the session cache. */
static ares_bool_t ares_ossl_session_cert_valid(SSL_SESSION *sess)
{
  const X509 *cert = SSL_SESSION_get0_peer(sess);
  int         days = 0;
  int         secs = 0;

  if (cert == NULL ||
      ASN1_TIME_diff(&days, &secs, NULL, X509_get0_notAfter(cert)) != 1) {
    ERR_clear_error(); /* LCOV_EXCL_LINE: DefensiveCoding */
    return ARES_FALSE; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  return days > 0 || secs > 0 ? ARES_TRUE : ARES_FALSE;
}

ares_status_t ares_tlsimp_create(ares_tls_t          **tls,
                                 ares_cryptoimp_ctx_t *crypto_ctx,
                                 ares_conn_t          *conn)
{
  ares_status_t status = ARES_SUCCESS;
  ares_tls_t   *state;
  BIO          *bio;
  SSL_SESSION  *sess;
  const char   *auth_name;

  state = ares_malloc_zero(sizeof(*state));
  if (state == NULL) {
    return ARES_ENOMEM;
  }

  state->state = ARES_TLS_STATE_INIT;
  state->conn  = conn;
  state->ctx   = crypto_ctx;
  ares_tvnow(&state->full_expire);
  ares_timeval_add(&state->full_expire, ARES_OSSL_SESSION_LIFETIME_MS);

  state->ssl = SSL_new(crypto_ctx->sslctx);
  if (state->ssl == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }

  bio = BIO_new(crypto_ctx->bio_method);
  if (bio == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }

  BIO_set_data(bio, state);
  /* SSL object owns the bio (both directions) from here on */
  SSL_set_bio(state->ssl, bio, bio);

  if (conn->flags & ARES_CONN_FLAG_DESIGNATED) {
    status = ares_ossl_offer_alpn(state->ssl);
    if (status != ARES_SUCCESS) {
      goto done; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  /* SNI and peer identity verification.  When an authentication name is
   * configured it is sent as SNI and matched against SAN dNSName entries;
   * otherwise strict mode matches the server's IP against SAN iPAddress
   * entries (RFC 9525 section 6.4) without sending SNI, which can only carry
   * names (RFC 9525 section 7.4, RFC 6066 section 3). */
  auth_name = ares_tls_conn_auth_name(conn);
  if (auth_name != NULL) {
    /* Match SAN dNSName entries only, never the CN (RFC 6125, RFC 8310), and
     * no partial wildcards such as "d*.example.com" (RFC 9525 section 6.3) */
    SSL_set_hostflags(state->ssl, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT |
                                    X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    /* The SNI macro casts its argument to a non-const pointer, so it is given
     * the (non-const) server field auth_name points to */
    if (SSL_set_tlsext_host_name(state->ssl, conn->server->tls.hostname) != 1 ||
        ares_ossl_set_peer_dnsname(state->ssl, auth_name) != 1) {
      status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
      goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
    }
  } else if (ares_tls_effective_verify(conn) == ARES_TLS_VERIFY_STRICT) {
    size_t               iplen;
    const unsigned char *ip = ares_addr_bytes(&conn->server->addr, &iplen);

    /* Fail closed: X509_VERIFY_PARAM_set1_ip() with a NULL or zero-length
     * address would clear the check and still return 1 */
    if (ip == NULL) {
      status = ARES_EFORMERR;
      goto done;
    }
    if (X509_VERIFY_PARAM_set1_ip(SSL_get0_param(state->ssl), ip, iplen) != 1) {
      status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
      goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  /* Strict keeps the context's SSL_VERIFY_PEER */
  if (ares_tls_effective_verify(conn) == ARES_TLS_VERIFY_OPPORTUNISTIC) {
    SSL_set_verify(state->ssl, SSL_VERIFY_NONE, NULL);
  }

  /* The client certificate is not for a server that isn't verified, as anyone
   * can answer in its place.  Nor is it for one that was discovered (RFC 9462):
   * its address may come from the local network. */
  if (crypto_ctx->client_cert != NULL &&
      ares_tls_effective_verify(conn) == ARES_TLS_VERIFY_STRICT &&
      !(conn->flags & ARES_CONN_FLAG_DESIGNATED) &&
      SSL_use_cert_and_key(state->ssl, crypto_ctx->client_cert,
                           crypto_ctx->client_key, crypto_ctx->client_chain,
                           1) != 1) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }

  sess = ares_tls_session_get(crypto_ctx->crypto, conn, &state->resume_expire);
  if (sess != NULL &&
      ares_tls_effective_verify(conn) == ARES_TLS_VERIFY_STRICT &&
      !ares_ossl_session_cert_valid(sess)) {
    /* The full handshake verifies the certificate the server has now */
    ares_tls_session_remove(crypto_ctx->crypto, sess);
    sess = NULL;
  }
  if (sess != NULL) {
    /* Use a copy: the connection the session came from may not have been freed
     * yet, and if it was lost rather than shut down, freeing it marks its
     * session non-resumable.  That must not happen during this handshake.  No
     * copy or an unusable session just means a full handshake. */
    SSL_SESSION *copy = SSL_SESSION_dup(sess);
    if (copy != NULL) {
      (void)SSL_set_session(state->ssl, copy);
      SSL_SESSION_free(copy);
    } else {
      ERR_clear_error(); /* LCOV_EXCL_LINE: OutOfMemory */
    }
    /* Single use (RFC 8446 appendix C.4).  Not SSL_CTX_remove_session(),
     * which would also mark the session non-resumable. */
    ares_tls_session_remove(crypto_ctx->crypto, sess);
  }

done:
  if (status != ARES_SUCCESS) {
    /* LCOV_EXCL_START: OutOfMemory */
    SSL_free(state->ssl);
    ares_free(state);
    ERR_clear_error();
    return status;
    /* LCOV_EXCL_STOP */
  }

  SSL_set_app_data(state->ssl, state);
  *tls = state;
  return ARES_SUCCESS;
}

void ares_tlsimp_destroy(ares_tls_t *tls)
{
  if (tls == NULL) {
    return;
  }
  SSL_free(tls->ssl);
  ares_free(tls);
}

/*! Map a failed SSL_*() operation.  Records which socket direction a retry
 *  needs in the given want-flags, otherwise moves the session to the error
 *  state and reports the transport error behind it, if any. */
static ares_conn_err_t ares_ossl_map_op_error(ares_tls_t *tls, int ssl_err,
                                              unsigned int want_read,
                                              unsigned int want_write)
{
  /* Nothing consults the thread's error queue after SSL_get_error(), and the
   * application may use OpenSSL on the same thread */
  ERR_clear_error();
  if (ssl_err == SSL_ERROR_WANT_READ) {
    tls->flags |= (ares_tls_stateflag_t)want_read;
    return ARES_CONN_ERR_WOULDBLOCK;
  }
  if (ssl_err == SSL_ERROR_WANT_WRITE) {
    tls->flags |= (ares_tls_stateflag_t)want_write;
    return ARES_CONN_ERR_WOULDBLOCK;
  }
  tls->state = ARES_TLS_STATE_ERROR;
  return tls->last_io_error != ARES_CONN_ERR_SUCCESS ? tls->last_io_error
                                                     : ARES_CONN_ERR_CONNRESET;
}

/* Handshake and shutdown progress needs the indicated socket direction
 * whichever logical operation comes next, so both want-flag groups are set */
#  define ARES_OSSL_HANDSHAKE_WANTREAD \
    (ARES_TLS_SF_READ_WANTREAD | ARES_TLS_SF_WRITE_WANTREAD)
#  define ARES_OSSL_HANDSHAKE_WANTWRITE \
    (ARES_TLS_SF_READ_WANTWRITE | ARES_TLS_SF_WRITE_WANTWRITE)

ares_conn_err_t ares_tlsimp_connect(ares_tls_t *tls)
{
  ares_conn_err_t err;
  int             rv;

  tls->state  = ARES_TLS_STATE_CONNECT;
  tls->flags &= ~((unsigned int)(ARES_TLS_SF_READ | ARES_TLS_SF_WRITE));

  /* SSL_get_error() requires an empty thread error queue before the op */
  ERR_clear_error();
  rv = SSL_connect(tls->ssl);
  if (rv == 1) {
    if (tls->conn->flags & ARES_CONN_FLAG_DESIGNATED) {
      const unsigned char *protocol;
      unsigned int         len;
      SSL_get0_alpn_selected(tls->ssl, &protocol, &len);
      if (!ares_tls_alpn_valid(protocol, len)) {
        tls->state = ARES_TLS_STATE_ERROR;
        return ARES_CONN_ERR_SECURITY;
      }
    }
    tls->state = ARES_TLS_STATE_ESTABLISHED;
    return ARES_CONN_ERR_SUCCESS;
  }

  err = ares_ossl_map_op_error(tls, SSL_get_error(tls->ssl, rv),
                               ARES_OSSL_HANDSHAKE_WANTREAD,
                               ARES_OSSL_HANDSHAKE_WANTWRITE);

  /* A verification failure is reported as such, but only when verifying and
   * no transport error was recorded: a reset before the peer's Certificate
   * also leaves no peer certificate.  A server that presented none yields
   * X509_V_OK, so check for that too. */
  if (err != ARES_CONN_ERR_WOULDBLOCK &&
      tls->last_io_error == ARES_CONN_ERR_SUCCESS &&
      SSL_get_verify_mode(tls->ssl) != SSL_VERIFY_NONE &&
      (SSL_get0_peer_certificate(tls->ssl) == NULL ||
       SSL_get_verify_result(tls->ssl) != X509_V_OK)) {
    return ARES_CONN_ERR_SECURITY;
  }
  return err;
}

ares_conn_err_t ares_tlsimp_shutdown(ares_tls_t *tls)
{
  int rv;

  tls->state  = ARES_TLS_STATE_SHUTDOWN;
  tls->flags &= ~((unsigned int)(ARES_TLS_SF_READ | ARES_TLS_SF_WRITE));

  ERR_clear_error();
  rv = SSL_shutdown(tls->ssl);
  if (rv >= 0) {
    tls->state = ARES_TLS_STATE_DISCONNECTED;
    return ARES_CONN_ERR_SUCCESS;
  }

  return ares_ossl_map_op_error(tls, SSL_get_error(tls->ssl, rv),
                                ARES_OSSL_HANDSHAKE_WANTREAD,
                                ARES_OSSL_HANDSHAKE_WANTWRITE);
}

ares_conn_err_t ares_tlsimp_earlydata_write(ares_tls_t          *tls,
                                            const unsigned char *buf,
                                            size_t              *buf_len)
{
  int rv;

  /* The caller never offers more than ares_tlsimp_get_earlydata_size() */
  tls->state  = ARES_TLS_STATE_EARLYDATA;
  tls->flags &= ~((unsigned int)ARES_TLS_SF_WRITE);

  ERR_clear_error();
  rv = SSL_write_early_data(tls->ssl, buf, *buf_len, buf_len);
  if (rv == 1) {
    return ARES_CONN_ERR_SUCCESS;
  }

  return ares_ossl_map_op_error(tls, SSL_get_error(tls->ssl, rv),
                                ARES_TLS_SF_WRITE_WANTREAD,
                                ARES_TLS_SF_WRITE_WANTWRITE);
}

ares_conn_err_t ares_tlsimp_write(ares_tls_t *tls, const unsigned char *buf,
                                  size_t *buf_len)
{
  int rv;

  tls->flags &= ~((unsigned int)ARES_TLS_SF_WRITE);

  /* On WOULDBLOCK the caller retries with the same unsent data (its address
   * may change: moving-write-buffer mode is enabled) */
  ERR_clear_error();
  rv = SSL_write_ex(tls->ssl, buf, *buf_len, buf_len);
  if (rv == 1) {
    return ARES_CONN_ERR_SUCCESS;
  }

  return ares_ossl_map_op_error(tls, SSL_get_error(tls->ssl, rv),
                                ARES_TLS_SF_WRITE_WANTREAD,
                                ARES_TLS_SF_WRITE_WANTWRITE);
}

ares_conn_err_t ares_tlsimp_read(ares_tls_t *tls, unsigned char *buf,
                                 size_t *buf_len)
{
  size_t want = *buf_len;
  int    err;

  tls->flags &= ~((unsigned int)ARES_TLS_SF_READ);

  while (1) {
    int rv;

    ERR_clear_error();
    tls->last_io_error = ARES_CONN_ERR_SUCCESS;
    rv                 = SSL_read_ex(tls->ssl, buf, want, buf_len);
    if (rv == 1) {
      tls->nonapp_records = 0;
      return ARES_CONN_ERR_SUCCESS;
    }

    err = SSL_get_error(tls->ssl, rv);
    if (err != SSL_ERROR_WANT_READ ||
        tls->last_io_error != ARES_CONN_ERR_SUCCESS) {
      break;
    }

    /* Not blocked: OpenSSL processed a record without application data.  Read
     * on, as the socket is always drained, but give up on a server that sends
     * nothing else: nothing on the channel, including timeouts, is processed
     * until this returns.  Counted across calls, so sending them slowly does
     * not help. */
    tls->nonapp_records++;
    if (tls->nonapp_records > ARES_TLS_MAX_NONAPP_RECORDS) {
      ERR_clear_error();
      tls->state = ARES_TLS_STATE_ERROR;
      return ARES_CONN_ERR_CONNRESET;
    }
  }

  if (err == SSL_ERROR_ZERO_RETURN) {
    /* close_notify: a DoT server closing an idle connection.  Answer with our
     * own (RFC 8446 section 6.1): OpenSSL marks the session of an SSL freed
     * without having sent one non-resumable, and the connection layer only
     * shuts down ESTABLISHED connections.  Best effort. */
    ERR_clear_error();
    (void)SSL_shutdown(tls->ssl);
    ERR_clear_error();
    tls->state = ARES_TLS_STATE_DISCONNECTED;
    return ARES_CONN_ERR_CONNCLOSED;
  }

  return ares_ossl_map_op_error(tls, err, ARES_TLS_SF_READ_WANTREAD,
                                ARES_TLS_SF_READ_WANTWRITE);
}

ares_bool_t ares_tlsimp_get_read_pending(ares_tls_t *tls)
{
  /* Buffered decrypted data or an unprocessed record (rare without
   * read-ahead; mainly needed by the Schannel backend) */
  return SSL_has_pending(tls->ssl) ? ARES_TRUE : ARES_FALSE;
}

ares_bool_t ares_tlsimp_earlydata_accepted(ares_tls_t *tls)
{
  return SSL_get_early_data_status(tls->ssl) == SSL_EARLY_DATA_ACCEPTED
           ? ARES_TRUE
           : ARES_FALSE;
}

size_t ares_tlsimp_get_earlydata_size(ares_tls_t *tls)
{
  const SSL_SESSION *sess = SSL_get0_session(tls->ssl);

  if (sess == NULL) {
    return 0;
  }

  return (size_t)SSL_SESSION_get_max_early_data(sess);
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
  SSL_SESSION_free(arg);
}
#endif
