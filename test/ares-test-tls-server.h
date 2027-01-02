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
#ifndef ARES_TEST_TLS_SERVER_H
#define ARES_TEST_TLS_SERVER_H

#include "ares_setup.h"
#include "ares.h"

#ifdef CARES_USE_CRYPTO

#  include <memory>
#  include <string>
#  include <vector>
#  ifdef CARES_CRYPTO_OPENSSL
#    include <openssl/evp.h>
#    include <openssl/x509.h>
#    include <openssl/ssl.h>
#  endif

namespace ares {
namespace test {

/* The DNS name embedded in the mock DoT server certificate's subjectAltName,
 * so strict-verification tests can present a matching (or deliberately
 * mismatched) authentication name. */
static const char * const kMockDoTHostname = "dot.example.com";

/* Which server certificate the mock DoT server presents.  Everything but
 * kTlsCertValid is a certificate strict verification must reject even though
 * it chains to the trusted test CA. */
enum TlsCertKind {
  kTlsCertValid,           /* SAN dNSName kMockDoTHostname, currently valid */
  kTlsCertExpired,         /* notAfter in the past */
  kTlsCertNotYetValid,     /* notBefore in the future */
  kTlsCertCNOnly,          /* kMockDoTHostname as subject CN only, no SAN */
  kTlsCertPartialWildcard, /* SAN "*ot.example.com" (partial wildcard) */
  kTlsCertIPv4,            /* SAN iPAddress 127.0.0.1 */
  kTlsCertIPv6,            /* SAN iPAddress ::1 */
  kTlsCertIPv4Wrong,       /* SAN iPAddress 127.0.0.2 */
  kTlsCertIPv6Wrong,       /* SAN iPAddress ::2 */
  kTlsCertNoSAN,           /* no SAN extension at all */
  kTlsCertIPv4InCN,        /* CN=127.0.0.1, no SAN */
  kTlsCertIPv6InCN,        /* CN=::1, no SAN */
  kTlsCertIPv4InDNS,       /* SAN dNSName "127.0.0.1" (text, not IP) */
  kTlsCertIPv6InDNS,       /* SAN dNSName "::1" (text, not IP) */
  kTlsCertIPv4Mapped,      /* SAN iPAddress ::ffff:127.0.0.1 (16 bytes) */
  kTlsCertIPv6PrefixIPv4, /* SAN iPAddress 7f00:1:: (16 bytes, 127.0.0.1 prefix)
                           */
  kTlsCertMultiSANLastIPv4, /* multiple SANs, IP 127.0.0.1 last */
  kTlsCertMultiSANLastIPv6  /* multiple SANs, IP ::1 last */
};

/* Kind of private key of a client certificate */
enum TlsKeyKind {
  kTlsKeyP256,
  kTlsKeyEd25519,
  kTlsKeyRSA2048,
  kTlsKeyRSA1024 /* Too weak for the client's security level */
};

/* A client certificate for ares_set_tls_client_cert(), in PEM form */
struct TlsClientCert {
  std::string cert;
  std::string chain; /* Certificate of the intermediate CA that issued it */
  std::string key;
  std::string encrypted_key; /* The same key, with kTlsKeyPassword */
  std::string public_key;
};

static const char * const kTlsKeyPassword = "test password";

/* Server-side TLS termination for the mock DoT server.
 *
 * Driven entirely by in-memory buffers so it fits the single-threaded,
 * event-driven MockServer -- no background thread and no blocking socket I/O
 * inside the TLS layer.  It is implemented with whichever crypto backend
 * c-ares was built against (OpenSSL or Schannel), so exercising the Schannel
 * client backend needs no OpenSSL, and vice versa. */
class TlsServerConn {
public:
  virtual ~TlsServerConn()
  {
  }

  /* Feed ciphertext that was read from the socket. */
  virtual void FeedCipher(const unsigned char *data, size_t len) = 0;

  /* Remove and return ciphertext the endpoint wants written to the socket. */
  virtual std::vector<unsigned char> DrainCipher() = 0;

  /* Drive the handshake using whatever ciphertext has been fed.  Returns true
   * once established.  On unrecoverable error sets *fatal = true. */
  virtual bool Handshake(bool *fatal) = 0;

  virtual bool Established() const = 0;

  /* Decrypt buffered application plaintext (post-handshake), appending to
   * *out.  Sets *closed = true if the peer sent a close-notify.  Returns
   * false on a fatal protocol error. */
  virtual bool ReadPlain(std::vector<unsigned char> *out, bool *closed) = 0;

  /* Encrypt application plaintext; the ciphertext becomes available via
   * DrainCipher(). */
  virtual bool WritePlain(const unsigned char *data, size_t len) = 0;

  /* Send a TLS 1.3 KeyUpdate that requests one in return (RFC 8446 section
   * 4.6.3).  Returns false if the backend or the connection can't. */
  virtual bool RequestKeyUpdate()
  {
    return false;
  }

  /* Send an application data record without any data in it (RFC 8446 section
   * 5.1 allows them).  Returns false if the backend can't. */
  virtual bool WriteEmptyRecord()
  {
    return false;
  }

  /* Whether this connection's handshake resumed a prior TLS session (rather
   * than performing a full handshake).  Only meaningful once established. */
  virtual bool WasResumed() = 0;

  /* Remove and return the TLS 1.3 early data (0-RTT) plaintext the handshake
   * accepted.  Backends without server-side early data never have any. */
  virtual std::vector<unsigned char> TakeEarlyData()
  {
    return std::vector<unsigned char>();
  }
};

class TlsServerCtx {
public:
  enum Alpn {
    None,
    Dot,
    Other,
    Unavailable
  };

  /*! Protocol the mock server should select, if offered ALPN. */
  Alpn                       alpn = None;
  /*! Whether the server negotiated dot. */
  bool                       negotiated_dot = false;
  /*! Collect the client handshake for extension checks when requested. */
  bool                       capture_handshake = false;
  /*! Client handshake bytes received by the mock server. */
  std::vector<unsigned char> handshake;
  /*! Subject CN of the certificate the client had in each completed handshake,
   *  empty if it had none.  Only recorded after AskClientCert(). */
  std::vector<std::string>   clients;

  virtual ~TlsServerCtx()
  {
  }

  /* New per-connection server endpoint. */
  virtual std::unique_ptr<TlsServerConn> NewConn() = 0;

  /* The trust anchor (CA, or self-signed server cert) in PEM form, for
   * injecting into the client's trust store via ares_tls_set_cadata() so
   * strict verification succeeds. */
  virtual std::string CaPEM() const = 0;

  /* Accept TLS 1.3 early data (0-RTT) of up to max_early bytes on
   * connections created from now on, advertised in the session tickets they
   * issue; 0 makes later connections reject it (a session resumes, but its
   * early data is refused).  Returns false if the backend has no server-side
   * early data. */
  virtual bool SetEarlyData(unsigned int max_early)
  {
    (void)max_early;
    return false;
  }

  /* Ask the clients of connections created from now on for a certificate issued
   * by the CA, and refuse those without one if require is set.  Returns false
   * if the backend can't. */
  virtual bool AskClientCert(bool require)
  {
    (void)require;
    return false;
  }

  /* Don't accept TLS 1.3.  Returns false if the backend can't. */
  virtual bool SetTLS12Only()
  {
    return false;
  }

  /* Issue a client certificate with cn as the subject CN.  Returns false on
   * failure or if the backend can't. */
  virtual bool NewClientCert(const std::string &cn, TlsKeyKind kind,
                             TlsClientCert *out) const
  {
    (void)cn;
    (void)kind;
    (void)out;
    return false;
  }

  /* Create a context backed by the compiled-in crypto backend, presenting a
   * certificate of the given kind.  Returns nullptr on failure, or if the
   * backend can't generate that kind of certificate. */
  static std::unique_ptr<TlsServerCtx> Create(TlsCertKind kind = kTlsCertValid);
};

#  ifdef CARES_CRYPTO_OPENSSL
/* Runtime-generated test PKI: a self-signed P-256 CA (P-256 satisfies the
 * client's security level) and a server certificate of the given kind signed
 * by it, for kMockDoTHostname. */
class TlsTestPki {
public:
  TlsTestPki() = default;
  ~TlsTestPki();
  TlsTestPki(const TlsTestPki &)            = delete;
  TlsTestPki &operator=(const TlsTestPki &) = delete;

  bool Init(TlsCertKind kind = kTlsCertValid);

  /* The CA certificate in PEM form, for ares_tls_set_cadata() */
  std::string CaPEM() const;

  /* A TLS (1.2 or later) server context presenting the server certificate,
   * accepting TLS 1.3 early data of up to max_early bytes (none if 0).
   * Returns nullptr on failure; free with SSL_CTX_free(). */
  SSL_CTX *NewServerCtx(unsigned int max_early = 0) const;

  EVP_PKEY *ca_key   = nullptr;
  X509     *ca_cert  = nullptr;
  EVP_PKEY *srv_key  = nullptr;
  X509     *srv_cert = nullptr;
};
#  endif

}  // namespace test
}  // namespace ares

#endif /* CARES_USE_CRYPTO */
#endif /* ARES_TEST_TLS_SERVER_H */
