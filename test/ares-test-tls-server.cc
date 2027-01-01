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

#include "ares-test-tls-server.h"

#ifdef CARES_USE_CRYPTO

#  include <cstring>
#  include <atomic>

namespace ares {
namespace test {

namespace {

std::string CrlIssuerName()
{
  static std::atomic<unsigned long> next_id{ 0 };
  return "c-ares CRL test CA " + std::to_string(next_id.fetch_add(1));
}

struct CertSpec {
  std::string              cn;
  std::vector<std::string> dns_sans;
  std::vector<std::string> ip_sans;
  long                     not_before = -60;
  long                     not_after  = 60L * 60L;
};

CertSpec GetCertSpec(TlsCertKind kind)
{
  CertSpec spec;
  spec.cn = "c-ares test server";

  switch (kind) {
    case kTlsCertValid:
    case kTlsCertRevocable:
      spec.dns_sans.push_back(kMockDoTHostname);
      break;
    case kTlsCertExpired:
      spec.dns_sans.push_back(kMockDoTHostname);
      spec.not_before = -2L * 60L * 60L;
      spec.not_after  = -60L * 60L;
      break;
    case kTlsCertNotYetValid:
      spec.dns_sans.push_back(kMockDoTHostname);
      spec.not_before = 60L * 60L;
      spec.not_after  = 2L * 60L * 60L;
      break;
    case kTlsCertCNOnly:
      spec.cn = kMockDoTHostname;
      break;
    case kTlsCertPartialWildcard:
      spec.dns_sans.push_back("*ot.example.com");
      break;
    case kTlsCertIPv4:
      spec.ip_sans.push_back("127.0.0.1");
      break;
    case kTlsCertIPv6:
      spec.ip_sans.push_back("::1");
      break;
    case kTlsCertIPv4Wrong:
      spec.ip_sans.push_back("127.0.0.2");
      break;
    case kTlsCertIPv6Wrong:
      spec.ip_sans.push_back("::2");
      break;
    case kTlsCertNoSAN:
      break;
    case kTlsCertIPv4InCN:
      spec.cn = "127.0.0.1";
      break;
    case kTlsCertIPv6InCN:
      spec.cn = "::1";
      break;
    case kTlsCertIPv4InDNS:
      spec.dns_sans.push_back("127.0.0.1");
      break;
    case kTlsCertIPv6InDNS:
      spec.dns_sans.push_back("::1");
      break;
    case kTlsCertIPv4Mapped:
      spec.ip_sans.push_back("::ffff:127.0.0.1");
      break;
    case kTlsCertIPv6PrefixIPv4:
      spec.ip_sans.push_back("7f00:1::");
      break;
    case kTlsCertMultiSANLastIPv4:
      spec.dns_sans.push_back("other.example");
      spec.ip_sans.push_back("192.0.2.1");
      spec.ip_sans.push_back("127.0.0.1");
      break;
    case kTlsCertMultiSANLastIPv6:
      spec.dns_sans.push_back("other.example");
      spec.ip_sans.push_back("2001:db8::1");
      spec.ip_sans.push_back("::1");
      break;
  }
  return spec;
}

}  // namespace

}  // namespace test
}  // namespace ares

/* ========================================================================= *
 * OpenSSL server-side TLS backend (memory-BIO driven, non-blocking)
 * ========================================================================= */
#  ifdef CARES_CRYPTO_OPENSSL

#    include <openssl/ssl.h>
#    include <openssl/bio.h>
#    include <openssl/pem.h>
#    include <openssl/x509v3.h>
#    include <openssl/evp.h>
#    include <openssl/err.h>

namespace ares {
namespace test {

namespace {

X509 *MkCert(EVP_PKEY *pubkey, EVP_PKEY *signkey, X509 *issuer, long serial,
             bool is_ca, TlsCertKind kind)
{
  X509           *x = X509_new();
  X509_NAME      *name;
  X509_EXTENSION *ext;
  X509V3_CTX      v3ctx;
  CertSpec        spec       = GetCertSpec(kind);
  long            not_before = is_ca ? -60 : spec.not_before;
  long            not_after  = is_ca ? (60L * 60L) : spec.not_after;
  std::string     cn =
    is_ca ? (kind == kTlsCertRevocable ? CrlIssuerName() : "c-ares test CA")
          : spec.cn;
  std::string     san;

  if (x == NULL) {
    return NULL;
  }
  if (!is_ca) {
    for (size_t i = 0; i < spec.dns_sans.size(); i++) {
      if (!san.empty()) {
        san += ",";
      }
      san += "DNS:" + spec.dns_sans[i];
    }
    for (size_t i = 0; i < spec.ip_sans.size(); i++) {
      if (!san.empty()) {
        san += ",";
      }
      san += "IP:" + spec.ip_sans[i];
    }
  }
  X509_set_version(x, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(x), serial);
  X509_gmtime_adj(X509_getm_notBefore(x), not_before);
  X509_gmtime_adj(X509_getm_notAfter(x), not_after);
  X509_set_pubkey(x, pubkey);
  /* Build the subject name in a fresh X509_NAME and install it with the
   * setter.  As of OpenSSL 4.0 X509_get_subject_name() returns const, because
   * the cert's internal name must not be mutated in place; the old pattern of
   * adding entries directly to it is invalid there. */
  name = X509_NAME_new();
  if (name == NULL) {
    X509_free(x);
    return NULL;
  }
  X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                             (const unsigned char *)cn.c_str(), -1, -1, 0);
  X509_set_subject_name(x, name);
  /* Self-signed certs use the subject as the issuer.  X509_set_issuer_name()
   * takes a const name and copies it, so the const getter is fine here. */
  X509_set_issuer_name(x,
                       issuer != NULL ? X509_get_subject_name(issuer) : name);
  X509_NAME_free(name);
  X509V3_set_ctx_nodb(&v3ctx);
  X509V3_set_ctx(&v3ctx, issuer != NULL ? issuer : x, x, NULL, NULL, 0);
  ext = X509V3_EXT_conf_nid(NULL, &v3ctx, NID_basic_constraints,
                            is_ca ? "critical,CA:TRUE" : "critical,CA:FALSE");
  if (ext != NULL) {
    X509_add_ext(x, ext, -1);
    X509_EXTENSION_free(ext);
  }
  /* The server leaf carries a subjectAltName so strict verification actually
   * checks the presented identity against the configured name. */
  if (!is_ca && !san.empty()) {
    ext = X509V3_EXT_conf_nid(NULL, &v3ctx, NID_subject_alt_name, san.c_str());
    if (ext != NULL) {
      X509_add_ext(x, ext, -1);
      X509_EXTENSION_free(ext);
    }
  }
  if (!X509_sign(x, signkey, EVP_sha256())) {
    X509_free(x);
    return NULL;
  }
  return x;
}

/* Accept TLS 1.3 early data of up to max_early bytes (0: refuse it) */
void ConfigureEarlyData(SSL_CTX *ctx, unsigned int max_early)
{
  SSL_CTX_set_max_early_data(ctx, max_early);
  if (max_early > 0) {
    /* Deterministic 0-RTT acceptance: the client treats sessions as
     * single-use so nothing is replayed here, and the server's anti-replay
     * would otherwise reject the first attempt */
    SSL_CTX_set_options(ctx, SSL_OP_NO_ANTI_REPLAY);
  }
}

class OpenSSLServerConn : public TlsServerConn {
public:
  explicit OpenSSLServerConn(SSL_CTX *ctx)
  {
    ssl_  = SSL_new(ctx);
    rbio_ = BIO_new(BIO_s_mem());
    wbio_ = BIO_new(BIO_s_mem());
    if (ssl_ == NULL || rbio_ == NULL || wbio_ == NULL) {
      return;
    }
    /* Read the early data phase when the context accepts early data */
    early_ = SSL_get_max_early_data(ssl_) > 0;
    /* An empty memory BIO must report "retry" rather than EOF, otherwise
     * SSL would treat an exhausted inbound buffer as a closed connection. */
    BIO_set_mem_eof_return(rbio_, -1);
    BIO_set_mem_eof_return(wbio_, -1);
    SSL_set_bio(ssl_, rbio_, wbio_); /* SSL takes ownership of both BIOs */
    SSL_set_accept_state(ssl_);
  }

  ~OpenSSLServerConn() override
  {
    if (ssl_ != NULL) {
      SSL_free(ssl_); /* also frees rbio_/wbio_ */
    }
  }

  void FeedCipher(const unsigned char *data, size_t len) override
  {
    if (len > 0 && rbio_ != NULL) {
      BIO_write(rbio_, data, (int)len);
    }
  }

  std::vector<unsigned char> DrainCipher() override
  {
    std::vector<unsigned char> out;
    unsigned char              buf[4096];
    int                        n;
    if (wbio_ == NULL) {
      return out;
    }
    while ((n = BIO_read(wbio_, buf, (int)sizeof(buf))) > 0) {
      out.insert(out.end(), buf, buf + n);
    }
    return out;
  }

  bool Handshake(bool *fatal) override
  {
    int rv;
    int err;
    *fatal = false;
    if (ssl_ == NULL) {
      *fatal = true;
      return false;
    }
    /* SSL_read_early_data() drives the handshake until the early data phase
     * ends, which may be before the handshake completes */
    while (early_) {
      unsigned char buf[4096];
      size_t        n = 0;

      rv = SSL_read_early_data(ssl_, buf, sizeof(buf), &n);
      if (rv == SSL_READ_EARLY_DATA_SUCCESS) {
        early_data_.insert(early_data_.end(), buf, buf + n);
        continue;
      }
      if (rv == SSL_READ_EARLY_DATA_FINISH) {
        early_ = false;
        break;
      }
      err = SSL_get_error(ssl_, rv);
      if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
        return false;
      }
      *fatal = true;
      return false;
    }
    rv = SSL_do_handshake(ssl_);
    if (rv == 1) {
      established_ = true;
      return true;
    }
    err = SSL_get_error(ssl_, rv);
    if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
      return false;
    }
    *fatal = true;
    return false;
  }

  bool Established() const override
  {
    return established_;
  }

  bool ReadPlain(std::vector<unsigned char> *out, bool *closed) override
  {
    unsigned char buf[4096];
    *closed = false;
    if (ssl_ == NULL) {
      return false;
    }
    for (;;) {
      int n = SSL_read(ssl_, buf, (int)sizeof(buf));
      if (n > 0) {
        out->insert(out->end(), buf, buf + n);
        continue;
      }
      int err = SSL_get_error(ssl_, n);
      if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
        return true;
      }
      if (err == SSL_ERROR_ZERO_RETURN) {
        *closed = true;
        return true;
      }
      return false;
    }
  }

  bool WritePlain(const unsigned char *data, size_t len) override
  {
    size_t off = 0;
    if (ssl_ == NULL) {
      return false;
    }
    while (off < len) {
      int n = SSL_write(ssl_, data + off, (int)(len - off));
      if (n <= 0) {
        return false;
      }
      off += (size_t)n;
    }
    return true;
  }

  bool WasResumed() override
  {
    if (ssl_ == nullptr) {
      return false;
    }
    return SSL_session_reused(ssl_) == 1;
  }

  bool RequestKeyUpdate() override
  {
    return SSL_key_update(ssl_, SSL_KEY_UPDATE_REQUESTED) == 1 &&
           SSL_do_handshake(ssl_) == 1;
  }

  std::vector<unsigned char> TakeEarlyData() override
  {
    std::vector<unsigned char> out;
    out.swap(early_data_);
    return out;
  }

private:
  SSL                       *ssl_         = nullptr;
  BIO                       *rbio_        = nullptr;
  BIO                       *wbio_        = nullptr;
  bool                       established_ = false;
  bool                       early_       = false;
  std::vector<unsigned char> early_data_;
};

class OpenSSLServerCtx : public TlsServerCtx {
public:
  ~OpenSSLServerCtx() override
  {
    SSL_CTX_free(ctx_);
  }

  bool Init(TlsCertKind kind)
  {
    if (!pki_.Init(kind)) {
      return false;
    }
    ctx_ = pki_.NewServerCtx();
    if (ctx_ == nullptr) {
      return false;
    }
    ca_pem_ = pki_.CaPEM();
    return !ca_pem_.empty();
  }

  bool SetEarlyData(unsigned int max_early) override
  {
    ConfigureEarlyData(ctx_, max_early);
    return true;
  }

  std::unique_ptr<TlsServerConn> NewConn() override
  {
    return std::unique_ptr<TlsServerConn>(new OpenSSLServerConn(ctx_));
  }

  std::string CaPEM() const override
  {
    return ca_pem_;
  }

  std::string CrlPEM(bool revoked, bool expired) const override
  {
    return pki_.CrlPEM(revoked, expired);
  }

private:
  TlsTestPki  pki_;
  SSL_CTX    *ctx_ = nullptr;
  std::string ca_pem_;
};

}  // namespace

TlsTestPki::~TlsTestPki()
{
  X509_free(srv_cert);
  X509_free(ca_cert);
  EVP_PKEY_free(srv_key);
  EVP_PKEY_free(ca_key);
}

bool TlsTestPki::Init(TlsCertKind kind)
{
  ca_key  = EVP_EC_gen("P-256");
  srv_key = EVP_EC_gen("P-256");
  if (ca_key == nullptr || srv_key == nullptr) {
    return false;
  }
  ca_cert = MkCert(ca_key, ca_key, NULL, 1, true, kind);
  if (ca_cert == nullptr) {
    return false;
  }
  srv_cert = MkCert(srv_key, ca_key, ca_cert, 2, false, kind);
  return srv_cert != nullptr;
}

std::string TlsTestPki::CaPEM() const
{
  std::string pem;
  BIO        *bio  = BIO_new(BIO_s_mem());
  char       *data = nullptr;

  if (bio != nullptr && PEM_write_bio_X509(bio, ca_cert)) {
    long len = BIO_get_mem_data(bio, &data);
    pem.assign(data, (size_t)len);
  }
  BIO_free(bio);
  return pem;
}

std::string TlsTestPki::CrlPEM(bool revoked, bool expired) const
{
  std::string pem;
  X509_CRL   *crl  = X509_CRL_new();
  ASN1_TIME  *last = ASN1_TIME_adj(nullptr, time(nullptr), -1, 0);
  ASN1_TIME  *next =
    ASN1_TIME_adj(nullptr, time(nullptr), expired ? -1 : 1, expired ? 1 : 0);
  BIO *bio = BIO_new(BIO_s_mem());
  bool ok =
    crl != nullptr && last != nullptr && next != nullptr && bio != nullptr &&
    X509_CRL_set_version(crl, 1) == 1 &&
    X509_CRL_set_issuer_name(crl, X509_get_subject_name(ca_cert)) == 1 &&
    X509_CRL_set1_lastUpdate(crl, last) == 1 &&
    X509_CRL_set1_nextUpdate(crl, next) == 1;
  if (ok && revoked) {
    X509_REVOKED *entry = X509_REVOKED_new();
    ok = entry != nullptr &&
         X509_REVOKED_set_serialNumber(entry,
                                       X509_get_serialNumber(srv_cert)) == 1 &&
         X509_REVOKED_set_revocationDate(entry, last) == 1 &&
         X509_CRL_add0_revoked(crl, entry) == 1;
    if (!ok) {
      X509_REVOKED_free(entry);
    }
  }
  if (ok && X509_CRL_sort(crl) == 1 &&
      X509_CRL_sign(crl, ca_key, EVP_sha256()) > 0 &&
      PEM_write_bio_X509_CRL(bio, crl) == 1) {
    char *data = nullptr;
    long  len  = BIO_get_mem_data(bio, &data);
    pem.assign(data, (size_t)len);
  }
  BIO_free(bio);
  ASN1_TIME_free(last);
  ASN1_TIME_free(next);
  X509_CRL_free(crl);
  return pem;
}

SSL_CTX *TlsTestPki::NewServerCtx(unsigned int max_early) const
{
  SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
  if (ctx == nullptr) {
    return nullptr;
  }
  if (SSL_CTX_use_certificate(ctx, srv_cert) != 1 ||
      SSL_CTX_use_PrivateKey(ctx, srv_key) != 1) {
    SSL_CTX_free(ctx);
    return nullptr;
  }
  SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
  ConfigureEarlyData(ctx, max_early);
  return ctx;
}

std::unique_ptr<TlsServerCtx> TlsServerCtx::Create(TlsCertKind kind)
{
  std::unique_ptr<OpenSSLServerCtx> ctx(new OpenSSLServerCtx());
  if (!ctx->Init(kind)) {
    return nullptr;
  }
  return std::unique_ptr<TlsServerCtx>(ctx.release());
}

}  // namespace test
}  // namespace ares

#  elif defined(CARES_CRYPTO_SCHANNEL)

/* ========================================================================= *
 * Windows Schannel server-side TLS backend (SSPI, buffer-in / buffer-out)
 * ========================================================================= */

#    ifndef SCHANNEL_USE_BLACKLISTS
#      define SCHANNEL_USE_BLACKLISTS
#    endif
#    ifndef SECURITY_WIN32
#      define SECURITY_WIN32
#    endif

#    include <windows.h>
#    include <winternl.h>
#    include <wincrypt.h>
#    include <security.h>
#    include <sspi.h>
#    include <schannel.h>

#    define ARES_SCHAN_ASC_FLAGS                          \
      (ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT |  \
       ASC_REQ_CONFIDENTIALITY | ASC_REQ_EXTENDED_ERROR | \
       ASC_REQ_ALLOCATE_MEMORY | ASC_REQ_STREAM)

namespace ares {
namespace test {

namespace {

/* Base64/PEM-encode a DER certificate (BEGIN/END CERTIFICATE headers). */
std::string DerToPem(const unsigned char *der, size_t len)
{
  DWORD       slen = 0;
  std::string out;
  if (!CryptBinaryToStringA(der, (DWORD)len, CRYPT_STRING_BASE64HEADER, NULL,
                            &slen)) {
    return out;
  }
  out.resize(slen);
  if (!CryptBinaryToStringA(der, (DWORD)len, CRYPT_STRING_BASE64HEADER, &out[0],
                            &slen)) {
    out.clear();
    return out;
  }
  out.resize(slen);
  return out;
}

/* Self-signed server certificate with an associated private key so Schannel
 * can present it to the client. */
PCCERT_CONTEXT MakeSelfSignedCert(TlsCertKind kind, bool is_ca = false)
{
  CertSpec                         spec = GetCertSpec(kind);
  BYTE                             name_buf[256];
  CERT_NAME_BLOB                   subject;
  std::vector<std::wstring>        dns_w;
  std::vector<CERT_ALT_NAME_ENTRY> alt_entries;
  CERT_ALT_NAME_INFO               alt_info;
  CERT_EXTENSION                   ext;
  CERT_EXTENSIONS                  exts;
  CERT_EXTENSIONS                 *pexts   = NULL;
  BYTE                            *alt_enc = NULL;
  DWORD                            alt_len = 0;
  PCCERT_CONTEXT                   cert;
  std::string                      x500 =
    is_ca ? "CN=" + CrlIssuerName() : std::string("CN=") + spec.cn;
  CERT_BASIC_CONSTRAINTS2_INFO constraints     = {};
  BYTE                        *constraints_der = nullptr;
  DWORD                        constraints_len = 0;
  CERT_EXTENSION               ca_ext          = {};

  subject.pbData = name_buf;
  subject.cbData = sizeof(name_buf);
  if (!CertStrToNameA(X509_ASN_ENCODING, x500.c_str(), CERT_X500_NAME_STR, NULL,
                      name_buf, &subject.cbData, NULL)) {
    return NULL;
  }

  dns_w.reserve(spec.dns_sans.size());
  for (size_t i = 0; i < spec.dns_sans.size(); i++) {
    dns_w.emplace_back(spec.dns_sans[i].begin(), spec.dns_sans[i].end());
  }
  for (size_t i = 0; i < dns_w.size(); i++) {
    CERT_ALT_NAME_ENTRY e;
    memset(&e, 0, sizeof(e));
    e.dwAltNameChoice = CERT_ALT_NAME_DNS_NAME;
    e.pwszDNSName     = &dns_w[i][0];
    alt_entries.push_back(e);
  }

  struct RawIp {
    BYTE  bytes[16];
    DWORD len;
  };

  std::vector<RawIp> ip_raw;
  ip_raw.reserve(spec.ip_sans.size());
  for (size_t i = 0; i < spec.ip_sans.size(); i++) {
    RawIp raw;
    memset(&raw, 0, sizeof(raw));
    if (ares_inet_pton(AF_INET, spec.ip_sans[i].c_str(), raw.bytes) == 1) {
      raw.len = 4;
    } else if (ares_inet_pton(AF_INET6, spec.ip_sans[i].c_str(), raw.bytes) ==
               1) {
      raw.len = 16;
    } else {
      return NULL;
    }
    ip_raw.push_back(raw);
  }
  for (size_t i = 0; i < ip_raw.size(); i++) {
    CERT_ALT_NAME_ENTRY e;
    memset(&e, 0, sizeof(e));
    e.dwAltNameChoice  = CERT_ALT_NAME_IP_ADDRESS;
    e.IPAddress.cbData = ip_raw[i].len;
    e.IPAddress.pbData = ip_raw[i].bytes;
    alt_entries.push_back(e);
  }

  if (!alt_entries.empty()) {
    alt_info.cAltEntry  = (DWORD)alt_entries.size();
    alt_info.rgAltEntry = alt_entries.data();
    if (!CryptEncodeObjectEx(X509_ASN_ENCODING, szOID_SUBJECT_ALT_NAME2,
                             &alt_info, CRYPT_ENCODE_ALLOC_FLAG, NULL, &alt_enc,
                             &alt_len)) {
      return NULL;
    }
    memset(&ext, 0, sizeof(ext));
    ext.pszObjId     = (LPSTR)szOID_SUBJECT_ALT_NAME2;
    ext.fCritical    = FALSE;
    ext.Value.cbData = alt_len;
    ext.Value.pbData = alt_enc;
    exts.cExtension  = 1;
    exts.rgExtension = &ext;
    pexts            = &exts;
  }

  if (is_ca) {
    constraints.fCA = TRUE;
    if (!CryptEncodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2,
                             &constraints, CRYPT_ENCODE_ALLOC_FLAG, NULL,
                             &constraints_der, &constraints_len)) {
      LocalFree(alt_enc);
      return nullptr;
    }
    ca_ext.pszObjId     = (LPSTR)szOID_BASIC_CONSTRAINTS2;
    ca_ext.fCritical    = TRUE;
    ca_ext.Value.pbData = constraints_der;
    ca_ext.Value.cbData = constraints_len;
    exts.cExtension     = 1;
    exts.rgExtension    = &ca_ext;
    pexts               = &exts;
  }

  /* NULL key handle + NULL key-prov-info: create/persist a key and associate
   * it with the cert so the Schannel server credential can use it. */
  cert =
    CertCreateSelfSignCertificate((HCRYPTPROV_OR_NCRYPT_KEY_HANDLE)NULL,
                                  &subject, 0, NULL, NULL, NULL, NULL, pexts);
  if (alt_enc != NULL) {
    LocalFree(alt_enc);
  }
  LocalFree(constraints_der);
  return cert;
}

class SchannelServerConn : public TlsServerConn {
public:
  explicit SchannelServerConn(CredHandle *cred) : cred_(cred)
  {
  }

  ~SchannelServerConn() override
  {
    if (have_ctxt_) {
      DeleteSecurityContext(&ctxt_);
    }
  }

  void FeedCipher(const unsigned char *data, size_t len) override
  {
    enc_in_.insert(enc_in_.end(), data, data + len);
  }

  std::vector<unsigned char> DrainCipher() override
  {
    std::vector<unsigned char> out;
    out.swap(enc_out_);
    return out;
  }

  bool Established() const override
  {
    return established_;
  }

  bool Handshake(bool *fatal) override
  {
    return AcceptLoop(fatal, false);
  }

  bool ReadPlain(std::vector<unsigned char> *out, bool *closed) override
  {
    *closed = false;
    for (;;) {
      SecBuffer       bufs[4];
      SecBufferDesc   desc;
      SECURITY_STATUS ss;
      SecBuffer      *data  = NULL;
      SecBuffer      *extra = NULL;
      int             i;

      if (enc_in_.empty()) {
        return true;
      }

      bufs[0].BufferType = SECBUFFER_DATA;
      bufs[0].pvBuffer   = enc_in_.data();
      bufs[0].cbBuffer   = (unsigned long)enc_in_.size();
      for (i = 1; i < 4; i++) {
        bufs[i].BufferType = SECBUFFER_EMPTY;
        bufs[i].pvBuffer   = NULL;
        bufs[i].cbBuffer   = 0;
      }
      desc.ulVersion = SECBUFFER_VERSION;
      desc.cBuffers  = 4;
      desc.pBuffers  = bufs;

      ss = DecryptMessage(&ctxt_, &desc, 0, NULL);

      if (ss == SEC_E_INCOMPLETE_MESSAGE) {
        return true; /* need more ciphertext from the socket */
      }
      if (ss == SEC_I_CONTEXT_EXPIRED) {
        *closed = true;
        return true;
      }
      if (ss == SEC_I_RENEGOTIATE) {
        if (!HandleRenegotiate(bufs)) {
          return false;
        }
        continue;
      }
      if (ss != SEC_E_OK) {
        return false;
      }

      for (i = 1; i < 4; i++) {
        if (bufs[i].BufferType == SECBUFFER_DATA && data == NULL) {
          data = &bufs[i];
        } else if (bufs[i].BufferType == SECBUFFER_EXTRA && extra == NULL) {
          extra = &bufs[i];
        }
      }

      if (data != NULL && data->cbBuffer > 0) {
        const unsigned char *p = (const unsigned char *)data->pvBuffer;
        out->insert(out->end(), p, p + data->cbBuffer);
      }

      KeepExtra(extra);
    }
  }

  bool WritePlain(const unsigned char *data, size_t len) override
  {
    size_t off = 0;
    if (!have_sizes_) {
      return false;
    }
    while (off < len) {
      size_t                     chunk = len - off;
      std::vector<unsigned char> buf;
      SecBuffer                  bufs[4];
      SecBufferDesc              desc;
      SECURITY_STATUS            ss;
      size_t                     total;

      if (chunk > sizes_.cbMaximumMessage) {
        chunk = sizes_.cbMaximumMessage;
      }
      buf.resize(sizes_.cbHeader + chunk + sizes_.cbTrailer);
      memcpy(buf.data() + sizes_.cbHeader, data + off, chunk);

      bufs[0].BufferType = SECBUFFER_STREAM_HEADER;
      bufs[0].pvBuffer   = buf.data();
      bufs[0].cbBuffer   = sizes_.cbHeader;
      bufs[1].BufferType = SECBUFFER_DATA;
      bufs[1].pvBuffer   = buf.data() + sizes_.cbHeader;
      bufs[1].cbBuffer   = (unsigned long)chunk;
      bufs[2].BufferType = SECBUFFER_STREAM_TRAILER;
      bufs[2].pvBuffer   = buf.data() + sizes_.cbHeader + chunk;
      bufs[2].cbBuffer   = sizes_.cbTrailer;
      bufs[3].BufferType = SECBUFFER_EMPTY;
      bufs[3].pvBuffer   = NULL;
      bufs[3].cbBuffer   = 0;
      desc.ulVersion     = SECBUFFER_VERSION;
      desc.cBuffers      = 4;
      desc.pBuffers      = bufs;

      ss = EncryptMessage(&ctxt_, 0, &desc, 0);
      if (ss != SEC_E_OK) {
        return false;
      }
      total = (size_t)bufs[0].cbBuffer + (size_t)bufs[1].cbBuffer +
              (size_t)bufs[2].cbBuffer;
      enc_out_.insert(enc_out_.end(), buf.data(), buf.data() + total);
      off += chunk;
    }
    return true;
  }

  bool WasResumed() override
  {
    SecPkgContext_SessionInfo info;
    memset(&info, 0, sizeof(info));
    if (QueryContextAttributes(&ctxt_, SECPKG_ATTR_SESSION_INFO, &info) !=
        SEC_E_OK) {
      return false;
    }
    return (info.dwFlags & SSL_SESSION_RECONNECT) != 0;
  }

private:
  /* Keep only the SECBUFFER_EXTRA tail in enc_in_.  Its pvBuffer points inside
   * enc_in_, so copy it out before overwriting. */
  void KeepExtra(SecBuffer *extra)
  {
    if (extra != NULL && extra->cbBuffer > 0) {
      std::vector<unsigned char> tmp((const unsigned char *)extra->pvBuffer,
                                     (const unsigned char *)extra->pvBuffer +
                                       extra->cbBuffer);
      enc_in_.swap(tmp);
    } else {
      enc_in_.clear();
    }
  }

  /* DecryptMessage reported SEC_I_RENEGOTIATE: the handshake records are in
   * the SECBUFFER_EXTRA; feed them back through AcceptSecurityContext. */
  bool HandleRenegotiate(SecBuffer *bufs)
  {
    SecBuffer *extra = NULL;
    bool       fatal = false;
    int        i;
    for (i = 1; i < 4; i++) {
      if (bufs[i].BufferType == SECBUFFER_EXTRA) {
        extra = &bufs[i];
        break;
      }
    }
    KeepExtra(extra);
    AcceptLoop(&fatal, true);
    return !fatal;
  }

  /* Run AcceptSecurityContext over enc_in_, queuing output tokens into
   * enc_out_.  Returns true when the (re)negotiation reaches SEC_E_OK.  On the
   * initial handshake, records the stream sizes and marks established. */
  bool AcceptLoop(bool *fatal, bool reneg)
  {
    *fatal = false;
    for (;;) {
      SecBuffer       inbuf[2];
      SecBuffer       outbuf[1];
      SecBufferDesc   indesc;
      SecBufferDesc   outdesc;
      SECURITY_STATUS ss;
      ULONG           ret_flags = 0;
      TimeStamp       ts;

      inbuf[0].BufferType = SECBUFFER_TOKEN;
      inbuf[0].pvBuffer   = enc_in_.data();
      inbuf[0].cbBuffer   = (unsigned long)enc_in_.size();
      inbuf[1].BufferType = SECBUFFER_EMPTY;
      inbuf[1].pvBuffer   = NULL;
      inbuf[1].cbBuffer   = 0;
      indesc.ulVersion    = SECBUFFER_VERSION;
      indesc.cBuffers     = 2;
      indesc.pBuffers     = inbuf;

      outbuf[0].BufferType = SECBUFFER_TOKEN;
      outbuf[0].pvBuffer   = NULL;
      outbuf[0].cbBuffer   = 0;
      outdesc.ulVersion    = SECBUFFER_VERSION;
      outdesc.cBuffers     = 1;
      outdesc.pBuffers     = outbuf;

      ss = AcceptSecurityContext(cred_, have_ctxt_ ? &ctxt_ : NULL, &indesc,
                                 ARES_SCHAN_ASC_FLAGS, 0, &ctxt_, &outdesc,
                                 &ret_flags, &ts);
      have_ctxt_ = true;

      if (outbuf[0].cbBuffer != 0 && outbuf[0].pvBuffer != NULL) {
        const unsigned char *p = (const unsigned char *)outbuf[0].pvBuffer;
        enc_out_.insert(enc_out_.end(), p, p + outbuf[0].cbBuffer);
        FreeContextBuffer(outbuf[0].pvBuffer);
      }

      if (ss == SEC_E_INCOMPLETE_MESSAGE) {
        return false; /* need more input; keep enc_in_ intact */
      }

      if (ss == SEC_E_OK || ss == SEC_I_CONTINUE_NEEDED) {
        if (inbuf[1].BufferType == SECBUFFER_EXTRA) {
          size_t extra = inbuf[1].cbBuffer;
          enc_in_.erase(enc_in_.begin(),
                        enc_in_.begin() + (enc_in_.size() - extra));
        } else {
          enc_in_.clear();
        }

        if (ss == SEC_E_OK) {
          if (!reneg) {
            QueryContextAttributes(&ctxt_, SECPKG_ATTR_STREAM_SIZES, &sizes_);
            have_sizes_  = true;
            established_ = true;
          }
          return true;
        }
        /* CONTINUE: keep going if more input is buffered, else wait */
        if (enc_in_.empty()) {
          return false;
        }
        continue;
      }

      *fatal = true;
      return false;
    }
  }

  CredHandle                *cred_;
  CtxtHandle                 ctxt_;
  bool                       have_ctxt_   = false;
  bool                       established_ = false;
  bool                       have_sizes_  = false;
  SecPkgContext_StreamSizes  sizes_;
  std::vector<unsigned char> enc_in_;
  std::vector<unsigned char> enc_out_;
};

/* Sign with a fixture certificate's private key using the platform provider. */
std::vector<BYTE> SignFixture(PCCERT_CONTEXT issuer, LPCSTR type,
                              const void *info)
{
  HCRYPTPROV_OR_NCRYPT_KEY_HANDLE key      = 0;
  DWORD                           spec     = 0;
  BOOL                            free_key = FALSE;
  CRYPT_ALGORITHM_IDENTIFIER      alg      = {};
  alg.pszObjId                             = (LPSTR)szOID_RSA_SHA256RSA;
  std::vector<BYTE> der;
  DWORD             len = 0;
  if (!CryptAcquireCertificatePrivateKey(issuer, CRYPT_ACQUIRE_SILENT_FLAG,
                                         NULL, &key, &spec, &free_key)) {
    return der;
  }
  if (CryptSignAndEncodeCertificate(key, spec, X509_ASN_ENCODING, type, info,
                                    &alg, NULL, NULL, &len)) {
    der.resize(len);
    if (CryptSignAndEncodeCertificate(key, spec, X509_ASN_ENCODING, type, info,
                                      &alg, NULL, der.data(), &len)) {
      der.resize(len);
    } else {
      der.clear();
    }
  }
  if (free_key) {
    CryptReleaseContext((HCRYPTPROV)key, 0);
  }
  return der;
}

PCCERT_CONTEXT SignLeaf(PCCERT_CONTEXT leaf, PCCERT_CONTEXT issuer)
{
  CERT_INFO info                     = *leaf->pCertInfo;
  info.Issuer                        = issuer->pCertInfo->Subject;
  info.SignatureAlgorithm.pszObjId   = (LPSTR)szOID_RSA_SHA256RSA;
  info.SignatureAlgorithm.Parameters = {};
  std::vector<BYTE> der = SignFixture(issuer, X509_CERT_TO_BE_SIGNED, &info);
  if (der.empty()) {
    return nullptr;
  }
  PCCERT_CONTEXT cert = CertCreateCertificateContext(
    X509_ASN_ENCODING, der.data(), (DWORD)der.size());
  DWORD len = 0;
  if (cert == nullptr || !CertGetCertificateContextProperty(
                           leaf, CERT_KEY_PROV_INFO_PROP_ID, NULL, &len)) {
    CertFreeCertificateContext(cert);
    return nullptr;
  }
  std::vector<BYTE> key_info(len);
  if (!CertGetCertificateContextProperty(leaf, CERT_KEY_PROV_INFO_PROP_ID,
                                         key_info.data(), &len) ||
      !CertSetCertificateContextProperty(cert, CERT_KEY_PROV_INFO_PROP_ID, 0,
                                         key_info.data())) {
    CertFreeCertificateContext(cert);
    return nullptr;
  }
  return cert;
}

FILETIME FixtureTime(int days)
{
  FILETIME now;
  GetSystemTimeAsFileTime(&now);
  ULARGE_INTEGER ticks;
  ticks.LowPart       = now.dwLowDateTime;
  ticks.HighPart      = now.dwHighDateTime;
  ticks.QuadPart     += (LONGLONG)days * 86400 * 10000000;
  now.dwLowDateTime   = ticks.LowPart;
  now.dwHighDateTime  = ticks.HighPart;
  return now;
}

std::string MakeCrl(PCCERT_CONTEXT ca, PCCERT_CONTEXT leaf, bool revoked,
                    bool expired)
{
  if (ca == nullptr) {
    return std::string();
  }
  CRL_INFO  info                   = {};
  CRL_ENTRY entry                  = {};
  info.dwVersion                   = CRL_V2;
  info.SignatureAlgorithm.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
  info.Issuer                      = ca->pCertInfo->Subject;
  info.ThisUpdate                  = FixtureTime(-2);
  info.NextUpdate                  = FixtureTime(expired ? -1 : 1);
  if (revoked) {
    entry.SerialNumber   = leaf->pCertInfo->SerialNumber;
    entry.RevocationDate = info.ThisUpdate;
    info.cCRLEntry       = 1;
    info.rgCRLEntry      = &entry;
  }
  std::vector<BYTE> der = SignFixture(ca, X509_CERT_CRL_TO_BE_SIGNED, &info);
  if (der.empty()) {
    return std::string();
  }
  DWORD len = 0;
  if (!CryptBinaryToStringA(der.data(), (DWORD)der.size(), CRYPT_STRING_BASE64,
                            NULL, &len)) {
    return std::string();
  }
  std::string pem(len, '\0');
  if (!CryptBinaryToStringA(der.data(), (DWORD)der.size(), CRYPT_STRING_BASE64,
                            &pem[0], &len)) {
    return std::string();
  }
  pem.resize(len);
  return "-----BEGIN X509 CRL-----\n" + pem + "-----END X509 CRL-----\n";
}

class SchannelServerCtx : public TlsServerCtx {
public:
  ~SchannelServerCtx() override
  {
    if (have_cred_) {
      FreeCredentialsHandle(&cred_);
    }
    if (cert_ != NULL) {
      CertFreeCertificateContext(cert_);
    }
    CertFreeCertificateContext(ca_);
  }

  bool Init(TlsCertKind kind)
  {
    SCH_CREDENTIALS creds;
    SECURITY_STATUS ss;
    TimeStamp       ts;

    cert_ = MakeSelfSignedCert(kind);
    if (cert_ == NULL) {
      return false;
    }

    if (kind == kTlsCertRevocable) {
      ca_ = MakeSelfSignedCert(kTlsCertValid, true);
      PCCERT_CONTEXT signed_leaf =
        ca_ == nullptr ? nullptr : SignLeaf(cert_, ca_);
      if (signed_leaf == nullptr) {
        return false;
      }
      CertFreeCertificateContext(cert_);
      cert_ = signed_leaf;
    }

    memset(&creds, 0, sizeof(creds));
    creds.dwVersion = SCH_CREDENTIALS_VERSION;
    creds.cCreds    = 1;
    creds.paCred    = &cert_;
    creds.dwFlags   = SCH_USE_STRONG_CRYPTO;

    ss = AcquireCredentialsHandleA(NULL, (SEC_CHAR *)UNISP_NAME_A,
                                   SECPKG_CRED_INBOUND, NULL, &creds, NULL,
                                   NULL, &cred_, &ts);
    if (ss != SEC_E_OK) {
      return false;
    }
    have_cred_ = true;

    PCCERT_CONTEXT anchor = ca_ == nullptr ? cert_ : ca_;
    ca_pem_ = DerToPem(anchor->pbCertEncoded, anchor->cbCertEncoded);
    return !ca_pem_.empty();
  }

  std::unique_ptr<TlsServerConn> NewConn() override
  {
    return std::unique_ptr<TlsServerConn>(new SchannelServerConn(&cred_));
  }

  std::string CaPEM() const override
  {
    return ca_pem_;
  }

  std::string CrlPEM(bool revoked, bool expired) const override
  {
    return MakeCrl(ca_, cert_, revoked, expired);
  }

private:
  PCCERT_CONTEXT ca_ = nullptr;
  CredHandle     cred_;
  bool           have_cred_ = false;
  PCCERT_CONTEXT cert_      = nullptr;
  std::string    ca_pem_;
};

}  // namespace

std::unique_ptr<TlsServerCtx> TlsServerCtx::Create(TlsCertKind kind)
{
  std::unique_ptr<SchannelServerCtx> ctx(new SchannelServerCtx());
  /* The Schannel server presents a self-signed certificate generated by
   * CertCreateSelfSignCertificate(); time-window, CN-only and wildcard
   * negative kinds stay unimplemented here so those existing tests skip. */
  if (kind == kTlsCertExpired || kind == kTlsCertNotYetValid ||
      kind == kTlsCertCNOnly || kind == kTlsCertPartialWildcard) {
    return nullptr;
  }
  if (!ctx->Init(kind)) {
    return nullptr;
  }
  return std::unique_ptr<TlsServerCtx>(ctx.release());
}

}  // namespace test
}  // namespace ares

#  else  /* no server-side TLS termination for the compiled-in backend */

/* Provide a null factory so the mock DoT tests link and skip gracefully. */
namespace ares {
namespace test {

std::unique_ptr<TlsServerCtx> TlsServerCtx::Create(TlsCertKind kind)
{
  (void)kind;
  return nullptr;
}

}  // namespace test
}  // namespace ares

#  endif /* CARES_CRYPTO_OPENSSL / CARES_CRYPTO_SCHANNEL */

#endif   /* CARES_USE_CRYPTO */
