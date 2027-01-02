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

/* Focused DNS-over-TLS edge-case tests driven through the gmock mock server.
 *
 * Unlike the socketpair backend harness (ares-test-tls.cc), these run a real
 * ares_gethostbyname() through the full process loop against a MockServer that
 * terminates TLS with whichever crypto backend c-ares was built against.  That
 * means the same tests exercise the OpenSSL and Schannel client backends
 * without either needing the other's library.  We only sanity check the
 * edge cases specific to TLS, not the whole query suite. */

#include "ares-test.h"

extern "C" {
// Remove command-line defines of package variables for the test project...
#undef PACKAGE_NAME
#undef PACKAGE_BUGREPORT
#undef PACKAGE_STRING
#undef PACKAGE_TARNAME
// ... so we can include the library's config without symbol redefinitions.
#include "ares_private.h"
}

/* Needs the crypto subsystem and symbol visibility into the library
 * (ares_tls_set_cadata / channel->crypto_ctx).  Backend-agnostic and not
 * POSIX-only: runs anywhere the mock server's TLS termination is available. */
#if defined(CARES_USE_CRYPTO) && !defined(CARES_SYMBOL_HIDING)

#  include <functional>
#  include <memory>
#  include <sstream>
#  include <vector>

using testing::_;

namespace ares {
namespace test {

/* Channel options for the mock DoT tests: deterministic (no search domains,
 * no query cache), the library's default flags, and the given query
 * timeout */
static const int          kDoTOptMask = ARES_OPT_DOMAINS | ARES_OPT_TIMEOUTMS |
                                        ARES_OPT_TRIES | ARES_OPT_QUERY_CACHE |
                                        ARES_OPT_FLAGS;

/* Long, so the promptness checks have a wide margin on slow (valgrind/ASAN)
 * CI legs, and a slow runner can't time a query out */
static const unsigned int kDoTTimeoutMs = 5000;

static struct ares_options *DoTOptions(struct ares_options *opts,
                                       unsigned int timeout_ms, int flags)
{
  memset(opts, 0, sizeof(*opts));
  opts->ndomains       = 0;
  opts->timeout        = (int)timeout_ms;
  opts->tries          = 2;
  opts->qcache_max_ttl = 0;
  opts->flags          = flags;
  return opts;
}

/* A MockChannelOptsTest whose mock server is a DoT server presenting a
 * certificate of the given kind.  trust injects the server's CA into the
 * client trust store; verify selects the URI verification mode; hostname
 * (optional) sets SNI / the authentication name. */
class MockDoTServerTest : public MockChannelOptsTest {
public:
  MockDoTServerTest(TlsCertKind kind = kTlsCertValid, bool trust = true,
                    const char  *verify     = "strict",
                    const char  *hostname   = kMockDoTHostname,
                    unsigned int timeout_ms = kDoTTimeoutMs,
                    int flags = ARES_FLAG_EDNS, int family = AF_INET)
    : MockChannelOptsTest(
        1, family, false, false, DoTOptions(&opts_, timeout_ms, flags),
        kDoTOptMask,
        MockTLSConfig(TlsServerCtx::Create(kind), trust, verify, hostname))
  {
  }

  void SetUp() override
  {
    if (tls_ctx_ == nullptr) {
      GTEST_SKIP() << "no mock DoT server backend for this crypto build "
                      "or certificate kind";
    }
  }

  /* Answer A queries for name with 1.2.3.4 */
  void ReplyA(const char *name)
  {
    std::unique_ptr<DNSPacket> rsp(new DNSPacket());
    rsp->set_response()
      .set_aa()
      .add_question(new DNSQuestion(name, T_A))
      .add_answer(new DNSARR(name, 100, { 1, 2, 3, 4 }));
    ON_CALL(server_, OnRequest(name, T_A))
      .WillByDefault(SetReply(&server_, rsp.get()));
    rsps_.push_back(std::move(rsp));
  }

  void Query(HostResult *result, const char *name = kMockDoTHostname)
  {
    ares_gethostbyname(channel_, name, AF_INET, HostCallback, result);
    Process();
    EXPECT_TRUE(result->done_);
  }

  /* Look up name, expecting the 1.2.3.4 ReplyA() answers with on the first
   * attempt: a request lost on the way would only be answered once its
   * retry is sent, after the query timed out */
  void QueryA(const char *name)
  {
    HostResult result;
    Query(&result, name);
    EXPECT_EQ(ARES_SUCCESS, result.status_);
    EXPECT_EQ(0, result.timeouts_);
    ASSERT_EQ((size_t)1, result.host_.addrs_.size());
    EXPECT_EQ("1.2.3.4", result.host_.addrs_[0]);
  }

  /* The query must fail, and promptly: a failure mishandled as WOULDBLOCK
   * would only end at the (long) query timeout */
  void ExpectPromptFailure(unsigned int timeout_ms)
  {
    HostResult result;
    auto       start = std::chrono::steady_clock::now();
    Query(&result);
    auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - start)
                        .count();
    EXPECT_NE(ARES_SUCCESS, result.status_);
    EXPECT_LT(elapsed_ms, timeout_ms);
  }

  /* Drive the client and server by hand while the server stalls the TLS
   * handshake (kTlsHsStall).  Returns true once select() idles to its timeout
   * with the ClientHello delivered: the client is blocked waiting to read, not
   * spinning on a writable socket. */
  bool PumpUntilHandshakeIdle()
  {
    bool saw_idle = false;
    for (int iter = 0; iter < 200 && !saw_idle; iter++) {
      fd_set                  readers;
      fd_set                  writers;
      int                     nfds = 0;
      struct timeval          tv;
      std::set<ares_socket_t> sfds = server_.fds();

      FD_ZERO(&readers);
      FD_ZERO(&writers);
      nfds = ares_fds(channel_, &readers, &writers);
      for (ares_socket_t f : sfds) {
        FD_SET(f, &readers);
        if ((int)f + 1 > nfds) {
          nfds = (int)f + 1;
        }
      }

      tv.tv_sec  = 0;
      tv.tv_usec = 20 * 1000;
      if (select(nfds, &readers, &writers, nullptr, &tv) == 0) {
        /* Nothing ready within the timeout: the client is blocked on read, not
         * spinning on a writable socket.  Only accept this once the ClientHello
         * has reached the server, so a pre-connect lull can't masquerade as the
         * settled state. */
        if (server_.PendingTLSHandshakes() > 0) {
          saw_idle = true;
        }
        continue;
      }
      ares_process(channel_, &readers, &writers);
      for (ares_socket_t f : sfds) {
        if (FD_ISSET(f, &readers)) {
          server_.ProcessFD(f);
        }
      }
    }
    return saw_idle;
  }

private:
  /* The replies ReplyA() configured, which the mock server points to */
  std::vector<std::unique_ptr<DNSPacket>> rsps_;
  struct ares_options                     opts_;
};

/* One DoT server and one plaintext server.  The plaintext one comes first in
 * the configuration, and both answer unless a test says otherwise. */
class MockDoTMixedTest : public MockDoTServerTest {
public:
  MockDoTMixedTest(TlsCertKind kind = kTlsCertValid, int flags = 0)
    : MockDoTServerTest(kind, true, "strict", kMockDoTHostname, kDoTTimeoutMs,
                        ARES_FLAG_EDNS | flags)
  {
    servers_.push_back(
      std::unique_ptr<NiceMockServer>(new NiceMockServer(AF_INET, 0)));
    plain_ = servers_.back().get();
  }

  void SetUp() override
  {
    MockDoTServerTest::SetUp();
    if (IsSkipped()) {
      return;
    }

    char *dot = ares_get_servers_csv(channel_);
    dot_csv_  = dot;
    ares_free_string(dot);
    SetServers(PlainCsv() + "," + dot_csv_);
    ReplyA("www.example.com");
    Reply(plain_, "www.example.com", NOERROR, 5);
  }

  void SetServers(const std::string &csv)
  {
    EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel_, csv.c_str()));
  }

  std::string PlainCsv() const
  {
    std::stringstream ss;
    ss << "dns://127.0.0.1:" << plain_->udpport()
       << "?tcpport=" << plain_->tcpport();
    return ss.str();
  }

  /* Configure the plaintext server, the DoT server, and one more DoT server
   * with the given parameters, which is returned */
  NiceMockServer *AddDoTServer(
    const std::string &params = std::string("?hostname=") + kMockDoTHostname)
  {
    servers_.push_back(
      std::unique_ptr<NiceMockServer>(new NiceMockServer(AF_INET, 0)));
    NiceMockServer *server = servers_.back().get();
    server->SetTLSCtx(tls_ctx_);

    std::stringstream ss;
    ss << PlainCsv() << "," << dot_csv_
       << ",dns+tls://127.0.0.1:" << server->tcpport() << params;
    SetServers(ss.str());
    return server;
  }

  /* Answer A queries for name with the given rcode, and 1.2.3.last if it is
   * NOERROR */
  void Reply(NiceMockServer *server, const char *name, int rcode, byte last = 0)
  {
    std::unique_ptr<DNSPacket> rsp(new DNSPacket());
    rsp->set_response().set_aa().set_rcode(rcode).add_question(
      new DNSQuestion(name, T_A));
    if (rcode == NOERROR) {
      rsp->add_answer(new DNSARR(name, 100, { 1, 2, 3, last }));
    }
    ON_CALL(*server, OnRequest(name, T_A))
      .WillByDefault(SetReply(server, rsp.get()));
    mixed_rsps_.push_back(std::move(rsp));
  }

  /* Look up www.example.com.  addr is the expected address, if any. */
  void Lookup(int status, const char *addr = nullptr)
  {
    HostResult result;
    Query(&result, "www.example.com");
    EXPECT_EQ(status, result.status_);
    if (addr != nullptr) {
      ASSERT_EQ((size_t)1, result.host_.addrs_.size());
      EXPECT_EQ(addr, result.host_.addrs_[0]);
    }
  }

  NiceMockServer *plain_;
  std::string     dot_csv_;

private:
  std::vector<std::unique_ptr<DNSPacket>> mixed_rsps_;
};

/* The certificate is expired, so no DoT connection can be established */
class MockDoTMixedDownTest : public MockDoTMixedTest {
public:
  MockDoTMixedDownTest(int flags = 0) : MockDoTMixedTest(kTlsCertExpired, flags)
  {
  }
};

class MockDoTMixedDowngradeTest : public MockDoTMixedDownTest {
public:
  MockDoTMixedDowngradeTest()
    : MockDoTMixedDownTest(ARES_FLAG_DNS_ALLOW_DOWNGRADE)
  {
  }
};

TEST_F(MockDoTMixedTest, PrefersDoT)
{
  EXPECT_CALL(*plain_, OnRequest(_, _)).Times(0);
  Lookup(ARES_SUCCESS, "1.2.3.4");
  Lookup(ARES_SUCCESS, "1.2.3.4");
}

/* Failures of the DoT server don't make the plaintext one more attractive */
TEST_F(MockDoTMixedTest, FailuresKeepDoT)
{
  EXPECT_CALL(*plain_, OnRequest(_, _)).Times(0);
  /* An answer from the DoT server is reported as it is */
  Reply(&server_, "www.example.com", SERVFAIL);
  Lookup(ARES_ESERVFAIL);
  Reply(&server_, "www.example.com", NOERROR, 4);
  Lookup(ARES_SUCCESS, "1.2.3.4");
}

/* A random server is only picked among the DoT servers */
TEST_F(MockDoTMixedTest, Rotate)
{
  channel_->rotate = ARES_TRUE;
  EXPECT_CALL(*plain_, OnRequest(_, _)).Times(0);
  for (int i = 0; i < 20; i++) {
    Lookup(ARES_SUCCESS, "1.2.3.4");
  }
}

/* A probe has the question of the query, so it must not reach a plaintext
 * server that failed before the DoT servers were configured */
TEST_F(MockDoTMixedTest, NoPlaintextProbe)
{
  channel_->server_retry_chance = 1;
  channel_->server_retry_delay  = 0;

  SetServers(PlainCsv());
  Reply(plain_, "www.example.com", SERVFAIL);
  Lookup(ARES_ESERVFAIL);

  /* The first query makes one DoT server fail, which is then not probed
   * because of the long delay */
  channel_->server_retry_delay = 60 * 1000;
  NiceMockServer *second       = AddDoTServer();
  Reply(&server_, "www.example.com", SERVFAIL);
  Reply(second, "www.example.com", NOERROR, 6);

  EXPECT_CALL(*plain_, OnRequest(_, _)).Times(0);
  EXPECT_CALL(server_, OnRequest("www.example.com", T_A)).Times(1);
  Lookup(ARES_SUCCESS, "1.2.3.6");
  Lookup(ARES_SUCCESS, "1.2.3.6");
}

/* A failed DoT server is still probed, though the plaintext server behind it
 * has no failures */
TEST_F(MockDoTMixedTest, ProbesDoT)
{
  channel_->server_retry_chance = 1;
  channel_->server_retry_delay  = 0;

  NiceMockServer *second = AddDoTServer();
  Reply(&server_, "www.example.com", SERVFAIL);
  Reply(second, "www.example.com", NOERROR, 6);

  EXPECT_CALL(*plain_, OnRequest(_, _)).Times(0);
  EXPECT_CALL(server_, OnRequest("www.example.com", T_A)).Times(2);
  Lookup(ARES_SUCCESS, "1.2.3.6");
  Lookup(ARES_SUCCESS, "1.2.3.6");
}

/* A query that the DoT server never answers times out */
TEST_F(MockDoTMixedTest, NoAnswer)
{
  HostResult result;

  channel_->timeout = 200;
  Reply(plain_, "silent.example.com", NOERROR, 5);
  EXPECT_CALL(*plain_, OnRequest(_, _)).Times(0);
  Query(&result, "silent.example.com");
  EXPECT_EQ(ARES_ETIMEOUT, result.status_);
}

/* The query ends with the status of the failed DoT connection */
TEST_F(MockDoTMixedDownTest, NoDowngrade)
{
  int failures = 0;
  ares_set_server_state_callback(
    channel_,
    [](const char *, ares_bool_t success, int, void *data) {
      EXPECT_FALSE(success);
      (*static_cast<int *>(data))++;
    },
    &failures);
  EXPECT_CALL(server_, OnRequest(_, _)).Times(0);
  EXPECT_CALL(*plain_, OnRequest(_, _)).Times(0);
  Lookup(ARES_ECONNREFUSED);
  /* Two tries for the one DoT server, none for the plaintext one */
  EXPECT_EQ(2, failures);
  Lookup(ARES_ECONNREFUSED);
}

/* Opportunistic mode accepts the expired certificate, so the query would be
 * answered if it could move on from the strict server */
TEST_F(MockDoTMixedDownTest, StrictToOpportunistic)
{
  for (const char *params : { "", "?verify=opportunistic" }) {
    NiceMockServer *opportunistic = AddDoTServer(params);
    Reply(opportunistic, "www.example.com", NOERROR, 6);
    EXPECT_CALL(*opportunistic, OnRequest(_, _)).Times(0);
    EXPECT_CALL(*plain_, OnRequest(_, _)).Times(0);
    Lookup(ARES_ECONNREFUSED);
    Lookup(ARES_ECONNREFUSED);
  }
}

/* The plaintext server is used once it is the only one configured */
TEST_F(MockDoTMixedDownTest, PlaintextOnly)
{
  Lookup(ARES_ECONNREFUSED);
  SetServers(PlainCsv());
  Lookup(ARES_SUCCESS, "1.2.3.5");
}

TEST_F(MockDoTMixedDowngradeTest, DowngradeAllowed)
{
  EXPECT_CALL(server_, OnRequest(_, _)).Times(0);
  Lookup(ARES_SUCCESS, "1.2.3.5");
  Lookup(ARES_SUCCESS, "1.2.3.5");
}

/* The opportunistic server is the next best one */
TEST_F(MockDoTMixedDowngradeTest, DowngradeToOpportunistic)
{
  NiceMockServer *opportunistic = AddDoTServer("?verify=opportunistic");
  Reply(opportunistic, "www.example.com", NOERROR, 6);
  EXPECT_CALL(server_, OnRequest(_, _)).Times(0);
  EXPECT_CALL(*plain_, OnRequest(_, _)).Times(0);
  Lookup(ARES_SUCCESS, "1.2.3.6");
  Lookup(ARES_SUCCESS, "1.2.3.6");
}

/* Allowing a downgrade doesn't change which server is preferred */
class MockDoTMixedAllowedTest : public MockDoTMixedTest {
public:
  MockDoTMixedAllowedTest()
    : MockDoTMixedTest(kTlsCertValid, ARES_FLAG_DNS_ALLOW_DOWNGRADE)
  {
  }
};

TEST_F(MockDoTMixedAllowedTest, PrefersDoT)
{
  EXPECT_CALL(*plain_, OnRequest(_, _)).Times(0);
  channel_->rotate = ARES_TRUE;
  for (int i = 0; i < 20; i++) {
    Lookup(ARES_SUCCESS, "1.2.3.4");
  }
}

/* Verification modes against certificates that chain to the test CA */
struct DoTVerifyCase {
  const char *name;
  TlsCertKind cert;
  bool        trust;
  const char *verify;
  const char *hostname;
  bool        succeeds;
};

class MockDoTVerifyTest : public MockDoTServerTest,
                          public ::testing::WithParamInterface<DoTVerifyCase> {
public:
  MockDoTVerifyTest()
    : MockDoTServerTest(GetParam().cert, GetParam().trust, GetParam().verify,
                        GetParam().hostname)
  {
  }
};

TEST_P(MockDoTVerifyTest, Query)
{
  const DoTVerifyCase &c = GetParam();
  HostResult           result;

  if (c.succeeds) {
    ReplyA(kMockDoTHostname);
  } else {
    /* Verification fails during the handshake, before the query is sent */
    EXPECT_CALL(server_, OnRequest(kMockDoTHostname, T_A)).Times(0);
  }

  Query(&result);
  if (c.succeeds) {
    EXPECT_EQ(ARES_SUCCESS, result.status_);
    std::stringstream ss;
    ss << result.host_;
    EXPECT_EQ("{'dot.example.com' aliases=[] addrs=[1.2.3.4]}", ss.str());
  } else {
    /* A failed verification is retried like a refused connection */
    EXPECT_EQ(ARES_ECONNREFUSED, result.status_);
  }
}

static const DoTVerifyCase kDoTVerifyCases[] = {
  { "Strict",                 kTlsCertValid,           true,  "strict",        kMockDoTHostname,    true  },
  /* default resolves to strict with a name, opportunistic without (RFC 8310) */
  { "DefaultWithName",        kTlsCertValid,           true,  "default",       kMockDoTHostname,    true  },
  { "DefaultNoNameUntrusted", kTlsCertValid,           false, "default",       nullptr,             true  },
  /* Opportunistic encrypts without verifying */
  { "OpportunisticUntrusted", kTlsCertValid,           false, "opportunistic", nullptr,
   true                                                                                                   },
  { "StrictUntrusted",        kTlsCertValid,           false, "strict",        kMockDoTHostname,
   false                                                                                                  },
  { "StrictNameMismatch",     kTlsCertValid,           true,  "strict",        "wrong.example.com",
   false                                                                                                  },
  { "DefaultNameMismatch",    kTlsCertValid,           true,  "default",       "wrong.example.com",
   false                                                                                                  },
  { "StrictExpired",          kTlsCertExpired,         true,  "strict",        kMockDoTHostname,    false },
  { "StrictNotYetValid",      kTlsCertNotYetValid,     true,  "strict",        kMockDoTHostname,
   false                                                                                                  },
  /* The name only in the subject CN, and a partial wildcard: the reference
   * identity is matched against SAN dNSName entries only, and a wildcard must
   * be a whole label (RFC 9525 section 6.3) */
  { "StrictCNOnly",           kTlsCertCNOnly,          true,  "strict",        kMockDoTHostname,    false },
  { "StrictPartialWildcard",  kTlsCertPartialWildcard, true,  "strict",
   kMockDoTHostname,                                                                                false },
};

INSTANTIATE_TEST_SUITE_P(Modes, MockDoTVerifyTest,
                         ::testing::ValuesIn(kDoTVerifyCases),
                         [](const testing::TestParamInfo<DoTVerifyCase> &info) {
                           return std::string(info.param.name);
                         });

#  if defined(CARES_CRYPTO_OPENSSL) && !defined(_WIN32) && !defined(__APPLE__)
/* The server's CA is only known through SSL_CERT_FILE, which OpenSSL reads
 * when the first TLS connection of the channel loads the trust anchors */
class MockDoTEnvCATest : public MockDoTServerTest,
                         public ::testing::WithParamInterface<bool> {
public:
  MockDoTEnvCATest()
    : MockDoTServerTest(kTlsCertValid, false, "strict", kMockDoTHostname,
                        kDoTTimeoutMs,
                        ARES_FLAG_EDNS | (GetParam() ? ARES_FLAG_NOENV : 0))
  {
  }
};

TEST_P(MockDoTEnvCATest, Query)
{
  TempFile   bundle(tls_ctx_->CaPEM());
  EnvValue   env("SSL_CERT_FILE", bundle.filename());
  HostResult result;

  if (GetParam()) {
    /* ARES_FLAG_NOENV: the environment must not add a trusted CA */
    EXPECT_CALL(server_, OnRequest(kMockDoTHostname, T_A)).Times(0);
    Query(&result);
    EXPECT_EQ(ARES_ECONNREFUSED, result.status_);
  } else {
    ReplyA(kMockDoTHostname);
    QueryA(kMockDoTHostname);
  }
}

INSTANTIATE_TEST_SUITE_P(Flags, MockDoTEnvCATest,
                         ::testing::Values(false, true),
                         [](const testing::TestParamInfo<bool> &info) {
                           return std::string(info.param ? "NoEnv" : "Env");
                         });
#  endif

/* A CA that did not issue any certificate (its key was not kept) */
static const char * const kOtherCA =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIBrjCCAVOgAwIBAgIUJiZyWhhksZNlYd1efdpKOfO/7tQwCgYIKoZIzj0EAwIw\n"
  "IzEhMB8GA1UEAwwYYy1hcmVzIHVucmVsYXRlZCB0ZXN0IENBMCAXDTI2MTIzMDA1\n"
  "MjAwMFoYDzIxMjYxMjA2MDUyMDAwWjAjMSEwHwYDVQQDDBhjLWFyZXMgdW5yZWxh\n"
  "dGVkIHRlc3QgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQkHn/pOpg5Clfu\n"
  "jPbBw0pRcHFOTjm5f2ZbOxdk5M16EVmXpf1+4aZ7q0GVvBZ6vdLIgzHXlWtFgDTZ\n"
  "vyMP60Rwo2MwYTAdBgNVHQ4EFgQUJazqREWr6ccpuh1A0ZyjTF3NcF0wHwYDVR0j\n"
  "BBgwFoAUJazqREWr6ccpuh1A0ZyjTF3NcF0wDwYDVR0TAQH/BAUwAwEB/zAOBgNV\n"
  "HQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwIDSQAwRgIhAJzAnk6kxe2+iqDZxIUgR3UL\n"
  "jF30Hf6jGnE0K3+pq/i0AiEA5VXJNz8fkn6xAxFlQznp7EVMFFjn4maLQ8lHzjmd\n"
  "Vbw=\n"
  "-----END CERTIFICATE-----\n";

/* The server's CA is not trusted until ares_set_tls_cadata() is called */
class MockDoTSetCATest : public MockDoTServerTest {
public:
  MockDoTSetCATest(int flags = ARES_FLAG_EDNS)
    : MockDoTServerTest(kTlsCertValid, false, "strict", kMockDoTHostname,
                        kDoTTimeoutMs, flags)
  {
  }

  ares_status_t SetCA(const std::string &pem, unsigned int flags = 0)
  {
    return ares_set_tls_cadata(
      channel_, reinterpret_cast<const unsigned char *>(pem.data()), pem.size(),
      flags);
  }

  /* The certificate of the server must not verify */
  void ExpectRefused()
  {
    HostResult result;
    Query(&result);
    EXPECT_EQ(ARES_ECONNREFUSED, result.status_);
  }
};

TEST_F(MockDoTSetCATest, Trusted)
{
  ReplyA(kMockDoTHostname);
  ExpectRefused();
  EXPECT_EQ(ARES_SUCCESS, SetCA(tls_ctx_->CaPEM()));
  QueryA(kMockDoTHostname);
}

TEST_F(MockDoTSetCATest, Exclusive)
{
  ReplyA(kMockDoTHostname);
  EXPECT_EQ(ARES_SUCCESS,
            SetCA(kOtherCA + tls_ctx_->CaPEM(), ARES_TLS_CADATA_EXCLUSIVE));
  QueryA(kMockDoTHostname);
}

/* Each call replaces the certificates of the previous one.  The server resumes
 * sessions, which must not carry the trust in its certificate over: OpenSSL
 * doesn't verify it again in that case, so they are not resumed.  Schannel has
 * its own session cache, but the certificate is verified in any case. */
TEST_F(MockDoTSetCATest, Replaced)
{
  ReplyA(kMockDoTHostname);
  EXPECT_EQ(ARES_SUCCESS, SetCA(tls_ctx_->CaPEM()));
  QueryA(kMockDoTHostname);

  EXPECT_EQ(ARES_SUCCESS, SetCA(kOtherCA));
  ExpectRefused();

  EXPECT_EQ(ARES_SUCCESS, SetCA(tls_ctx_->CaPEM()));
  QueryA(kMockDoTHostname);

  EXPECT_EQ(ARES_SUCCESS, SetCA(kOtherCA, ARES_TLS_CADATA_EXCLUSIVE));
  ExpectRefused();

  EXPECT_EQ(ARES_SUCCESS, SetCA(tls_ctx_->CaPEM()));
  QueryA(kMockDoTHostname);

  /* Back to the certificates of the system */
  EXPECT_EQ(ARES_SUCCESS, ares_set_tls_cadata(channel_, nullptr, 0, 0));
  ExpectRefused();
#  if defined(CARES_CRYPTO_OPENSSL)
  EXPECT_EQ(0, server_.TLSResumedHandshakes());
#  endif
}

/* A failed call leaves the trusted certificates as they are */
TEST_F(MockDoTSetCATest, Invalid)
{
  std::string ca = tls_ctx_->CaPEM();

  ReplyA(kMockDoTHostname);
  EXPECT_EQ(ARES_SUCCESS, SetCA(ca, ARES_TLS_CADATA_EXCLUSIVE));
  EXPECT_EQ(ARES_EBADSTR, SetCA("not a certificate"));
  EXPECT_EQ(ARES_EBADSTR,
            SetCA("not a certificate", ARES_TLS_CADATA_EXCLUSIVE));
  EXPECT_EQ(ARES_EFORMERR, SetCA(""));
  EXPECT_EQ(ARES_EFORMERR, SetCA(kOtherCA, 1u << 31));
  EXPECT_EQ(ARES_EFORMERR, ares_set_tls_cadata(channel_, nullptr, 0,
                                               ARES_TLS_CADATA_EXCLUSIVE));
  EXPECT_EQ(ARES_EFORMERR,
            ares_set_tls_cadata(
              nullptr, reinterpret_cast<const unsigned char *>(ca.data()),
              ca.size(), 0));
  QueryA(kMockDoTHostname);
}

/* Certificates that can't be decoded are skipped.  The query only succeeds if
 * the last certificate was loaded. */
TEST_F(MockDoTSetCATest, SkipsBadCertificates)
{
  const std::string begin      = "-----BEGIN CERTIFICATE-----\n";
  const std::string end        = "-----END CERTIFICATE-----\n";
  const std::string bad_base64 = begin + "!!!!\n" + end;
  const std::string bad_der    = begin + "AAAA\n" + end;
  const std::string bad        = bad_base64 + bad_der + begin + end;

  ReplyA(kMockDoTHostname);
  EXPECT_EQ(ARES_EBADSTR, SetCA(bad, ARES_TLS_CADATA_EXCLUSIVE));
  EXPECT_EQ(ARES_SUCCESS,
            SetCA(bad + tls_ctx_->CaPEM(), ARES_TLS_CADATA_EXCLUSIVE));
  QueryA(kMockDoTHostname);

  EXPECT_EQ(ARES_SUCCESS, SetCA(kOtherCA, ARES_TLS_CADATA_EXCLUSIVE));
  ExpectRefused();
  EXPECT_EQ(ARES_SUCCESS, SetCA(kOtherCA + bad + "text\n" + tls_ctx_->CaPEM(),
                                ARES_TLS_CADATA_EXCLUSIVE));
  QueryA(kMockDoTHostname);
}

/* The same with the certificates in a file */
TEST_F(MockDoTSetCATest, File)
{
  TempFile ca(tls_ctx_->CaPEM());
  TempFile other(kOtherCA);

  ReplyA(kMockDoTHostname);
  ExpectRefused();
  EXPECT_EQ(ARES_SUCCESS, ares_set_tls_cafile(channel_, ca.filename(), 0));
  QueryA(kMockDoTHostname);

  EXPECT_EQ(ARES_SUCCESS, ares_set_tls_cafile(channel_, other.filename(),
                                              ARES_TLS_CADATA_EXCLUSIVE));
  ExpectRefused();
  EXPECT_EQ(ARES_SUCCESS, ares_set_tls_cafile(channel_, ca.filename(),
                                              ARES_TLS_CADATA_EXCLUSIVE));
  QueryA(kMockDoTHostname);

  /* Back to the certificates of the system */
  EXPECT_EQ(ARES_SUCCESS, ares_set_tls_cafile(channel_, nullptr, 0));
  ExpectRefused();
}

/* A failed call leaves the trusted certificates as they are.  An empty file
 * must not bring the certificates of the system back. */
TEST_F(MockDoTSetCATest, InvalidFile)
{
  TempFile    ca(tls_ctx_->CaPEM());
  TempFile    text("not a certificate");
  TempFile    empty("");
  std::string missing = std::string(ca.filename()) + ".missing";

  ReplyA(kMockDoTHostname);
  EXPECT_EQ(ARES_SUCCESS, ares_set_tls_cafile(channel_, ca.filename(), 0));
  EXPECT_EQ(ARES_EFILE, ares_set_tls_cafile(channel_, missing.c_str(), 0));
  EXPECT_EQ(ARES_EBADSTR, ares_set_tls_cafile(channel_, text.filename(), 0));
  EXPECT_EQ(ARES_EBADSTR, ares_set_tls_cafile(channel_, empty.filename(), 0));
  EXPECT_EQ(ARES_EFORMERR,
            ares_set_tls_cafile(channel_, ca.filename(), 1u << 31));
  EXPECT_EQ(ARES_EFORMERR,
            ares_set_tls_cafile(channel_, nullptr, ARES_TLS_CADATA_EXCLUSIVE));
  EXPECT_EQ(ARES_EFORMERR, ares_set_tls_cafile(nullptr, ca.filename(), 0));
  QueryA(kMockDoTHostname);
}

/* A query in flight finishes on its connection, later ones use a new one.  With
 * OpenSSL it doesn't resume the session, see above. */
TEST_F(MockDoTSetCATest, QueryInFlight)
{
  HostResult result;

  ReplyA(kMockDoTHostname);
  ReplyA("again.test");
  EXPECT_EQ(ARES_SUCCESS, SetCA(tls_ctx_->CaPEM()));

  ares_gethostbyname(channel_, kMockDoTHostname, AF_INET, HostCallback,
                     &result);
  EXPECT_FALSE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, SetCA(tls_ctx_->CaPEM()));
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_EQ(0, result.timeouts_);

  QueryA("again.test");
  EXPECT_EQ(2, server_.TLSFullHandshakes() + server_.TLSResumedHandshakes());
#  if defined(CARES_CRYPTO_OPENSSL)
  EXPECT_EQ(0, server_.TLSResumedHandshakes());
#  endif
}

/* ares_dup() copies the certificates */
TEST_F(MockDoTSetCATest, Dup)
{
  ares_channel_t *copy = nullptr;

  ReplyA(kMockDoTHostname);
  EXPECT_EQ(ARES_SUCCESS, SetCA(tls_ctx_->CaPEM(), ARES_TLS_CADATA_EXCLUSIVE));
  ASSERT_EQ(ARES_SUCCESS, ares_dup(&copy, channel_));
  std::swap(copy, channel_);
  QueryA(kMockDoTHostname);
  EXPECT_EQ(ARES_SUCCESS, SetCA(kOtherCA));
  ExpectRefused();
  std::swap(copy, channel_);
  ares_destroy(copy);
  QueryA(kMockDoTHostname);
}

class MockDoTSetCAStayOpenTest : public MockDoTSetCATest {
public:
  MockDoTSetCAStayOpenTest()
    : MockDoTSetCATest(ARES_FLAG_EDNS | ARES_FLAG_STAYOPEN)
  {
  }
};

/* An idle connection is closed */
TEST_F(MockDoTSetCAStayOpenTest, IdleConnection)
{
  ReplyA(kMockDoTHostname);
  EXPECT_EQ(ARES_SUCCESS, SetCA(tls_ctx_->CaPEM()));
  QueryA(kMockDoTHostname);
  QueryA(kMockDoTHostname);
  EXPECT_EQ(1, server_.TLSFullHandshakes());

  EXPECT_EQ(ARES_SUCCESS, SetCA(kOtherCA));
  ExpectRefused();
}

#  if defined(CARES_CRYPTO_OPENSSL) && !defined(_WIN32) && !defined(__APPLE__)
/* The server's CA is one of the certificates of the system.  Other
 * certificates are trusted in addition to it, unless they are exclusive. */
TEST_F(MockDoTSetCATest, SystemCertificates)
{
  TempFile bundle(tls_ctx_->CaPEM());
  EnvValue env("SSL_CERT_FILE", bundle.filename());

  ReplyA(kMockDoTHostname);
  QueryA(kMockDoTHostname);

  EXPECT_EQ(ARES_SUCCESS, SetCA(kOtherCA));
  QueryA(kMockDoTHostname);

  EXPECT_EQ(ARES_SUCCESS, SetCA(kOtherCA, ARES_TLS_CADATA_EXCLUSIVE));
  ExpectRefused();

  /* The certificates of the system are loaded again */
  EXPECT_EQ(ARES_SUCCESS, SetCA(kOtherCA));
  QueryA(kMockDoTHostname);

  EXPECT_EQ(ARES_SUCCESS, SetCA(kOtherCA, ARES_TLS_CADATA_EXCLUSIVE));
  ExpectRefused();
  EXPECT_EQ(ARES_SUCCESS, ares_set_tls_cadata(channel_, nullptr, 0, 0));
  QueryA(kMockDoTHostname);
}
#  endif

#  if defined(CARES_CRYPTO_OPENSSL)
/* The server asks for a client certificate, with TLS 1.3 or only TLS 1.2 (the
 * parameter).  In TLS 1.3 the client completes the handshake before the server
 * has seen its certificate. */
class MockDoTClientCertTest : public MockDoTServerTest,
                              public ::testing::WithParamInterface<bool> {
public:
  MockDoTClientCertTest(const char *verify   = "strict",
                        const char *hostname = kMockDoTHostname,
                        int         flags    = ARES_FLAG_EDNS)
    : MockDoTServerTest(kTlsCertValid, true, verify, hostname, kDoTTimeoutMs,
                        flags)
  {
  }

  void SetUp() override
  {
    ASSERT_NE(nullptr, tls_ctx_);
    if (GetParam()) {
      ASSERT_TRUE(tls_ctx_->SetTLS12Only());
    }
    ASSERT_TRUE(tls_ctx_->AskClientCert(true));
    ASSERT_TRUE(tls_ctx_->NewClientCert("one", kTlsKeyP256, &one_));
    ASSERT_TRUE(tls_ctx_->NewClientCert("two", kTlsKeyRSA2048, &two_));
    ReplyA(kMockDoTHostname);
  }

  ares_status_t SetCert(const std::string &cert, const std::string &key,
                        const char *password = nullptr)
  {
    return ares_set_tls_client_cert(
      channel_, reinterpret_cast<const unsigned char *>(cert.data()),
      cert.size(), reinterpret_cast<const unsigned char *>(key.data()),
      key.size(), password);
  }

  ares_status_t SetCert(const TlsClientCert &cert)
  {
    return SetCert(cert.cert + cert.chain, cert.key);
  }

  /* The server must accept the query and take the client for cn */
  void QueryAs(const std::string &cn)
  {
    size_t handshakes = tls_ctx_->clients.size();
    QueryA(kMockDoTHostname);
    ASSERT_EQ(handshakes + 1, tls_ctx_->clients.size());
    EXPECT_EQ(cn, tls_ctx_->clients.back());
  }

  /* The server must refuse the client */
  void ExpectRefused()
  {
    size_t handshakes = tls_ctx_->clients.size();
    ExpectPromptFailure(kDoTTimeoutMs);
    EXPECT_EQ(handshakes, tls_ctx_->clients.size());
  }

protected:
  TlsClientCert one_;
  TlsClientCert two_;
};

static std::string TLSVersionName(const ::testing::TestParamInfo<bool> &info)
{
  return info.param ? "TLS12" : "TLS13";
}

INSTANTIATE_TEST_SUITE_P(TLSVersion, MockDoTClientCertTest, ::testing::Bool(),
                         TLSVersionName);

/* The intermediate certificate has to be sent along, as the server only knows
 * the root */
TEST_P(MockDoTClientCertTest, Sent)
{
  ExpectRefused();
  EXPECT_EQ(ARES_SUCCESS, SetCert(one_.cert, one_.key));
  ExpectRefused();
  EXPECT_EQ(ARES_SUCCESS, SetCert(one_));
  QueryAs("one");
}

/* The server resumes sessions, which must not carry the previous identity over.
 * The keys are of different types, which OpenSSL can hold side by side. */
TEST_P(MockDoTClientCertTest, Replaced)
{
  EXPECT_EQ(ARES_SUCCESS, SetCert(one_));
  QueryAs("one");
  EXPECT_EQ(ARES_SUCCESS, SetCert(two_));
  QueryAs("two");
  EXPECT_EQ(ARES_SUCCESS, SetCert(one_));
  QueryAs("one");
  EXPECT_EQ(ARES_SUCCESS, ares_set_tls_client_cert(channel_, nullptr, 0,
                                                   nullptr, 0, nullptr));
  ExpectRefused();
  EXPECT_EQ(0, server_.TLSResumedHandshakes());
}

/* Sessions are still resumed as long as the certificate stays the same */
TEST_P(MockDoTClientCertTest, SessionResumption)
{
  EXPECT_EQ(ARES_SUCCESS, SetCert(one_));
  QueryAs("one");
  QueryAs("one");
  EXPECT_EQ(1, server_.TLSFullHandshakes());
  EXPECT_EQ(1, server_.TLSResumedHandshakes());
}

/* A query in flight finishes on its connection, later ones use a new one */
TEST_P(MockDoTClientCertTest, QueryInFlight)
{
  HostResult result;

  ReplyA("again.test");
  EXPECT_EQ(ARES_SUCCESS, SetCert(one_));
  ares_gethostbyname(channel_, kMockDoTHostname, AF_INET, HostCallback,
                     &result);
  EXPECT_FALSE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, SetCert(two_));
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_EQ(0, result.timeouts_);

  QueryA("again.test");
  EXPECT_EQ((std::vector<std::string>{ "one", "two" }), tls_ctx_->clients);
  EXPECT_EQ(0, server_.TLSResumedHandshakes());
}

/* A failed call leaves the certificate as it is */
TEST_P(MockDoTClientCertTest, Invalid)
{
  const std::string    bad = "-----BEGIN CERTIFICATE-----\nAAAA\n"
                             "-----END CERTIFICATE-----\n";
  const unsigned char *cert =
    reinterpret_cast<const unsigned char *>(one_.cert.data());
  const unsigned char *key =
    reinterpret_cast<const unsigned char *>(one_.key.data());
  TlsClientCert weak;

  ASSERT_TRUE(tls_ctx_->NewClientCert("weak", kTlsKeyRSA1024, &weak));
  EXPECT_EQ(ARES_SUCCESS, SetCert(two_));

  EXPECT_EQ(ARES_EBADSTR, SetCert("not a certificate", one_.key));
  EXPECT_EQ(ARES_EBADSTR, SetCert(one_.key, one_.key));
  EXPECT_EQ(ARES_EBADSTR, SetCert(bad, one_.key));
  EXPECT_EQ(ARES_EBADSTR, SetCert(one_.cert + bad, one_.key));
  EXPECT_EQ(ARES_EBADSTR, SetCert(one_.cert, "not a key"));
  EXPECT_EQ(ARES_EBADSTR, SetCert(one_.cert, one_.cert));
  EXPECT_EQ(ARES_EBADSTR, SetCert(one_.cert, one_.public_key));
  EXPECT_EQ(ARES_EBADSTR, SetCert(two_.cert, two_.public_key));
  /* The key of another certificate, also of the same type */
  EXPECT_EQ(ARES_EBADSTR, SetCert(one_.cert, two_.key));
  EXPECT_EQ(ARES_EBADSTR, SetCert(one_.chain, one_.key));
  EXPECT_EQ(ARES_EBADSTR, SetCert(weak));

  EXPECT_EQ(ARES_EFORMERR, SetCert("", one_.key));
  EXPECT_EQ(ARES_EFORMERR, SetCert(one_.cert, ""));
  EXPECT_EQ(ARES_EFORMERR,
            ares_set_tls_client_cert(channel_, cert, one_.cert.size(), nullptr,
                                     0, nullptr));
  EXPECT_EQ(ARES_EFORMERR, ares_set_tls_client_cert(channel_, nullptr, 0, key,
                                                    one_.key.size(), nullptr));
  EXPECT_EQ(ARES_EFORMERR, ares_set_tls_client_cert(channel_, nullptr, 0,
                                                    nullptr, 0, "password"));
  EXPECT_EQ(ARES_EFORMERR,
            ares_set_tls_client_cert(nullptr, cert, one_.cert.size(), key,
                                     one_.key.size(), nullptr));
  QueryAs("two");
}

/* Without the password OpenSSL would ask for it on the terminal */
TEST_P(MockDoTClientCertTest, EncryptedKey)
{
  std::string cert = one_.cert + one_.chain;

  EXPECT_EQ(ARES_EBADSTR, SetCert(cert, one_.encrypted_key));
  EXPECT_EQ(ARES_EBADSTR, SetCert(cert, one_.encrypted_key, "wrong"));
  EXPECT_EQ(ARES_EBADSTR, SetCert(cert, one_.encrypted_key,
                                  std::string(100000, 'x').c_str()));
  EXPECT_EQ(ARES_SUCCESS, SetCert(cert, one_.encrypted_key, kTlsKeyPassword));
  QueryAs("one");
  /* Not needed, but not wrong */
  EXPECT_EQ(ARES_SUCCESS, SetCert(two_.cert + two_.chain, two_.key, "unused"));
  QueryAs("two");
}

TEST_P(MockDoTClientCertTest, File)
{
  TempFile    cert(one_.cert + one_.chain);
  TempFile    key(one_.encrypted_key);
  TempFile    both(two_.cert + two_.chain + two_.key);
  TempFile    key_first(two_.key + two_.cert + two_.chain);
  TempFile    empty("");
  std::string missing = std::string(cert.filename()) + ".missing";

  EXPECT_EQ(ARES_SUCCESS,
            ares_set_tls_client_certfile(channel_, cert.filename(),
                                         key.filename(), kTlsKeyPassword));
  QueryAs("one");
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_tls_client_certfile(channel_, both.filename(),
                                         both.filename(), nullptr));
  QueryAs("two");
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_tls_client_certfile(channel_, key_first.filename(),
                                         key_first.filename(), nullptr));
  QueryAs("two");

  /* A failed call leaves the certificate as it is */
  EXPECT_EQ(ARES_EFILE, ares_set_tls_client_certfile(channel_, missing.c_str(),
                                                     key.filename(), nullptr));
  EXPECT_EQ(ARES_EFILE, ares_set_tls_client_certfile(channel_, cert.filename(),
                                                     missing.c_str(), nullptr));
  EXPECT_EQ(ARES_EBADSTR,
            ares_set_tls_client_certfile(channel_, empty.filename(),
                                         key.filename(), nullptr));
  EXPECT_EQ(ARES_EBADSTR,
            ares_set_tls_client_certfile(channel_, cert.filename(),
                                         empty.filename(), nullptr));
  EXPECT_EQ(ARES_EBADSTR,
            ares_set_tls_client_certfile(channel_, cert.filename(),
                                         key.filename(), nullptr));
  EXPECT_EQ(ARES_EFORMERR, ares_set_tls_client_certfile(
                             channel_, cert.filename(), nullptr, nullptr));
  EXPECT_EQ(ARES_EFORMERR, ares_set_tls_client_certfile(
                             channel_, nullptr, key.filename(), nullptr));
  EXPECT_EQ(ARES_EFORMERR,
            ares_set_tls_client_certfile(nullptr, both.filename(),
                                         both.filename(), nullptr));
  QueryAs("two");

  EXPECT_EQ(ARES_SUCCESS,
            ares_set_tls_client_certfile(channel_, nullptr, nullptr, nullptr));
  ExpectRefused();
}

/* ares_dup() copies the certificate, which then no longer depends on the first
 * channel */
TEST_P(MockDoTClientCertTest, Dup)
{
  for (TlsKeyKind kind : { kTlsKeyP256, kTlsKeyEd25519, kTlsKeyRSA2048 }) {
    ares_channel_t *copy = nullptr;
    TlsClientCert   cert;

    ASSERT_TRUE(tls_ctx_->NewClientCert("copied", kind, &cert));
    EXPECT_EQ(ARES_SUCCESS, SetCert(cert));
    ASSERT_EQ(ARES_SUCCESS, ares_dup(&copy, channel_));
    EXPECT_EQ(ARES_SUCCESS, SetCert(one_));
    QueryAs("one");
    std::swap(copy, channel_);
    ares_destroy(copy);
    QueryAs("copied");
  }
}

/* Nothing else changes for a server that doesn't ask for a certificate */
TEST_F(MockDoTServerTest, ClientCertNotAsked)
{
  TlsClientCert cert;

  ReplyA(kMockDoTHostname);
  ASSERT_TRUE(tls_ctx_->NewClientCert("client", kTlsKeyP256, &cert));
  std::string chain = cert.cert + cert.chain;
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_tls_client_cert(
              channel_, reinterpret_cast<const unsigned char *>(chain.data()),
              chain.size(),
              reinterpret_cast<const unsigned char *>(cert.key.data()),
              cert.key.size(), nullptr));
  QueryA(kMockDoTHostname);
}

/* The certificate is not for a server that wasn't verified.  It gets a
 * handshake without one. */
class MockDoTClientCertOpportunisticTest : public MockDoTClientCertTest {
public:
  MockDoTClientCertOpportunisticTest()
    : MockDoTClientCertTest("opportunistic", nullptr)
  {
  }
};

INSTANTIATE_TEST_SUITE_P(TLSVersion, MockDoTClientCertOpportunisticTest,
                         ::testing::Bool(), TLSVersionName);

TEST_P(MockDoTClientCertOpportunisticTest, NotSent)
{
  EXPECT_EQ(ARES_SUCCESS, SetCert(one_));
  ExpectRefused();
  ASSERT_TRUE(tls_ctx_->AskClientCert(false));
  QueryAs("");
}

class MockDoTClientCertStayOpenTest : public MockDoTClientCertTest {
public:
  MockDoTClientCertStayOpenTest()
    : MockDoTClientCertTest("strict", kMockDoTHostname,
                            ARES_FLAG_EDNS | ARES_FLAG_STAYOPEN)
  {
  }
};

INSTANTIATE_TEST_SUITE_P(TLSVersion, MockDoTClientCertStayOpenTest,
                         ::testing::Bool(), TLSVersionName);

/* An idle connection is closed, so that the server doesn't take later queries
 * for those of the previous certificate */
TEST_P(MockDoTClientCertStayOpenTest, IdleConnection)
{
  EXPECT_EQ(ARES_SUCCESS, SetCert(one_));
  QueryA(kMockDoTHostname);
  QueryA(kMockDoTHostname);
  EXPECT_EQ((std::vector<std::string>{ "one" }), tls_ctx_->clients);

  EXPECT_EQ(ARES_SUCCESS, SetCert(two_));
  QueryA(kMockDoTHostname);
  EXPECT_EQ((std::vector<std::string>{ "one", "two" }), tls_ctx_->clients);
}
#  elif defined(CARES_CRYPTO_SCHANNEL)
TEST_F(MockDoTServerTest, ClientCertNotSupported)
{
  static const unsigned char pem[] = "-----BEGIN CERTIFICATE-----";

  EXPECT_EQ(ARES_ENOTIMP,
            ares_set_tls_client_cert(channel_, pem, sizeof(pem) - 1, pem,
                                     sizeof(pem) - 1, nullptr));
  EXPECT_EQ(ARES_SUCCESS, ares_set_tls_client_cert(channel_, nullptr, 0,
                                                   nullptr, 0, nullptr));
}
#  endif

/* The channel's send function before DoTFailEstablishedSendto() replaced it
 * (the default one, which ignores its user data) */
static decltype(ares_socket_functions_ex::asendto) dot_orig_asendto = nullptr;

/* Send function that fails every write on a DoT connection once its handshake
 * has completed, so the handshake itself succeeds but the query can't be
 * sent. */
static ares_ssize_t DoTFailEstablishedSendto(ares_socket_t s, const void *buf,
                                             size_t len, int flags,
                                             const struct sockaddr *addr,
                                             ares_socklen_t         addr_len,
                                             void                  *user_data)
{
  const ares_channel_t *channel = (const ares_channel_t *)user_data;
  const ares_conn_t    *conn    = ares_conn_from_fd(channel, s);

  if (conn != NULL && conn->tls != NULL &&
      ares_tlsimp_get_state(conn->tls) == ARES_TLS_STATE_ESTABLISHED) {
#  ifdef USE_WINSOCK
    WSASetLastError(WSAECONNRESET);
#  else
    errno = ECONNRESET;
#  endif
    return -1;
  }
  return dot_orig_asendto(s, buf, len, flags, addr, addr_len, NULL);
}

/* The handshake succeeds but writing the query queued behind it fails: the
 * connection must fail right away and the query with it, rather than the
 * query being taken as sent and waiting out its timeout. */
TEST_F(MockDoTServerTest, QueuedQueryWriteFails)
{
  struct ares_socket_functions_ex funcs = channel_->sock_funcs;
  dot_orig_asendto                      = funcs.asendto;
  funcs.asendto                         = DoTFailEstablishedSendto;
  ASSERT_EQ(ARES_SUCCESS,
            ares_set_socket_functions_ex(channel_, &funcs, channel_));

  EXPECT_CALL(server_, OnRequest(kMockDoTHostname, T_A)).Times(0);
  ExpectPromptFailure(kDoTTimeoutMs);
  EXPECT_LT(0, server_.TLSFullHandshakes() + server_.TLSResumedHandshakes());
}

/* A TLS record holds at most 16 KB (RFC 8446 section 5.1), so a larger query is
 * written in several parts.  The socket must be waited on for writing until all
 * of it was sent, although the read that completed the handshake stopped
 * because nothing more had arrived. */
TEST_F(MockDoTServerTest, QueryLargerThanARecord)
{
  ReplyA(kMockDoTHostname);

  std::vector<unsigned char> txt(250, 'x');
  ares_dns_record_t         *query = nullptr;
  ares_dns_rr_t             *rr    = nullptr;
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&query, 0, ARES_FLAG_RD, ARES_OPCODE_QUERY,
                                   ARES_RCODE_NOERROR));
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(query, kMockDoTHostname, ARES_REC_TYPE_A,
                                      ARES_CLASS_IN));
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_rr_add(&rr, query, ARES_SECTION_ADDITIONAL,
                                   kMockDoTHostname, ARES_REC_TYPE_TXT,
                                   ARES_CLASS_IN, 1));
  for (int i = 0; i < 200; i++) {
    ASSERT_EQ(ARES_SUCCESS, ares_dns_rr_add_abin(rr, ARES_RR_TXT_DATA,
                                                 txt.data(), txt.size()));
  }

  QueryResult result;
  EXPECT_EQ(ARES_SUCCESS,
            ares_send_dnsrec(channel_, query, QueryCallback, &result, nullptr));
  ares_dns_record_destroy(query);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_EQ((size_t)0, result.timeouts_);
}

/* The first query establishes and caches a TLS session; after the server
 * closes that connection, a second query opens a fresh connection that must
 * resume the cached session rather than perform another full handshake. */
TEST_F(MockDoTServerTest, SessionResumption)
{
  ReplyA(kMockDoTHostname);

  server_.DisconnectAfterReply();
  HostResult r1;
  Query(&r1);
  ASSERT_EQ(ARES_SUCCESS, r1.status_);
  EXPECT_EQ(1, server_.TLSFullHandshakes());
  EXPECT_EQ(0, server_.TLSResumedHandshakes());

  HostResult r2;
  Query(&r2);
  ASSERT_EQ(ARES_SUCCESS, r2.status_);
  EXPECT_EQ(1, server_.TLSResumedHandshakes())
    << "second connection did not resume the TLS session";
  EXPECT_EQ(1, server_.TLSFullHandshakes());
}

/* Two queries issued together share a single TLS connection: exactly one
 * handshake, no resumption.  This also exercises the coalesced/pipelined
 * read path (two responses over one connection). */
TEST_F(MockDoTServerTest, ConnectionReuse)
{
  DNSPacket rsp1;
  rsp1.set_response()
    .set_aa()
    .add_question(new DNSQuestion("a.example.com", T_A))
    .add_answer(new DNSARR("a.example.com", 100, { 1, 2, 3, 4 }));
  ON_CALL(server_, OnRequest("a.example.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp1));
  DNSPacket rsp2;
  rsp2.set_response()
    .set_aa()
    .add_question(new DNSQuestion("b.example.com", T_A))
    .add_answer(new DNSARR("b.example.com", 100, { 5, 6, 7, 8 }));
  ON_CALL(server_, OnRequest("b.example.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp2));

  /* Both queries in flight before processing, so they share one connection */
  HostResult r1;
  HostResult r2;
  ares_gethostbyname(channel_, "a.example.com", AF_INET, HostCallback, &r1);
  ares_gethostbyname(channel_, "b.example.com", AF_INET, HostCallback, &r2);
  Process();
  EXPECT_TRUE(r1.done_);
  EXPECT_EQ(ARES_SUCCESS, r1.status_);
  EXPECT_TRUE(r2.done_);
  EXPECT_EQ(ARES_SUCCESS, r2.status_);
  EXPECT_EQ(1, server_.TLSFullHandshakes());
  EXPECT_EQ(0, server_.TLSResumedHandshakes());
}

/* A STAYOPEN connection, for data that waits in the client's socket */
class MockDoTQueuedAnswersTest : public MockDoTServerTest {
public:
  MockDoTQueuedAnswersTest()
    : MockDoTServerTest(kTlsCertValid, true, "strict", kMockDoTHostname,
                        kDoTTimeoutMs, ARES_FLAG_EDNS | ARES_FLAG_STAYOPEN)
  {
  }

  /* Establish the connection.  Returns the client's socket, or
   * ARES_SOCKET_BAD. */
  ares_socket_t Connect()
  {
    ReplyA("warmup.test");
    QueryA("warmup.test");

    ares_socket_t fds[ARES_GETSOCK_MAXNUM];
    if (ares_getsock(channel_, fds, ARES_GETSOCK_MAXNUM) == 0) {
      return ARES_SOCKET_BAD;
    }
    return fds[0];
  }

  /* Run the server alone until it has nothing more to read, so that all it
   * has to send is in the client's socket */
  void Serve()
  {
    for (;;) {
      fd_set                  readers;
      ares_socket_t           maxfd = 0;
      struct timeval          tv;
      std::set<ares_socket_t> sfds = server_.fds();

      FD_ZERO(&readers);
      for (ares_socket_t f : sfds) {
        FD_SET(f, &readers);
        maxfd = f > maxfd ? f : maxfd;
      }
      tv.tv_sec  = 0;
      tv.tv_usec = 200 * 1000;
      if (select((int)maxfd + 1, &readers, nullptr, nullptr, &tv) <= 0) {
        break;
      }
      for (ares_socket_t f : sfds) {
        if (FD_ISSET(f, &readers)) {
          server_.ProcessFD(f);
        }
      }
    }
  }

  /* Send two queries on an established connection and have the server answer
   * both before the client reads.  Returns the client's socket, or
   * ARES_SOCKET_BAD. */
  ares_socket_t SendTwoQueries(HostResult *result1, HostResult *result2)
  {
    ares_socket_t fd = Connect();

    ReplyA("first.test");
    ReplyA("second.test");
    ares_gethostbyname(channel_, "first.test", AF_INET, HostCallback, result1);
    ares_gethostbyname(channel_, "second.test", AF_INET, HostCallback, result2);
    Serve();
    return fd;
  }

  /* Run the client alone until it has no connection left */
  void ProcessUntilClosed()
  {
    for (int i = 0; i < 50; i++) {
      fd_set         readers;
      fd_set         writers;
      struct timeval tv;
      int            nfds;

      FD_ZERO(&readers);
      FD_ZERO(&writers);
      nfds = ares_fds(channel_, &readers, &writers);
      if (nfds == 0) {
        return;
      }
      tv.tv_sec  = 0;
      tv.tv_usec = 100 * 1000;
      if (select(nfds, &readers, &writers, nullptr, &tv) > 0) {
        ares_process(channel_, &readers, &writers);
      }
    }
    ADD_FAILURE() << "the connection is still open";
  }
};

/* An edge-triggered event loop reports the socket as readable once for
 * everything that arrived, so all of it must be read then: each answer is in a
 * TLS record of its own, and the ones left in the socket would only be noticed
 * when more data arrives, or never. */
TEST_F(MockDoTQueuedAnswersTest, OneReadEventReadsAllRecords)
{
  HostResult    result1;
  HostResult    result2;
  ares_socket_t fd = SendTwoQueries(&result1, &result2);
  ASSERT_NE(ARES_SOCKET_BAD, fd);

  EXPECT_FALSE(result1.done_);
  EXPECT_FALSE(result2.done_);
  ares_process_fd(channel_, fd, ARES_SOCKET_BAD);
  EXPECT_TRUE(result1.done_);
  EXPECT_EQ(ARES_SUCCESS, result1.status_);
  EXPECT_TRUE(result2.done_);
  EXPECT_EQ(ARES_SUCCESS, result2.status_);

  /* Don't leave a query behind that refers to the results above */
  Process();
}

/* When the server closes the connection after its last answer, that must not
 * be read together with the answers: the mock server sends no close_notify,
 * and OpenSSL 3.5 would drop the session. */
TEST_F(MockDoTQueuedAnswersTest, StopsReadingAfterTheLastAnswer)
{
  HostResult    result1;
  HostResult    result2;
  ares_socket_t fd = SendTwoQueries(&result1, &result2);
  ASSERT_NE(ARES_SOCKET_BAD, fd);
  server_.Disconnect();

  /* Without STAYOPEN the client closes the connection after the last answer */
  channel_->flags &= ~((unsigned int)ARES_FLAG_STAYOPEN);
  ProcessUntilClosed();
  EXPECT_TRUE(result1.done_);
  EXPECT_EQ(ARES_SUCCESS, result1.status_);
  EXPECT_TRUE(result2.done_);
  EXPECT_EQ(ARES_SUCCESS, result2.status_);

  /* The next connection resumes the session */
  ReplyA("third.test");
  QueryA("third.test");
  EXPECT_EQ(1, server_.TLSResumedHandshakes());
}

/* Socket functions that aren't known to be non-blocking are only called once
 * per read event for plain TCP.  What the TLS layer took from the socket in
 * that call must still be used up: no event will follow for it, not even in a
 * level-triggered loop. */
TEST_F(MockDoTQueuedAnswersTest, BufferedRecordsReadWithLegacySocketFunctions)
{
  /* None given, so the default ones are used.  The channel refers to this. */
  static const struct ares_socket_functions funcs = {};
  ares_set_socket_functions(channel_, &funcs, nullptr);
  ASSERT_EQ((unsigned int)0, channel_->sock_funcs.flags);

  HostResult    result1;
  HostResult    result2;
  ares_socket_t fd = SendTwoQueries(&result1, &result2);
  ASSERT_NE(ARES_SOCKET_BAD, fd);

  Process();
  EXPECT_TRUE(result1.done_);
  EXPECT_EQ(ARES_SUCCESS, result1.status_);
  EXPECT_EQ(0, result1.timeouts_);
  EXPECT_TRUE(result2.done_);
  EXPECT_EQ(ARES_SUCCESS, result2.status_);
  EXPECT_EQ(0, result2.timeouts_);
}

static ares_ssize_t CountingRecvfrom(ares_socket_t fd, void *data, size_t len,
                                     int flags, struct sockaddr *addr,
                                     ares_socklen_t *addrlen, void *calls)
{
  (*static_cast<int *>(calls))++;
  return (ares_ssize_t)recvfrom(fd, static_cast<char *>(data),
                                (RECVFROM_TYPE_ARG3)len, flags, addr, addrlen);
}

/* The same with records without data between and behind the answers.  The
 * second answer must not be left for an event that won't come, and the last
 * record must not cause another call of a receive function that may block. */
TEST_F(MockDoTQueuedAnswersTest, BufferedRecordsWithoutData)
{
  static struct ares_socket_functions funcs = {};
  static int                          calls;

  funcs.arecvfrom = CountingRecvfrom;
  ares_set_socket_functions(channel_, &funcs, &calls);

  ares_socket_t fd = Connect();
  ASSERT_NE(ARES_SOCKET_BAD, fd);
  if (!server_.SendEmptyRecord()) {
    GTEST_SKIP() << "no empty records for this crypto build";
  }

  HostResult result1;
  HostResult result2;
  ReplyA("first.test");
  ReplyA("second.test");
  ares_gethostbyname(channel_, "first.test", AF_INET, HostCallback, &result1);
  Serve();
  EXPECT_TRUE(server_.SendEmptyRecord());
  ares_gethostbyname(channel_, "second.test", AF_INET, HostCallback, &result2);
  Serve();
  EXPECT_TRUE(server_.SendEmptyRecord());

  calls = 0;
  ares_process_fd(channel_, fd, ARES_SOCKET_BAD);
  EXPECT_EQ(1, calls);
  EXPECT_TRUE(result1.done_);
  EXPECT_EQ(ARES_SUCCESS, result1.status_);
  EXPECT_TRUE(result2.done_);
  EXPECT_EQ(ARES_SUCCESS, result2.status_);

  /* Don't leave a query behind that refers to the results above */
  Process();
}

/* A failure that the TLS layer finds behind an answer is neither lost nor in
 * the way of the answer, also if no event will follow */
TEST_F(MockDoTQueuedAnswersTest, TamperedRecordBehindAnswer)
{
  static const struct ares_socket_functions funcs = {};
  ares_set_socket_functions(channel_, &funcs, nullptr);

  ares_socket_t fd = Connect();
  ASSERT_NE(ARES_SOCKET_BAD, fd);

  HostResult result1;
  HostResult result2;
  ReplyA("first.test");
  ReplyA("second.test");
  ares_gethostbyname(channel_, "first.test", AF_INET, HostCallback, &result1);
  Serve();
  server_.SetTLSCorruptAppData();
  ares_gethostbyname(channel_, "second.test", AF_INET, HostCallback, &result2);
  Serve();

  Process();
  EXPECT_TRUE(result1.done_);
  EXPECT_EQ(ARES_SUCCESS, result1.status_);
  /* It is tampered with on every attempt */
  EXPECT_TRUE(result2.done_);
  EXPECT_NE(ARES_SUCCESS, result2.status_);
  EXPECT_EQ(0, result2.timeouts_);
}

/* A lookup that runs a function when it was answered */
struct ChainedLookup {
  HostResult            result;
  std::function<void()> next;
};

static void ChainedCallback(void *data, int status, int timeouts,
                            struct hostent *hostent)
{
  ChainedLookup *lookup = static_cast<ChainedLookup *>(data);
  HostCallback(&lookup->result, status, timeouts, hostent);
  if (status == ARES_SUCCESS) {
    lookup->next();
  }
}

/* A query sent from a callback isn't waited for in the same call, even if its
 * answer is there already.  An application that starts a lookup whenever one
 * ends would not get back to its event loop otherwise. */
TEST_F(MockDoTQueuedAnswersTest, LeavesQueriesSentMeanwhileForLater)
{
  ares_socket_t fd = Connect();
  ASSERT_NE(ARES_SOCKET_BAD, fd);
  ReplyA("first.test");
  ReplyA("second.test");

  ChainedLookup first;
  HostResult    second;
  first.next = [&]() {
    ares_gethostbyname(channel_, "second.test", AF_INET, HostCallback, &second);
    Serve();
  };
  ares_gethostbyname(channel_, "first.test", AF_INET, ChainedCallback, &first);
  Serve();

  ares_process_fd(channel_, fd, ARES_SOCKET_BAD);
  EXPECT_TRUE(first.result.done_);
  EXPECT_EQ(ARES_SUCCESS, first.result.status_);
  EXPECT_FALSE(second.done_);

  Process();
  EXPECT_TRUE(second.done_);
  EXPECT_EQ(ARES_SUCCESS, second.status_);
  EXPECT_EQ(0, second.timeouts_);
}

/* A tampered application-data record must fail the query promptly, not hang
 * or be misclassified as a retriable transport error. */
TEST_F(MockDoTServerTest, TamperedRecord)
{
  ReplyA(kMockDoTHostname);
  server_.SetTLSCorruptAppData();

  ExpectPromptFailure(kDoTTimeoutMs);
  /* The failure is at the application-data layer, after a handshake.  How
   * often it then retries is backend-specific. */
  EXPECT_GE(server_.TLSFullHandshakes(), 1);
}

/* Server drops the connection mid-handshake: the query must fail promptly,
 * not hang or fall back to plaintext. */
TEST_F(MockDoTServerTest, MidHandshakeClose)
{
  server_.SetTLSHandshakeMode(MockServer::kTlsHsCloseDuringHandshake);
  ExpectPromptFailure(kDoTTimeoutMs);
}

/* A short query timeout, for a test that waits it out */
class MockDoTShortTimeoutTest : public MockDoTServerTest {
public:
  MockDoTShortTimeoutTest()
    : MockDoTServerTest(kTlsCertValid, true, "strict", kMockDoTHostname, 1000)
  {
  }
};

/* Server accepts but never responds to the ClientHello: the handshake must
 * time out and the query fail. */
TEST_F(MockDoTShortTimeoutTest, HandshakeStallTimeout)
{
  server_.SetTLSHandshakeMode(MockServer::kTlsHsStall);

  HostResult result;
  Query(&result);
  EXPECT_NE(ARES_SUCCESS, result.status_);
}

/* Regression test for the handshake busy-spin (and its counterpart, the
 * post-handshake query flush).
 *
 * A DoT query is queued behind the TLS handshake and can't drain until the
 * handshake completes.  The connection must therefore not stay armed for the
 * write event while the handshake is blocked on a *readable* socket -- doing
 * so pins a level-triggered event loop at 100% CPU on the persistently
 * writable fd.  This drives the loop manually against a stalled server and
 * proves the connection settles onto read-only interest (select() blocks to
 * its timeout instead of returning writable every iteration).
 *
 * It then releases the stall so the handshake completes on a read event with
 * the write event unarmed -- the exact path where the read side must re-flush
 * the queued query, or it would strand and time out. */
TEST_F(MockDoTServerTest, HandshakeNoBusySpin)
{
  server_.SetTLSHandshakeMode(MockServer::kTlsHsStall);
  ReplyA(kMockDoTHostname);

  HostResult result;
  ares_gethostbyname(channel_, kMockDoTHostname, AF_INET, HostCallback,
                     &result);

  /* Pump while the server stalls the handshake.  With the busy-spin the
   * connection stays armed for write on a persistently-writable socket, so
   * select() returns immediately every iteration and never idles.  With the
   * fix the handshake blocks on read, so once the ClientHello is sent (and the
   * TFO connect-notification write consumed) select() blocks to its timeout. */
  bool saw_idle = PumpUntilHandshakeIdle();
  EXPECT_TRUE(saw_idle) << "DoT handshake busy-spun on a writable socket "
                           "instead of blocking on read";

  /* Directly confirm the wait-set: read armed, write not armed. */
  {
    ares_socket_t socks[ARES_GETSOCK_MAXNUM];
    int           bits     = ares_getsock(channel_, socks, ARES_GETSOCK_MAXNUM);
    bool          any      = false;
    bool          readable = false;
    bool          writable = false;
    for (int i = 0; i < ARES_GETSOCK_MAXNUM; i++) {
      if (ARES_GETSOCK_READABLE(bits, i)) {
        readable = true;
        any      = true;
      }
      if (ARES_GETSOCK_WRITABLE(bits, i)) {
        writable = true;
        any      = true;
      }
    }
    EXPECT_TRUE(any);
    EXPECT_TRUE(readable);
    EXPECT_FALSE(writable);
  }

  /* Release the stall: the server emits its flight from the ClientHello it
   * already buffered.  The client completes the handshake on a read event with
   * the write event unarmed, so the queued query only goes out if the read
   * path re-flushes it. */
  server_.SetTLSHandshakeMode(MockServer::kTlsHsNormal);
  server_.ResumeStalledHandshakes();
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
}

/* A connect that fails, on a system where that makes the socket readable only
 * (kqueue reports it as an end of file, for example) */
static int DoTRefusedConnect(ares_socket_t s, const struct sockaddr *addr,
                             ares_socklen_t addr_len, unsigned int flags,
                             void *user_data)
{
  (void)s;
  (void)addr;
  (void)addr_len;
  (void)flags;
  (void)user_data;
#  ifdef USE_WINSOCK
  WSASetLastError(WSAEWOULDBLOCK);
#  else
  errno = EINPROGRESS;
#  endif
  return -1;
}

static void DoTSetConnRefused(void)
{
#  ifdef USE_WINSOCK
  WSASetLastError(WSAECONNREFUSED);
#  else
  errno = ECONNREFUSED;
#  endif
}

static ares_ssize_t DoTRefusedSendto(ares_socket_t s, const void *buf,
                                     size_t len, int flags,
                                     const struct sockaddr *addr,
                                     ares_socklen_t addr_len, void *user_data)
{
  (void)s;
  (void)buf;
  (void)len;
  (void)flags;
  (void)addr;
  (void)addr_len;
  (void)user_data;
  DoTSetConnRefused();
  return -1;
}

static ares_ssize_t DoTRefusedRecvfrom(ares_socket_t s, void *buf, size_t len,
                                       int flags, struct sockaddr *addr,
                                       ares_socklen_t *addr_len,
                                       void           *user_data)
{
  (void)s;
  (void)buf;
  (void)len;
  (void)flags;
  (void)addr;
  (void)addr_len;
  (void)user_data;
  DoTSetConnRefused();
  return -1;
}

static int DoTNoTfoSetsockopt(ares_socket_t s, ares_socket_opt_t opt,
                              const void *val, ares_socklen_t val_size,
                              void *user_data)
{
  (void)s;
  (void)val;
  (void)val_size;
  (void)user_data;
  return opt == ARES_SOCKET_OPT_TCP_FASTOPEN ? -1 : 0;
}

/* A failed connect must be noticed when it is reported as a read event alone.
 * Otherwise the event is dropped and stays pending, so an event loop spins
 * until the query times out. */
TEST_F(MockDoTServerTest, FailedConnectReportedAsReadable)
{
  struct ares_socket_functions_ex funcs = channel_->sock_funcs;
  funcs.aconnect                        = DoTRefusedConnect;
  funcs.asendto                         = DoTRefusedSendto;
  funcs.arecvfrom                       = DoTRefusedRecvfrom;
  funcs.asetsockopt                     = DoTNoTfoSetsockopt;
  funcs.agetsockname                    = nullptr; /* Never connected */
  ASSERT_EQ(ARES_SUCCESS,
            ares_set_socket_functions_ex(channel_, &funcs, nullptr));

  HostResult result;
  ares_gethostbyname(channel_, kMockDoTHostname, AF_INET, HostCallback,
                     &result);

  /* One event for each of the two tries */
  for (int i = 0; i < 2; i++) {
    ares_socket_t fds[ARES_GETSOCK_MAXNUM];
    EXPECT_FALSE(result.done_);
    ASSERT_NE(0, ares_getsock(channel_, fds, ARES_GETSOCK_MAXNUM));
    ares_process_fd(channel_, fds[0], ARES_SOCKET_BAD);
  }
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ECONNREFUSED, result.status_);

  /* Don't leave a query behind that refers to the result above */
  ares_cancel(channel_);
}

/* The channel's receive function before DoTRecvWouldBlock() replaced it (the
 * default one, which ignores its user data), and how many more calls to
 * report as would-block without reading */
static decltype(ares_socket_functions_ex::arecvfrom) dot_orig_arecvfrom =
  nullptr;
static int dot_recv_wouldblock = 0;

/* Receive function that reports would-block for the next dot_recv_wouldblock
 * calls without reading anything, leaving the data in the socket */
static ares_ssize_t DoTRecvWouldBlock(ares_socket_t s, void *buf, size_t len,
                                      int flags, struct sockaddr *addr,
                                      ares_socklen_t *addr_len, void *user_data)
{
  (void)user_data;
  if (dot_recv_wouldblock > 0) {
    dot_recv_wouldblock--;
#  ifdef USE_WINSOCK
    WSASetLastError(WSAEWOULDBLOCK);
#  else
    errno = EWOULDBLOCK;
#  endif
    return -1;
  }
  return dot_orig_arecvfrom(s, buf, len, flags, addr, addr_len, NULL);
}

/* A handshake that completes in the read pass must flush the query queued
 * behind it from there.  The server's flight is held back (kTlsHsStall) until
 * the client has settled on read-only interest, then released.  The readable
 * event is also mapped to a logical write (the handshake wants to read) and
 * the write pass runs first, so the receive function reports would-block once
 * to keep the handshake from completing there; it completes in the read pass
 * instead, with the write event unarmed.  Without the flush in process_read()
 * the query would only go out on its retry, after the timeout.  The timeout
 * is long so a slow runner can't time the query out either way. */
TEST_F(MockDoTServerTest, HandshakeCompletesOnReadFlushesQuery)
{
  server_.SetTLSHandshakeMode(MockServer::kTlsHsStall);
  ReplyA(kMockDoTHostname);

  struct ares_socket_functions_ex funcs = channel_->sock_funcs;
  dot_orig_arecvfrom                    = funcs.arecvfrom;
  dot_recv_wouldblock                   = 0;
  funcs.arecvfrom                       = DoTRecvWouldBlock;
  ASSERT_EQ(ARES_SUCCESS,
            ares_set_socket_functions_ex(channel_, &funcs, channel_));

  HostResult result;
  ares_gethostbyname(channel_, kMockDoTHostname, AF_INET, HostCallback,
                     &result);
  ASSERT_TRUE(PumpUntilHandshakeIdle());

  server_.SetTLSHandshakeMode(MockServer::kTlsHsNormal);
  dot_recv_wouldblock = 1;
  server_.ResumeStalledHandshakes();

  Process();

  /* The write pass's receive was the one held back */
  EXPECT_EQ(0, dot_recv_wouldblock);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  /* Answered on the first attempt, not after the query timed out and was
   * resent */
  EXPECT_EQ(0, result.timeouts_);
  EXPECT_EQ(1, server_.TLSFullHandshakes());
}

/* STAYOPEN keeps an idle connection open */
class MockDoTStayOpenTest : public MockDoTServerTest {
public:
  MockDoTStayOpenTest()
    : MockDoTServerTest(kTlsCertValid, true, "strict", kMockDoTHostname,
                        kDoTTimeoutMs, ARES_FLAG_EDNS | ARES_FLAG_STAYOPEN)
  {
  }
};

/* Sequential queries reuse the idle connection */
TEST_F(MockDoTStayOpenTest, SequentialQueriesReuseConnection)
{
  ReplyA("first.test");
  ReplyA("again.test");
  EXPECT_CALL(server_, OnRequest("first.test", T_A)).Times(1);
  EXPECT_CALL(server_, OnRequest("again.test", T_A)).Times(1);

  QueryA("first.test");
  QueryA("again.test");
  EXPECT_EQ(1, server_.TLSFullHandshakes());
  EXPECT_EQ(0, server_.TLSResumedHandshakes());
}

/* The channel's send function before DoTSendWouldBlock() replaced it (the
 * default one, which ignores its user data), and whether to report that the
 * send buffer is full */
static decltype(ares_socket_functions_ex::asendto) dot_full_asendto = nullptr;
static bool                                        dot_send_full    = false;

static ares_ssize_t DoTSendWouldBlock(ares_socket_t s, const void *buf,
                                      size_t len, int flags,
                                      const struct sockaddr *addr,
                                      ares_socklen_t addr_len, void *user_data)
{
  (void)user_data;
  if (dot_send_full) {
#  ifdef USE_WINSOCK
    WSASetLastError(WSAEWOULDBLOCK);
#  else
    errno = EWOULDBLOCK;
#  endif
    return -1;
  }
  return dot_full_asendto(s, buf, len, flags, addr, addr_len, NULL);
}

/* The server requests a KeyUpdate while the send buffer is full, so the TLS
 * layer can't go on reading before the socket is writable.  As long as that
 * lasts, waiting for a read event as well would make a level-triggered event
 * loop spin on the data that is left in the socket. */
TEST_F(MockDoTStayOpenTest, KeyUpdateBlockedWaitsForWriteOnly)
{
  struct ares_socket_functions_ex funcs = channel_->sock_funcs;
  dot_full_asendto                      = funcs.asendto;
  dot_send_full                         = false;
  funcs.asendto                         = DoTSendWouldBlock;
  ASSERT_EQ(ARES_SUCCESS,
            ares_set_socket_functions_ex(channel_, &funcs, nullptr));

  ReplyA("first.test");
  ReplyA("second.test");
  QueryA("first.test");

  ares_socket_t fds[ARES_GETSOCK_MAXNUM];
  int           bits = ares_getsock(channel_, fds, ARES_GETSOCK_MAXNUM);
  ASSERT_TRUE(ARES_GETSOCK_READABLE(bits, 0));
  EXPECT_FALSE(ARES_GETSOCK_WRITABLE(bits, 0));

  /* OpenSSL only sends the reply to a KeyUpdate once it processes another
   * handshake record, so send two, in one write: if the client's read only
   * found the first one, it would rightly go on waiting to read */
  dot_send_full = true;
  if (!server_.RequestKeyUpdate(2)) {
    dot_send_full = false;
    GTEST_SKIP() << "no KeyUpdate for this crypto build";
  }

  fd_set         readers;
  fd_set         writers;
  struct timeval tv = { 5, 0 };
  FD_ZERO(&readers);
  FD_SET(fds[0], &readers);
  ASSERT_EQ(1, select((int)fds[0] + 1, &readers, nullptr, nullptr, &tv));
  ares_process_fd(channel_, fds[0], ARES_SOCKET_BAD);

  bits = ares_getsock(channel_, fds, ARES_GETSOCK_MAXNUM);
  EXPECT_FALSE(ARES_GETSOCK_READABLE(bits, 0));
  EXPECT_TRUE(ARES_GETSOCK_WRITABLE(bits, 0));
  FD_ZERO(&readers);
  FD_ZERO(&writers);
  EXPECT_LT((int)fds[0], ares_fds(channel_, &readers, &writers));
  EXPECT_FALSE(FD_ISSET(fds[0], &readers));
  EXPECT_TRUE(FD_ISSET(fds[0], &writers));

  /* Once there is room, everything goes on where it was */
  dot_send_full = false;
  ares_process_fd(channel_, ARES_SOCKET_BAD, fds[0]);
  bits = ares_getsock(channel_, fds, ARES_GETSOCK_MAXNUM);
  EXPECT_TRUE(ARES_GETSOCK_READABLE(bits, 0));
  EXPECT_FALSE(ARES_GETSOCK_WRITABLE(bits, 0));
  QueryA("second.test");
  EXPECT_EQ(1, server_.TLSFullHandshakes());
}

/* TLSv1.3 Early Data (0-RTT): the first query establishes and caches a
 * session; once that connection goes idle and closes, the next query opens a
 * fresh connection that resumes the session and sends the query in the 0-RTT
 * flight. */
TEST_F(MockDoTServerTest, EarlyData)
{
  if (!tls_ctx_->SetEarlyData(16384)) {
    GTEST_SKIP() << "no server-side early data for this crypto build";
  }
  ReplyA("first.test");
  ReplyA("second.test");
  EXPECT_CALL(server_, OnRequest("first.test", T_A)).Times(1);
  EXPECT_CALL(server_, OnRequest("second.test", T_A)).Times(1);

  QueryA("first.test");
  EXPECT_EQ((size_t)0, server_.TLSEarlyDataQueries());
  QueryA("second.test");

  /* Two connections, the second resuming and carrying the query as early
   * data, and no query lost or duplicated */
  EXPECT_EQ(1, server_.TLSFullHandshakes());
  EXPECT_EQ(1, server_.TLSResumedHandshakes());
  EXPECT_EQ((size_t)1, server_.TLSEarlyDataQueries());
}

/* Send function that reports a connection reset once dot_send_reset is set, for
 * a single call */
static bool dot_send_reset = false;

static ares_ssize_t DoTSendReset(ares_socket_t s, const void *buf, size_t len,
                                 int flags, const struct sockaddr *addr,
                                 ares_socklen_t addr_len, void *user_data)
{
  (void)user_data;
  if (dot_send_reset) {
    dot_send_reset = false;
#  ifdef USE_WINSOCK
    WSASetLastError(WSAECONNRESET);
#  else
    errno = ECONNRESET;
#  endif
    return -1;
  }
  return dot_orig_asendto(s, buf, len, flags, addr, addr_len, NULL);
}

static decltype(ares_socket_functions_ex::asetsockopt) dot_orig_asetsockopt =
  nullptr;

/* Setsockopt function that refuses TCP Fast Open, so the ClientHello is only
 * built once the connect completes, after the lost connection is freed */
static int DoTNoTfoForwardSetsockopt(ares_socket_t s, ares_socket_opt_t opt,
                                     const void *val, ares_socklen_t val_size,
                                     void *user_data)
{
  (void)user_data;
  if (opt == ARES_SOCKET_OPT_TCP_FASTOPEN) {
    return -1;
  }
  return dot_orig_asetsockopt(s, opt, val, val_size, NULL);
}

/* The idle connection turns out to be lost when the next query is sent on it.
 * The query moves to a new connection, which takes over the session before the
 * old connection is freed: that must not make the session unusable. */
TEST_F(MockDoTStayOpenTest, EarlyDataAfterLostConnection)
{
  if (!tls_ctx_->SetEarlyData(16384)) {
    GTEST_SKIP() << "no server-side early data for this crypto build";
  }
  struct ares_socket_functions_ex funcs = channel_->sock_funcs;
  dot_orig_asendto                      = funcs.asendto;
  dot_send_reset                        = false;
  funcs.asendto                         = DoTSendReset;
  dot_orig_asetsockopt                  = funcs.asetsockopt;
  funcs.asetsockopt                     = DoTNoTfoForwardSetsockopt;
  ASSERT_EQ(ARES_SUCCESS, ares_set_socket_functions_ex(channel_, &funcs, NULL));

  ReplyA("first.test");
  ReplyA("second.test");
  EXPECT_CALL(server_, OnRequest("first.test", T_A)).Times(1);
  EXPECT_CALL(server_, OnRequest("second.test", T_A)).Times(1);

  QueryA("first.test");
  dot_send_reset = true;
  QueryA("second.test");

  EXPECT_FALSE(dot_send_reset);
  EXPECT_EQ(1, server_.TLSFullHandshakes());
  EXPECT_EQ(1, server_.TLSResumedHandshakes());
  EXPECT_EQ((size_t)1, server_.TLSEarlyDataQueries());
}

/* The server refuses 0-RTT on the resuming connection: the client must re-send
 * the query in the normal stream, neither dropping nor duplicating it */
TEST_F(MockDoTServerTest, EarlyDataReject)
{
  if (!tls_ctx_->SetEarlyData(16384)) {
    GTEST_SKIP() << "no server-side early data for this crypto build";
  }
  ReplyA("first.test");
  ReplyA("second.test");
  EXPECT_CALL(server_, OnRequest("first.test", T_A)).Times(1);
  EXPECT_CALL(server_, OnRequest("second.test", T_A)).Times(1);

  QueryA("first.test");
  /* The session resumes, but its early data is refused */
  ASSERT_TRUE(tls_ctx_->SetEarlyData(0));
  QueryA("second.test");

  EXPECT_EQ(2, server_.TLSFullHandshakes() + server_.TLSResumedHandshakes());
  EXPECT_EQ((size_t)0, server_.TLSEarlyDataQueries());
}

/* The number of EDNS padding options in the last request of the server, and the
 * value of the first one */
static size_t PaddingOptions(const MockServer &server, std::string *value)
{
  const std::vector<byte> &req    = server.LastRequest();
  ares_dns_record_t       *dnsrec = nullptr;
  size_t                   cnt    = 0;

  value->clear();
  EXPECT_EQ(ARES_SUCCESS, ares_dns_parse(req.data(), req.size(), 0, &dnsrec));
  const ares_dns_rr_t *rr = ares_dns_get_opt_rr_const(dnsrec);
  for (size_t i = 0;
       rr != nullptr && i < ares_dns_rr_get_opt_cnt(rr, ARES_RR_OPT_OPTIONS);
       i++) {
    const unsigned char *val = nullptr;
    size_t               len = 0;
    if (ares_dns_rr_get_opt(rr, ARES_RR_OPT_OPTIONS, i, &val, &len) !=
        ARES_OPT_PARAM_PADDING) {
      continue;
    }
    if (cnt++ == 0) {
      value->assign((const char *)val, len);
    }
  }
  ares_dns_record_destroy(dnsrec);
  return cnt;
}

/* Queries are padded to a multiple of 128 octets */
TEST_F(MockDoTServerTest, Padding)
{
  const struct {
    size_t label_len; /* length of each of the four labels */
    size_t request_len;
    size_t padding;
  } cases[] = {
    { 1,  128, 88  },
    { 5,  128, 72  },
    { 23, 128, 0   },
    { 24, 256, 124 }
  };

  for (const auto &c : cases) {
    std::string label(c.label_len, 'a');
    std::string name = label + "." + label + "." + label + "." + label;
    std::string value;
    ReplyA(name.c_str());
    QueryA(name.c_str());
    EXPECT_EQ(c.request_len, server_.LastRequest().size()) << name;
    EXPECT_EQ((size_t)1, PaddingOptions(server_, &value));
    EXPECT_EQ(std::string(c.padding, '\0'), value);
  }
}

/* A retry is padded like the first attempt, and not twice */
TEST_F(MockDoTServerTest, PaddingRetry)
{
  HostResult  result;
  std::string value;
  DNSPacket   rsp;

  rsp.set_response().set_aa().set_rcode(SERVFAIL).add_question(
    new DNSQuestion("www.example.com", T_A));
  EXPECT_CALL(server_, OnRequest("www.example.com", T_A))
    .Times(2)
    .WillRepeatedly(SetReply(&server_, &rsp));
  Query(&result, "www.example.com");
  EXPECT_EQ(ARES_ESERVFAIL, result.status_);
  EXPECT_EQ((size_t)128, server_.LastRequest().size());
  EXPECT_EQ((size_t)1, PaddingOptions(server_, &value));
}

/* A query that was sent over TLS first and then moves to a plaintext server is
 * not padded there */
TEST_F(MockDoTServerTest, PaddingNotInPlaintext)
{
  HostResult  result;
  std::string value;
  DNSPacket   rsp;

  servers_.push_back(
    std::unique_ptr<NiceMockServer>(new NiceMockServer(AF_INET, 0)));
  NiceMockServer &plain = *servers_.back();
  rsp.set_response()
    .set_aa()
    .add_question(new DNSQuestion("www.example.com", T_A))
    .add_answer(new DNSARR("www.example.com", 100, { 1, 2, 3, 4 }));
  ON_CALL(plain, OnRequest("www.example.com", T_A))
    .WillByDefault(SetReply(&plain, &rsp));

  /* The DoT server gets the query, but the servers are changed instead of an
   * answer */
  std::stringstream csv;
  csv << "dns://127.0.0.1:" << plain.udpport()
      << "?tcpport=" << plain.tcpport();
  EXPECT_CALL(server_, OnRequest("www.example.com", T_A))
    .WillOnce([this, &csv](const std::string &, int) {
      EXPECT_EQ((size_t)128, server_.LastRequest().size());
      EXPECT_EQ(ARES_SUCCESS,
                ares_set_servers_csv(channel_, csv.str().c_str()));
    });
  Query(&result, "www.example.com");
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_EQ((size_t)0, PaddingOptions(plain, &value));
}

/* With ARES_FLAG_DNS_ALLOW_DOWNGRADE, a query over TLS can make c-ares probe a
 * failed plaintext server with the same question, which is not padded either */
TEST_F(MockDoTServerTest, PaddingNotInPlaintextProbe)
{
  std::string value;
  DNSPacket   rsp;

  channel_->flags               |= ARES_FLAG_DNS_ALLOW_DOWNGRADE;
  channel_->server_retry_chance  = 1;
  channel_->server_retry_delay   = 0;

  servers_.push_back(
    std::unique_ptr<NiceMockServer>(new NiceMockServer(AF_INET, 0)));
  NiceMockServer &plain = *servers_.back();
  rsp.set_response().set_aa().set_rcode(SERVFAIL).add_question(
    new DNSQuestion("www.example.com", T_A));
  ON_CALL(plain, OnRequest("www.example.com", T_A))
    .WillByDefault(SetReply(&plain, &rsp));

  char             *dot = ares_get_servers_csv(channel_);
  std::stringstream csv;
  csv << "dns://127.0.0.1:" << plain.udpport()
      << "?tcpport=" << plain.tcpport();
  const std::string plain_only = csv.str();
  csv << "," << dot;
  ares_free_string(dot);

  /* The first query fails on the plaintext server */
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel_, plain_only.c_str()));
  HostResult failed;
  Query(&failed, "www.example.com");
  EXPECT_EQ(ARES_ESERVFAIL, failed.status_);

  /* The second one goes to the DoT server and probes the plaintext one */
  EXPECT_CALL(plain, OnRequest("www.example.com", T_A)).Times(1);
  EXPECT_CALL(server_, OnRequest("www.example.com", T_A)).Times(1);
  ReplyA("www.example.com");
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel_, csv.str().c_str()));
  HostResult result;
  Query(&result, "www.example.com");
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_EQ((size_t)1, PaddingOptions(server_, &value));
  EXPECT_EQ((size_t)128, server_.LastRequest().size());
  EXPECT_EQ((size_t)0, PaddingOptions(plain, &value));
}

/* Send an A query for www.example.com with one EDNS option, and optionally with
 * a TSIG record */
static void DoTSendCustom(ares_channel_t *channel, unsigned short opt,
                          size_t opt_len, bool tsig, QueryResult *result)
{
  const std::vector<unsigned char> data(opt_len, 0);
  ares_dns_record_t               *dnsrec = nullptr;
  ares_dns_rr_t                   *rr     = nullptr;

  ASSERT_EQ(ARES_SUCCESS, ares_dns_record_create_query(
                            &dnsrec, "www.example.com", ARES_CLASS_IN,
                            ARES_REC_TYPE_A, 0, ARES_FLAG_RD, 1232));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_opt(ares_dns_get_opt_rr(dnsrec),
                                              ARES_RR_OPT_OPTIONS, opt,
                                              data.data(), data.size()));
  if (tsig) {
    EXPECT_EQ(ARES_SUCCESS, ares_dns_record_rr_add(
                              &rr, dnsrec, ARES_SECTION_ADDITIONAL, "key.test",
                              ARES_REC_TYPE_RAW_RR, ARES_CLASS_ANY, 0));
    EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_u16(rr, ARES_RR_RAW_RR_TYPE, 250));
    EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_bin(rr, ARES_RR_RAW_RR_DATA,
                                                data.data(), data.size()));
  }
  EXPECT_EQ(ARES_SUCCESS,
            ares_send_dnsrec(channel, dnsrec, QueryCallback, result, nullptr));
  ares_dns_record_destroy(dnsrec);
}

/* Messages that c-ares doesn't pad: with padding of the application, and signed
 * ones */
TEST_F(MockDoTServerTest, PaddingLeftToApplication)
{
  const unsigned short kOtherOption = 65001; /* local use, RFC 6891 */

  const struct {
    unsigned short opt;
    size_t         opt_len;
    bool           tsig;
    size_t         padding_options;
    size_t         padding;
  } cases[] = {
    { ARES_OPT_PARAM_PADDING, 5, false, 1, 5  },
    { kOtherOption,           5, true,  0, 0  },
    { kOtherOption,           5, false, 1, 71 }
  };

  ReplyA("www.example.com");
  for (const auto &c : cases) {
    QueryResult result;
    std::string value;
    DoTSendCustom(channel_, c.opt, c.opt_len, c.tsig, &result);
    Process();
    EXPECT_EQ(ARES_SUCCESS, result.status_);
    EXPECT_EQ(c.padding_options, PaddingOptions(server_, &value));
    EXPECT_EQ(c.padding, value.size());
  }
}

/* Without EDNS there is no way to pad a query */
class MockDoTNoEDNSTest : public MockDoTServerTest {
public:
  MockDoTNoEDNSTest()
    : MockDoTServerTest(kTlsCertValid, true, "strict", kMockDoTHostname,
                        kDoTTimeoutMs, 0)
  {
  }
};

TEST_F(MockDoTNoEDNSTest, NoPadding)
{
  std::string value;
  ReplyA("www.example.com");
  QueryA("www.example.com");
  EXPECT_EQ((size_t)33, server_.LastRequest().size());
  EXPECT_EQ((size_t)0, PaddingOptions(server_, &value));
}

/* A caller-built RFC 2136 UPDATE, a non-QUERY opcode the mock server answers,
 * for name */
static void DoTSendUpdate(ares_channel_t *channel, const char *name,
                          QueryResult *result)
{
  ares_dns_record_t *update = nullptr;
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&update, 0x1234, 0, ARES_OPCODE_UPDATE,
                                   ARES_RCODE_NOERROR));
  ASSERT_EQ(ARES_SUCCESS, ares_dns_record_query_add(
                            update, name, ARES_REC_TYPE_SOA, ARES_CLASS_IN));
  EXPECT_EQ(ARES_SUCCESS,
            ares_send_dnsrec(channel, update, QueryCallback, result, nullptr));
  ares_dns_record_destroy(update);
}

/* Only a standard QUERY is replay-safe as 0-RTT early data: an UPDATE on the
 * resuming connection is held back to the normal post-handshake flight */
TEST_F(MockDoTServerTest, EarlyDataQueryOpcodeOnly)
{
  if (!tls_ctx_->SetEarlyData(16384)) {
    GTEST_SKIP() << "no server-side early data for this crypto build";
  }
  ReplyA("first.test");
  DNSPacket updatersp;
  updatersp.opcode_ = O_UPDATE;
  updatersp.set_response().set_aa().add_question(
    new DNSQuestion("update.test", T_SOA));
  EXPECT_CALL(server_, OnRequest("first.test", T_A)).Times(1);
  EXPECT_CALL(server_, OnRequest("update.test", T_SOA))
    .WillOnce(SetReply(&server_, &updatersp));

  QueryA("first.test");

  QueryResult result;
  DoTSendUpdate(channel_, "update.test", &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);

  /* The second connection resumed, so early data was possible */
  EXPECT_EQ(1, server_.TLSResumedHandshakes());
  EXPECT_EQ((size_t)0, server_.TLSEarlyDataQueries());
}

static void EarlyDataNoopPendingWrite(void *data)
{
  (void)data;
}

/* Several requests queued before the first flush of a resuming connection go
 * out together.  Only the leading run of QUERY messages may ride 0-RTT: an
 * UPDATE queued behind a QUERY must be held back to the post-handshake flight
 * even though the QUERY in front of it is sent as early data. */
TEST_F(MockDoTServerTest, EarlyDataBatchedQueryUpdate)
{
  if (!tls_ctx_->SetEarlyData(16384)) {
    GTEST_SKIP() << "no server-side early data for this crypto build";
  }
  ReplyA("first.test");
  ReplyA("second.test");
  DNSPacket updatersp;
  updatersp.opcode_ = O_UPDATE;
  updatersp.set_response().set_aa().add_question(
    new DNSQuestion("update.test", T_SOA));
  EXPECT_CALL(server_, OnRequest("first.test", T_A)).Times(1);
  EXPECT_CALL(server_, OnRequest("second.test", T_A)).Times(1);
  EXPECT_CALL(server_, OnRequest("update.test", T_SOA))
    .WillOnce(SetReply(&server_, &updatersp));

  QueryA("first.test");

  /* Queue a QUERY and then an UPDATE before anything is written */
  ares_set_pending_write_cb(channel_, EarlyDataNoopPendingWrite, nullptr);

  HostResult result2;
  ares_gethostbyname(channel_, "second.test", AF_INET, HostCallback, &result2);
  QueryResult result3;
  DoTSendUpdate(channel_, "update.test", &result3);

  ares_process_pending_write(channel_);
  Process();
  EXPECT_TRUE(result2.done_);
  EXPECT_EQ(ARES_SUCCESS, result2.status_);
  EXPECT_TRUE(result3.done_);
  EXPECT_EQ(ARES_SUCCESS, result3.status_);

  EXPECT_EQ(1, server_.TLSResumedHandshakes());
  EXPECT_EQ((size_t)1, server_.TLSEarlyDataQueries());
}

static int dot_block_sends = 0;

/* The first write of a connection over a real network: with TCP Fast Open
 * enabled c-ares tries it right after connect(), and unless the peer's cookie
 * is cached the socket is not connected yet.  Loopback connects at once, so
 * this has to be simulated. */
static ares_ssize_t DoTBlockFirstSendto(ares_socket_t s, const void *buf,
                                        size_t len, int flags,
                                        const struct sockaddr *addr,
                                        ares_socklen_t         addr_len,
                                        void                  *user_data)
{
  (void)user_data;
  if (dot_block_sends > 0) {
    dot_block_sends--;
#  ifdef USE_WINSOCK
    WSASetLastError(WSAEWOULDBLOCK);
#  else
    errno = EAGAIN;
#  endif
    return -1;
  }
  return dot_orig_asendto(s, buf, len, flags, addr, addr_len, NULL);
}

/* A query queued while the early data flight of a resuming connection is still
 * blocked (the socket isn't connected yet) must not be taken as sent along
 * with it: OpenSSL only flushes the data of the first call then, but reports
 * the length passed to the retry. */
TEST_F(MockDoTServerTest, EarlyDataQueryQueuedWhileBlocked)
{
  if (!tls_ctx_->SetEarlyData(16384)) {
    GTEST_SKIP() << "no server-side early data for this crypto build";
  }
  struct ares_socket_functions_ex funcs = channel_->sock_funcs;
  dot_orig_asendto                      = funcs.asendto;
  funcs.asendto                         = DoTBlockFirstSendto;
  ASSERT_EQ(ARES_SUCCESS,
            ares_set_socket_functions_ex(channel_, &funcs, channel_));

  ReplyA("first.test");
  ReplyA("second.test");
  ReplyA("third.test");
  EXPECT_CALL(server_, OnRequest("first.test", T_A)).Times(1);
  EXPECT_CALL(server_, OnRequest("second.test", T_A)).Times(1);
  EXPECT_CALL(server_, OnRequest("third.test", T_A)).Times(1);

  QueryA("first.test");
  dot_block_sends = 1;

  /* Each lookup flushes on its own, before the connection is established */
  HostResult result2;
  HostResult result3;
  ares_gethostbyname(channel_, "second.test", AF_INET, HostCallback, &result2);
  ares_gethostbyname(channel_, "third.test", AF_INET, HostCallback, &result3);
  Process();
  EXPECT_TRUE(result2.done_);
  EXPECT_EQ(ARES_SUCCESS, result2.status_);
  EXPECT_EQ(0, result2.timeouts_);
  EXPECT_TRUE(result3.done_);
  EXPECT_EQ(ARES_SUCCESS, result3.status_);
  EXPECT_EQ(0, result3.timeouts_);

  EXPECT_EQ(1, server_.TLSResumedHandshakes());
  EXPECT_LT((size_t)0, server_.TLSEarlyDataQueries());
}

#  ifdef CARES_THREADS /* The event thread needs threading support */
/* Run a DoT query under c-ares's own event thread, parametrized over every
 * event backend the platform supports (epoll / kqueue / poll / select / IOCP)
 * and both address families.  The want-flag remapping the TLS layer performs
 * is exactly the kind of thing that behaves differently per backend, so this
 * is the DoT-specific sweep. */
class MockDoTEventThreadTest
  : public MockEventThreadOptsTest,
    public ::testing::WithParamInterface<std::tuple<ares_evsys_t, int>> {
public:
  MockDoTEventThreadTest()
    : MockEventThreadOptsTest(
        1, std::get<0>(GetParam()), std::get<1>(GetParam()), false,
        DoTOptions(&opts_, 1000, ARES_FLAG_EDNS), kDoTOptMask,
        MockTLSConfig(TlsServerCtx::Create(), true, "strict", kMockDoTHostname))
  {
  }

  void SetUp() override
  {
    if (tls_ctx_ == nullptr) {
      GTEST_SKIP() << "no mock DoT server backend for this crypto build";
    }
  }

private:
  struct ares_options opts_;
};

TEST_P(MockDoTEventThreadTest, Query)
{
  DNSPacket rsp;
  rsp.set_response()
    .set_aa()
    .add_question(new DNSQuestion("dot.example.com", T_A))
    .add_answer(new DNSARR("dot.example.com", 100, { 1, 2, 3, 4 }));
  ON_CALL(server_, OnRequest("dot.example.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp));

  HostResult result;
  ares_gethostbyname(channel_, "dot.example.com", AF_INET, HostCallback,
                     &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
}

INSTANTIATE_TEST_SUITE_P(EventBackends, MockDoTEventThreadTest,
                         ::testing::ValuesIn(ares::test::evsys_families),
                         PrintEvsysFamily);
#  endif /* CARES_THREADS */

/* Strict IP-in-SAN verification matrix across IPv4 (127.0.0.1) and IPv6
 * ([::1]), parameterized over ares::test::families so -4 skips IPv6.
 * RFC 9525 section 6.4. */
struct DoTIPVerifyCase {
  const char *name;
  TlsCertKind cert_v4;
  TlsCertKind cert_v6;
  bool        trust;
  const char *verify;
  const char *hostname;
  bool        succeeds;
};

static TlsCertKind SelectIPCert(int family, const DoTIPVerifyCase &c)
{
  return family == AF_INET ? c.cert_v4 : c.cert_v6;
}

class MockDoTIPVerifyTest
  : public MockDoTServerTest,
    public ::testing::WithParamInterface<std::tuple<int, DoTIPVerifyCase>> {
public:
  MockDoTIPVerifyTest()
    : MockDoTServerTest(
        SelectIPCert(std::get<0>(GetParam()), std::get<1>(GetParam())),
        std::get<1>(GetParam()).trust, std::get<1>(GetParam()).verify,
        std::get<1>(GetParam()).hostname, kDoTTimeoutMs, ARES_FLAG_EDNS,
        std::get<0>(GetParam()))
  {
  }
};

TEST_P(MockDoTIPVerifyTest, Query)
{
  const DoTIPVerifyCase &c = std::get<1>(GetParam());
  HostResult             result;

  if (c.succeeds) {
    ReplyA(kMockDoTHostname);
  } else {
    EXPECT_CALL(server_, OnRequest(kMockDoTHostname, T_A)).Times(0);
  }

  Query(&result);
  if (c.succeeds) {
    EXPECT_EQ(ARES_SUCCESS, result.status_);
    std::stringstream ss;
    ss << result.host_;
    EXPECT_EQ("{'dot.example.com' aliases=[] addrs=[1.2.3.4]}", ss.str());
  } else {
    EXPECT_EQ(ARES_ECONNREFUSED, result.status_);
  }
}

/* clang-format off */
static const DoTIPVerifyCase kDoTIPVerifyCases[] = {
  /* Matching SAN iPAddress succeeds */
  { "StrictIPMatch",                kTlsCertIPv4,             kTlsCertIPv6,             true,  "strict",        nullptr,          true  },
  /* Matching IP is last among multiple SANs */
  { "StrictIPMultiSANLast",         kTlsCertMultiSANLastIPv4, kTlsCertMultiSANLastIPv6, true,  "strict",        nullptr,          true  },
  /* Mismatched IP in SAN */
  { "StrictIPWrong",                kTlsCertIPv4Wrong,        kTlsCertIPv6Wrong,        true,  "strict",        nullptr,          false },
  /* Certificate carries only dNSName SAN, no iPAddress */
  { "StrictDNSOnly",                kTlsCertValid,            kTlsCertValid,            true,  "strict",        nullptr,          false },
  /* Certificate carries no SAN extension */
  { "StrictNoSAN",                  kTlsCertNoSAN,            kTlsCertNoSAN,            true,  "strict",        nullptr,          false },
  /* IP written in subject CN only */
  { "StrictIPInCN",                 kTlsCertIPv4InCN,         kTlsCertIPv6InCN,         true,  "strict",        nullptr,          false },
  /* IP written as text in SAN dNSName */
  { "StrictIPInDNS",                kTlsCertIPv4InDNS,        kTlsCertIPv6InDNS,        true,  "strict",        nullptr,          false },
  /* IPv4-mapped IPv6 SAN (::ffff:127.0.0.1) matches neither IPv4 nor ::1 */
  { "StrictIPv4Mapped",             kTlsCertIPv4Mapped,       kTlsCertIPv4Mapped,       true,  "strict",        nullptr,          false },
  /* Wrong byte length (16-byte SAN with matching 4-byte prefix for IPv4;
   * 4-byte IPv4 SAN for IPv6) must be rejected */
  { "StrictIPWrongLen",             kTlsCertIPv6PrefixIPv4,   kTlsCertIPv4,             true,  "strict",        nullptr,          false },
  /* Matching SAN iPAddress but untrusted CA must still fail */
  { "StrictIPUntrustedCA",          kTlsCertIPv4,             kTlsCertIPv6,             false, "strict",        nullptr,          false },
  /* With hostname= set, only dNSName is checked (matching IP SAN does not
   * satisfy hostname verification) */
  { "StrictHostnameWithIPOnlyCert", kTlsCertIPv4,             kTlsCertIPv6,             true,  "strict",        kMockDoTHostname, false },
  /* Omitting verify= on an IP-only server stays opportunistic (encrypt-only) */
  { "OmittedVerifyIPMismatch",      kTlsCertIPv4Wrong,        kTlsCertIPv6Wrong,        false, nullptr,         nullptr,          true  },
  /* Explicit opportunistic on IP-only server with mismatched cert succeeds */
  { "OpportunisticIPMismatch",      kTlsCertIPv4Wrong,        kTlsCertIPv6Wrong,        false, "opportunistic", nullptr,          true  },
};
/* clang-format on */

INSTANTIATE_TEST_SUITE_P(
  IPSan, MockDoTIPVerifyTest,
  ::testing::Combine(::testing::ValuesIn(ares::test::families),
                     ::testing::ValuesIn(kDoTIPVerifyCases)),
  [](const testing::TestParamInfo<std::tuple<int, DoTIPVerifyCase>> &info) {
    return std::string(af_tostr(std::get<0>(info.param))) + "_" +
           std::get<1>(info.param).name;
  });

/* Switching from opportunistic to verify=strict on an IP-only server must
 * never let an unauthenticated session bypass strict verification. */
struct DoTIPSessionCase {
  const char *name;
  TlsCertKind cert;
  bool        trust;
  bool        strict_succeeds;
};

class MockDoTIPSessionTest
  : public MockDoTServerTest,
    public ::testing::WithParamInterface<DoTIPSessionCase> {
public:
  MockDoTIPSessionTest()
    : MockDoTServerTest(GetParam().cert, GetParam().trust, "opportunistic",
                        nullptr)
  {
  }
};

TEST_P(MockDoTIPSessionTest, OpportunisticToStrict)
{
  const DoTIPSessionCase &c = GetParam();
  ReplyA(kMockDoTHostname);

  server_.DisconnectAfterReply();
  HostResult r1;
  Query(&r1);
  ASSERT_EQ(ARES_SUCCESS, r1.status_);
  EXPECT_EQ(1, server_.TLSFullHandshakes());
  EXPECT_EQ(0, server_.TLSResumedHandshakes());

  std::stringstream strict_csv;
  strict_csv << "dns+tls://127.0.0.1:" << server_.tcpport() << "?verify=strict";
  ASSERT_EQ(ARES_SUCCESS,
            ares_set_servers_csv(channel_, strict_csv.str().c_str()));

  if (!c.strict_succeeds) {
    EXPECT_CALL(server_, OnRequest(kMockDoTHostname, T_A)).Times(0);
  }
  HostResult r2;
  Query(&r2);
  if (c.strict_succeeds) {
    ASSERT_EQ(ARES_SUCCESS, r2.status_);
#  ifdef CARES_CRYPTO_OPENSSL
    /* OpenSSL caches sessions in ares_tls_session_key(), which includes the
     * effective verify mode, so strict never resumes an opportunistic
     * session. */
    EXPECT_EQ(2, server_.TLSFullHandshakes());
    EXPECT_EQ(0, server_.TLSResumedHandshakes());
#  else
    /* Schannel shares one CredHandle per channel and re-verifies on every
     * strict handshake completion (covered by the failure cases below). */
    EXPECT_EQ(2, server_.TLSFullHandshakes() + server_.TLSResumedHandshakes());
#  endif
  } else {
    EXPECT_EQ(ARES_ECONNREFUSED, r2.status_);
  }
}

static const DoTIPSessionCase kDoTIPSessionCases[] = {
  { "Valid",     kTlsCertIPv4,      true,  true  },
  { "Mismatch",  kTlsCertIPv4Wrong, true,  false },
  { "Untrusted", kTlsCertIPv4,      false, false },
};

INSTANTIATE_TEST_SUITE_P(
  IPSession, MockDoTIPSessionTest, ::testing::ValuesIn(kDoTIPSessionCases),
  [](const testing::TestParamInfo<DoTIPSessionCase> &info) {
    return std::string(info.param.name);
  });

}  // namespace test
}  // namespace ares

#endif /* CARES_USE_CRYPTO && !CARES_SYMBOL_HIDING */
