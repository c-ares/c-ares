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

#  include <sstream>

namespace ares {
namespace test {

/* Trust the server's CA (when tls_ctx is non-NULL) and point the channel at a
 * mock DoT server.  hostname (optional) sets SNI / the authentication name. */
static bool DoTChannelSetup(ares_channel_t     *channel,
                            const TlsServerCtx *tls_ctx, const char *ip,
                            unsigned short port, const char *verify,
                            const char *hostname)
{
  char csv[192];

  if (tls_ctx != nullptr) {
    std::string ca = tls_ctx->CaPEM();
    if (ares_tls_set_cadata(channel->crypto_ctx,
                            (const unsigned char *)ca.data(),
                            ca.size()) != ARES_SUCCESS) {
      return false;
    }
  }
  if (hostname != nullptr) {
    snprintf(csv, sizeof(csv), "dns+tls://%s:%u?hostname=%s&verify=%s", ip,
             (unsigned int)port, hostname, verify);
  } else {
    snprintf(csv, sizeof(csv), "dns+tls://%s:%u?verify=%s", ip,
             (unsigned int)port, verify);
  }
  return ares_set_servers_csv(channel, csv) == ARES_SUCCESS;
}

class MockDoTServerTest : public LibraryTest {
public:
  ~MockDoTServerTest() override
  {
    if (channel_ != nullptr) {
      ares_destroy(channel_);
    }
  }

  void SetUp() override
  {
    if (!UseCert(kTlsCertValid)) {
      GTEST_SKIP() << "no mock DoT server backend for this crypto build";
    }
  }

  /* Present a certificate of the given kind.  Must be called before
   * BuildChannel().  Returns false if the backend can't generate it. */
  bool UseCert(TlsCertKind kind)
  {
    tls_ctx_ = TlsServerCtx::Create(kind);
    if (tls_ctx_ == nullptr) {
      return false;
    }
    server_.reset(new testing::NiceMock<MockServer>(AF_INET, mock_port));
    server_->SetTLSCtx(tls_ctx_);
    return true;
  }

  /* Build a channel pointed at the mock DoT server.  trust=true injects the
   * server's CA into the client trust store; verify selects the URI
   * verification mode; hostname (optional) sets SNI / the session-cache key. */
  bool BuildChannel(bool trust, const char *verify,
                    const char  *hostname   = kMockDoTHostname,
                    unsigned int timeout_ms = 1000)
  {
    struct ares_options opts;
    int                 optmask = 0;

    memset(&opts, 0, sizeof(opts));
    /* Deterministic: no search domains, short timeout, no query cache */
    opts.ndomains        = 0;
    optmask             |= ARES_OPT_DOMAINS;
    opts.timeout         = (int)timeout_ms;
    optmask             |= ARES_OPT_TIMEOUTMS;
    opts.tries           = 2;
    optmask             |= ARES_OPT_TRIES;
    opts.qcache_max_ttl  = 0;
    optmask             |= ARES_OPT_QUERY_CACHE;

    return ares_init_options(&channel_, &opts, optmask) == ARES_SUCCESS &&
           DoTChannelSetup(channel_, trust ? tls_ctx_.get() : nullptr,
                           "127.0.0.1", server_->tcpport(), verify, hostname);
  }

  /* Answer A queries for name with 1.2.3.4 */
  void ReplyA(const char *name)
  {
    rsp_.reset(new DNSPacket());
    rsp_->set_response()
      .set_aa()
      .add_question(new DNSQuestion(name, T_A))
      .add_answer(new DNSARR(name, 100, { 1, 2, 3, 4 }));
    ON_CALL(*server_, OnRequest(name, T_A))
      .WillByDefault(SetReply(server_.get(), rsp_.get()));
  }

  void Process(unsigned int cancel_ms = 0)
  {
    using namespace std::placeholders;
    ProcessWork(channel_, std::bind(&MockServer::fds, server_.get()),
                std::bind(&MockServer::ProcessFD, server_.get(), _1),
                cancel_ms);
  }

  void Query(HostResult *result, const char *name = kMockDoTHostname)
  {
    ares_gethostbyname(channel_, name, AF_INET, HostCallback, result);
    Process();
    EXPECT_TRUE(result->done_);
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
      std::set<ares_socket_t> sfds = server_->fds();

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
        if (server_->PendingTLSHandshakes() > 0) {
          saw_idle = true;
        }
        continue;
      }
      ares_process(channel_, &readers, &writers);
      for (ares_socket_t f : sfds) {
        if (FD_ISSET(f, &readers)) {
          server_->ProcessFD(f);
        }
      }
    }
    return saw_idle;
  }

protected:
  std::shared_ptr<TlsServerCtx>                  tls_ctx_;
  std::unique_ptr<testing::NiceMock<MockServer>> server_;
  std::unique_ptr<DNSPacket>                     rsp_;
  ares_channel_t                                *channel_ = nullptr;
};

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
};

TEST_P(MockDoTVerifyTest, Query)
{
  const DoTVerifyCase &c = GetParam();
  HostResult           result;

  if (c.cert != kTlsCertValid && !UseCert(c.cert)) {
    GTEST_SKIP() << "backend can't generate this certificate";
  }
  ASSERT_TRUE(BuildChannel(c.trust, c.verify, c.hostname));

  if (c.succeeds) {
    ReplyA(kMockDoTHostname);
  } else {
    /* Verification fails during the handshake, before the query is sent */
    EXPECT_CALL(*server_, OnRequest(kMockDoTHostname, T_A)).Times(0);
  }

  Query(&result);
  if (c.succeeds) {
    EXPECT_EQ(ARES_SUCCESS, result.status_);
    std::stringstream ss;
    ss << result.host_;
    EXPECT_EQ("{'dot.example.com' aliases=[] addrs=[1.2.3.4]}", ss.str());
  } else {
    EXPECT_NE(ARES_SUCCESS, result.status_);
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
  const unsigned int kTimeoutMs = 5000;
  ASSERT_TRUE(BuildChannel(true, "strict", kMockDoTHostname, kTimeoutMs));

  struct ares_socket_functions_ex funcs = channel_->sock_funcs;
  dot_orig_asendto                      = funcs.asendto;
  funcs.asendto                         = DoTFailEstablishedSendto;
  ASSERT_EQ(ARES_SUCCESS,
            ares_set_socket_functions_ex(channel_, &funcs, channel_));

  EXPECT_CALL(*server_, OnRequest(kMockDoTHostname, T_A)).Times(0);
  ExpectPromptFailure(kTimeoutMs);
  EXPECT_LT(0, server_->TLSFullHandshakes() + server_->TLSResumedHandshakes());
}

/* A dns+tls:// server with no explicit port must default to 853 (RFC 7858) and
 * never inherit the channel-wide ARES_OPT_TCP_PORT/ARES_OPT_UDP_PORT plaintext
 * ports.  Inheriting only one would also desync udp/tcp so ares_get_servers_csv
 * emits a ?tcpport= that re-parse rejects (broken round-trip). */
TEST_F(LibraryTest, DoTPortDefaults853IgnoringChannelPortOpts)
{
  ares_channel_t     *channel = nullptr;
  struct ares_options opts;
  int                 optmask = 0;

  memset(&opts, 0, sizeof(opts));
  opts.tcp_port  = 5353; /* deliberately non-853 */
  optmask       |= ARES_OPT_TCP_PORT;
  opts.udp_port  = 5354;
  optmask       |= ARES_OPT_UDP_PORT;
  ASSERT_EQ(ARES_SUCCESS, ares_init_options(&channel, &opts, optmask));

  ASSERT_EQ(
    ARES_SUCCESS,
    ares_set_servers_csv(
      channel, "dns+tls://1.1.1.1?hostname=one.one.one.one&verify=strict"));

  char *csv = ares_get_servers_csv(channel);
  ASSERT_NE(nullptr, csv);
  std::string s(csv);
  ares_free_string(csv);

  EXPECT_EQ(std::string::npos, s.find("5353"));
  EXPECT_EQ(std::string::npos, s.find("5354"));
  EXPECT_EQ(std::string::npos, s.find("tcpport"));
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel, s.c_str()));

  ares_destroy(channel);
}

/* The first query establishes and caches a TLS session; after the server
 * closes that connection, a second query opens a fresh connection that must
 * resume the cached session rather than perform another full handshake. */
TEST_F(MockDoTServerTest, SessionResumption)
{
  ASSERT_TRUE(BuildChannel(true, "strict"));
  ReplyA(kMockDoTHostname);

  server_->DisconnectAfterReply();
  HostResult r1;
  Query(&r1);
  ASSERT_EQ(ARES_SUCCESS, r1.status_);
  EXPECT_EQ(1, server_->TLSFullHandshakes());
  EXPECT_EQ(0, server_->TLSResumedHandshakes());

  HostResult r2;
  Query(&r2);
  ASSERT_EQ(ARES_SUCCESS, r2.status_);
  EXPECT_EQ(1, server_->TLSResumedHandshakes())
    << "second connection did not resume the TLS session";
  EXPECT_EQ(1, server_->TLSFullHandshakes());
}

/* Two queries issued together share a single TLS connection: exactly one
 * handshake, no resumption.  This also exercises the coalesced/pipelined
 * read path (two responses over one connection). */
TEST_F(MockDoTServerTest, ConnectionReuse)
{
  ASSERT_TRUE(BuildChannel(true, "strict"));

  DNSPacket rsp1;
  rsp1.set_response()
    .set_aa()
    .add_question(new DNSQuestion("a.example.com", T_A))
    .add_answer(new DNSARR("a.example.com", 100, { 1, 2, 3, 4 }));
  ON_CALL(*server_, OnRequest("a.example.com", T_A))
    .WillByDefault(SetReply(server_.get(), &rsp1));
  DNSPacket rsp2;
  rsp2.set_response()
    .set_aa()
    .add_question(new DNSQuestion("b.example.com", T_A))
    .add_answer(new DNSARR("b.example.com", 100, { 5, 6, 7, 8 }));
  ON_CALL(*server_, OnRequest("b.example.com", T_A))
    .WillByDefault(SetReply(server_.get(), &rsp2));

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
  EXPECT_EQ(1, server_->TLSFullHandshakes());
  EXPECT_EQ(0, server_->TLSResumedHandshakes());
}

/* A tampered application-data record must fail the query promptly, not hang
 * or be misclassified as a retriable transport error. */
TEST_F(MockDoTServerTest, TamperedRecord)
{
  /* A large timeout gives the promptness check a wide margin on slow
   * (valgrind/ASAN) CI legs */
  const unsigned int kTimeoutMs = 5000;
  ASSERT_TRUE(BuildChannel(true, "strict", kMockDoTHostname, kTimeoutMs));
  ReplyA(kMockDoTHostname);
  server_->SetTLSCorruptAppData();

  ExpectPromptFailure(kTimeoutMs);
  /* The failure is at the application-data layer, after a handshake.  How
   * often it then retries is backend-specific. */
  EXPECT_GE(server_->TLSFullHandshakes(), 1);
}

/* Server drops the connection mid-handshake: the query must fail promptly,
 * not hang or fall back to plaintext. */
TEST_F(MockDoTServerTest, MidHandshakeClose)
{
  const unsigned int kTimeoutMs = 5000;
  ASSERT_TRUE(BuildChannel(true, "strict", kMockDoTHostname, kTimeoutMs));
  server_->SetTLSHandshakeMode(MockServer::kTlsHsCloseDuringHandshake);
  ExpectPromptFailure(kTimeoutMs);
}

/* Server accepts but never responds to the ClientHello: the handshake must
 * time out and the query fail. */
TEST_F(MockDoTServerTest, HandshakeStallTimeout)
{
  ASSERT_TRUE(BuildChannel(true, "strict"));
  server_->SetTLSHandshakeMode(MockServer::kTlsHsStall);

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
  ASSERT_TRUE(BuildChannel(true, "strict"));
  server_->SetTLSHandshakeMode(MockServer::kTlsHsStall);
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
  server_->SetTLSHandshakeMode(MockServer::kTlsHsNormal);
  server_->ResumeStalledHandshakes();
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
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
  const unsigned int kTimeoutMs = 5000;
  ASSERT_TRUE(BuildChannel(true, "strict", kMockDoTHostname, kTimeoutMs));
  server_->SetTLSHandshakeMode(MockServer::kTlsHsStall);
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

  server_->SetTLSHandshakeMode(MockServer::kTlsHsNormal);
  dot_recv_wouldblock = 1;
  server_->ResumeStalledHandshakes();

  Process();

  /* The write pass's receive was the one held back */
  EXPECT_EQ(0, dot_recv_wouldblock);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  /* Answered on the first attempt, not after the query timed out and was
   * resent */
  EXPECT_EQ(0, result.timeouts_);
  EXPECT_EQ(1, server_->TLSFullHandshakes());
}

#  ifdef CARES_THREADS
/* The event thread does not exist when threading is disabled */
/* Run a DoT query under c-ares's own event thread, parametrized over every
 * event backend the platform supports (epoll / kqueue / poll / select / IOCP).
 * The want-flag remapping the TLS layer performs is exactly the kind of thing
 * that behaves differently per backend, so this is the DoT-specific sweep. */
class MockDoTEventThreadTest
  : public LibraryTest,
    public ::testing::WithParamInterface<std::tuple<ares_evsys_t, int>> {
public:
  MockDoTEventThreadTest()
  {
    tls_ctx_ = TlsServerCtx::Create();
    if (tls_ctx_ == nullptr) {
      return;
    }
    server_.reset(
      new testing::NiceMock<MockServer>(std::get<1>(GetParam()), mock_port));
    server_->SetTLSCtx(tls_ctx_);
  }

  ~MockDoTEventThreadTest()
  {
    if (channel_ != nullptr) {
      ares_destroy(channel_);
    }
  }

  bool BuildChannel()
  {
    struct ares_options opts;
    int                 optmask = 0;
    int                 family  = std::get<1>(GetParam());
    const char         *ip      = (family == AF_INET) ? "127.0.0.1" : "[::1]";

    memset(&opts, 0, sizeof(opts));
    opts.evsys           = std::get<0>(GetParam());
    optmask             |= ARES_OPT_EVENT_THREAD;
    opts.ndomains        = 0;
    optmask             |= ARES_OPT_DOMAINS;
    opts.timeout         = 1000;
    optmask             |= ARES_OPT_TIMEOUTMS;
    opts.tries           = 2;
    optmask             |= ARES_OPT_TRIES;
    opts.qcache_max_ttl  = 0;
    optmask             |= ARES_OPT_QUERY_CACHE;

    return ares_init_options(&channel_, &opts, optmask) == ARES_SUCCESS &&
           DoTChannelSetup(channel_, tls_ctx_.get(), ip, server_->tcpport(),
                           "strict", kMockDoTHostname);
  }

  /* c-ares drives the client via its own event thread; we only pump the mock
   * server's sockets (mirrors MockEventThreadOptsTest::Process). */
  void Process()
  {
    while (ares_queue_active_queries(channel_)) {
      std::set<ares_socket_t> fds = server_->fds();
      fd_set                  readers;
      int                     nfds = 0;
      struct timeval          tv;

      FD_ZERO(&readers);
      for (ares_socket_t fd : fds) {
        FD_SET(fd, &readers);
        if (fd >= (ares_socket_t)nfds) {
          nfds = (int)fd + 1;
        }
      }
      tv.tv_sec  = 0;
      tv.tv_usec = 20000;
      if (select(nfds, &readers, nullptr, nullptr, &tv) < 0) {
        return;
      }
      for (ares_socket_t fd : fds) {
        if (FD_ISSET(fd, &readers)) {
          server_->ProcessFD(fd);
        }
      }
    }
  }

protected:
  std::shared_ptr<TlsServerCtx>                  tls_ctx_;
  std::unique_ptr<testing::NiceMock<MockServer>> server_;
  ares_channel_t                                *channel_ = nullptr;
};

TEST_P(MockDoTEventThreadTest, Query)
{
  if (tls_ctx_ == nullptr) {
    GTEST_SKIP() << "no mock DoT server backend for this crypto build";
  }
  ASSERT_TRUE(BuildChannel());

  DNSPacket rsp;
  rsp.set_response()
    .set_aa()
    .add_question(new DNSQuestion("dot.example.com", T_A))
    .add_answer(new DNSARR("dot.example.com", 100, { 1, 2, 3, 4 }));
  ON_CALL(*server_, OnRequest("dot.example.com", T_A))
    .WillByDefault(SetReply(server_.get(), &rsp));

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

/* Opt-in live tests against real public DoT resolvers.  DISABLED_ so they
 * never run (or flake) in CI -- they need outbound TCP/853 and the system
 * trust store.  Run explicitly, e.g.:
 *   arestest --gtest_also_run_disabled_tests --gtest_filter='*LiveDoT*'
 */
static void LiveDoTQuery(const char *csv)
{
  ares_channel_t *channel = nullptr;
  ASSERT_EQ(ARES_SUCCESS, ares_init(&channel));
  ASSERT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel, csv));

  HostResult result;
  ares_gethostbyname(channel, "example.com", AF_INET, HostCallback, &result);
  ProcessWork(channel, NoExtraFDs, nullptr);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_) << "server: " << csv;
  EXPECT_FALSE(result.host_.addrs_.empty());

  ares_destroy(channel);
}

TEST_F(LibraryTest, DISABLED_LiveDoTCloudflareStrict)
{
  LiveDoTQuery("dns+tls://1.1.1.1?hostname=one.one.one.one&verify=strict");
}

TEST_F(LibraryTest, DISABLED_LiveDoTGoogleStrict)
{
  LiveDoTQuery("dns+tls://8.8.8.8?hostname=dns.google&verify=strict");
}

TEST_F(LibraryTest, DISABLED_LiveDoTQuad9Strict)
{
  LiveDoTQuery("dns+tls://9.9.9.9?hostname=dns.quad9.net&verify=strict");
}

}  // namespace test
}  // namespace ares

#endif /* CARES_USE_CRYPTO && !CARES_SYMBOL_HIDING */
