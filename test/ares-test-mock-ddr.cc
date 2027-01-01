/* MIT License
 *
 * Copyright (c) The c-ares project and its contributors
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
#include "ares-test.h"
#include "dns-proto.h"
#include <cerrno>
#include <cstring>
#include <memory>
#ifndef USE_WINSOCK
#  include <fcntl.h>
#  include <unistd.h>
#endif
#include <string>
#include <vector>

namespace ares {
namespace test {

/* Longer than the two seconds the library waits for the first discovery, so a
 * slow (valgrind/ASAN) CI leg gets all of that wait and can't time a query out.
 * Tests in which a server stays silent may use a shorter one. */
static const int kDDRTimeoutMs = 3000;

class DDRMockTest : public MockChannelOptsTest {
public:
  explicit DDRMockTest(int flags = ARES_FLAG_EDNS | ARES_FLAG_DNS_DDR)
    : DDRMockTest(Options(flags))
  {
  }

  void ExpectPlainQuery()
  {
    DNSPacket reply;
    reply.set_response()
      .set_aa()
      .add_question(new DNSQuestion("plain.test", T_A))
      .add_answer(new DNSARR("plain.test", 100, { 1, 2, 3, 4 }));
    EXPECT_CALL(server_, OnRequest(testing::_, ARES_REC_TYPE_SVCB)).Times(0);
    EXPECT_CALL(server_, OnRequest("plain.test", T_A))
      .WillOnce(SetReply(&server_, &reply));

    HostResult result;
    ares_gethostbyname(channel_, "plain.test.", AF_INET, HostCallback, &result);
    Process(5000);
    ASSERT_TRUE(result.done_) << "Missing lookup callback";
    EXPECT_EQ(ARES_SUCCESS, result.status_);
  }

protected:
  static ares_options Options(int flags, int timeout = kDDRTimeoutMs,
                              int tries = 1, int cache = 0)
  {
    ares_options opts   = {};
    opts.flags          = flags;
    opts.ednspsz        = 1400;
    opts.tries          = tries;
    opts.timeout        = timeout;
    opts.qcache_max_ttl = cache;
    return opts;
  }

  explicit DDRMockTest(ares_options opts, int count = 1, int family = AF_INET)
    : MockChannelOptsTest(count, family, false, false, &opts,
                          ARES_OPT_FLAGS | ARES_OPT_EDNSPSZ | ARES_OPT_TRIES |
                            ARES_OPT_TIMEOUTMS | ARES_OPT_QUERY_CACHE |
                            ARES_OPT_SERVER_FAILOVER)
  {
  }
};

class DDRDisabledMockTest : public DDRMockTest {
public:
  DDRDisabledMockTest() : DDRMockTest(ARES_FLAG_EDNS)
  {
  }
};

TEST_F(DDRDisabledMockTest, FlagOff)
{
  ExpectPlainQuery();
}

#ifndef CARES_USE_CRYPTO
TEST_F(DDRMockTest, DDROffSwitchNoCrypto)
{
  ExpectPlainQuery();
}
#endif

#ifdef CARES_USE_CRYPTO
static const char * const discovery = "_dns.resolver.arpa";

static int Refuse()
{
#  ifdef USE_WINSOCK
  WSASetLastError(WSAECONNREFUSED);
#  else
  errno = ECONNREFUSED;
#  endif
  return -1;
}

static bool Loopback(const sockaddr *addr)
{
  if (addr->sa_family == AF_INET) {
    return reinterpret_cast<const sockaddr_in *>(addr)->sin_addr.s_addr ==
           htonl(INADDR_LOOPBACK);
  }
  return addr->sa_family == AF_INET6 &&
         IN6_IS_ADDR_LOOPBACK(
           &reinterpret_cast<const sockaddr_in6 *>(addr)->sin6_addr);
}

void DDRSocket::Install(ares_channel_t *ch, unsigned short port)
{
  target                         = port;
  ares_socket_functions_ex funcs = {};
  funcs.version                  = 1;
  funcs.flags                    = ARES_SOCKFUNC_FLAG_NONBLOCKING;
  funcs.asocket = [](int af, int type, int protocol, void *) -> ares_socket_t {
    auto fd = socket(af, type, protocol);
    if (fd == ARES_SOCKET_BAD) {
      return fd;
    }
#  ifdef USE_WINSOCK
    u_long enabled = 1;
    if (ioctlsocket(fd, FIONBIO, &enabled) != 0) {
#  else
    if (fcntl(fd, F_SETFL, O_NONBLOCK) < 0) {
#  endif
      sclose(fd);
      return ARES_SOCKET_BAD;
    }
    return fd;
  };
  funcs.aclose = [](ares_socket_t fd, void *arg) -> int {
    auto self = static_cast<DDRSocket *>(arg);
    if (self->endpoint == fd) {
      self->endpoint = ARES_SOCKET_BAD;
    }
    return sclose(fd);
  };
  // Decline TCP Fast Open so that all connects pass through our mapping.
  funcs.asetsockopt = [](ares_socket_t, ares_socket_opt_t, const void *,
                         ares_socklen_t, void *) -> int { return -1; };
  funcs.aconnect    = [](ares_socket_t fd, const sockaddr *addr,
                         ares_socklen_t len, unsigned int, void *arg) -> int {
    auto             self = static_cast<DDRSocket *>(arg);
    sockaddr_storage copy = {};
    if (!Loopback(addr) || len > sizeof(copy)) {
      return Refuse();
    }
    memcpy(&copy, addr, len);
    auto &dest = copy.ss_family == AF_INET
                   ? reinterpret_cast<sockaddr_in *>(&copy)->sin_port
                   : reinterpret_cast<sockaddr_in6 *>(&copy)->sin6_port;
    // Tests advertise port 8443 as one the library must not use.
    if (dest == htons(853) || dest == htons(8443)) {
      ++self->attempts;
      self->endpoint = fd;
      if (self->opening) {
        self->opening();
      }
      if (self->refuse) {
        return Refuse();
      }
      dest = htons(self->target);
    }
    return connect(fd, reinterpret_cast<sockaddr *>(&copy), len);
  };
  funcs.arecvfrom = [](ares_socket_t fd, void *buf, size_t len, int flags,
                       sockaddr *addr, ares_socklen_t *alen,
                       void *) -> ares_ssize_t {
    return recvfrom(fd, static_cast<char *>(buf), static_cast<int>(len), flags,
                    addr, alen);
  };
  funcs.asendto = [](ares_socket_t fd, const void *buf, size_t len, int flags,
                     const sockaddr *addr, ares_socklen_t alen,
                     void *arg) -> ares_ssize_t {
    auto self = static_cast<DDRSocket *>(arg);
    if (addr && !Loopback(addr)) {
      return Refuse();
    }
    if (fd == self->endpoint) {
      if (self->writing) {
        self->writing();
      }
      if (self->fail_write) {
        return Refuse();
      }
    }
#  ifdef MSG_NOSIGNAL
    flags |= MSG_NOSIGNAL;
#  endif
    return sendto(fd, static_cast<const char *>(buf), static_cast<int>(len),
                  flags, addr, alen);
  };
  funcs.agetsockname = [](ares_socket_t fd, sockaddr *addr,
                          ares_socklen_t *alen, void *) -> int {
    return getsockname(fd, addr, alen);
  };
  ASSERT_EQ(ARES_SUCCESS, ares_set_socket_functions_ex(ch, &funcs, this));
}

// Let MockServer preserve the request ID. Copy the original spelling too.
void ReplySvcb(MockServer &server, ares_dns_rcode_t code, const char *target,
               unsigned short port, unsigned int ttl, bool tc, int family)
{
  const auto        &wire    = server.LastRequest();
  ares_dns_record_t *request = nullptr, *reply = nullptr;
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_parse(wire.data(), wire.size(), 0, &request));
  const char *owner = nullptr;
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_query_get(request, 0, &owner, nullptr, nullptr));
  ASSERT_EQ(ARES_SUCCESS, ares_dns_record_create(
                            &reply, 0, ARES_FLAG_QR | (tc ? ARES_FLAG_TC : 0),
                            ARES_OPCODE_QUERY, code));
  ASSERT_EQ(ARES_SUCCESS, ares_dns_record_query_add(
                            reply, owner, ARES_REC_TYPE_SVCB, ARES_CLASS_IN));
  if (target) {
    ares_dns_rr_t *rr = nullptr;
    ASSERT_EQ(ARES_SUCCESS,
              ares_dns_record_rr_add(&rr, reply, ARES_SECTION_ANSWER, owner,
                                     ARES_REC_TYPE_SVCB, ARES_CLASS_IN, ttl));
    ASSERT_EQ(ARES_SUCCESS,
              ares_dns_rr_set_u16(rr, ARES_RR_SVCB_PRIORITY, port ? 1 : 0));
    ASSERT_EQ(ARES_SUCCESS,
              ares_dns_rr_set_str(rr, ARES_RR_SVCB_TARGET, target));
    if (port) {
      const unsigned char dot[]   = { 3, 'd', 'o', 't' };
      const unsigned char value[] = { static_cast<byte>(port >> 8),
                                      static_cast<byte>(port) };
      const unsigned char ip[]    = { 127, 0, 0, 1 };
      unsigned char       ip6[16] = {};
      ip6[15]                     = 1;
      ASSERT_EQ(ARES_SUCCESS,
                ares_dns_rr_set_opt(rr, ARES_RR_SVCB_PARAMS,
                                    ARES_SVCB_PARAM_ALPN, dot, sizeof(dot)));
      ASSERT_EQ(ARES_SUCCESS, ares_dns_rr_set_opt(rr, ARES_RR_SVCB_PARAMS,
                                                  ARES_SVCB_PARAM_PORT, value,
                                                  sizeof(value)));
      ASSERT_EQ(ARES_SUCCESS, ares_dns_rr_set_opt(
                                rr, ARES_RR_SVCB_PARAMS,
                                family == AF_INET ? ARES_SVCB_PARAM_IPV4HINT
                                                  : ARES_SVCB_PARAM_IPV6HINT,
                                family == AF_INET ? ip : ip6,
                                family == AF_INET ? sizeof(ip) : sizeof(ip6)));
    }
  }
  unsigned char *data = nullptr;
  size_t         len  = 0;
  ASSERT_EQ(ARES_SUCCESS, ares_dns_write(reply, &data, &len));
  server.SetReplyData(std::vector<byte>(data, data + len));
  ares_free_string(data);
  ares_dns_record_destroy(reply);
  ares_dns_record_destroy(request);
}

static void CheckEdns(MockServer &server, unsigned short size, bool padded)
{
  auto              &wire    = server.LastRequest();
  ares_dns_record_t *request = nullptr;
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_parse(wire.data(), wire.size(), 0, &request));
  auto rr = ares_dns_record_rr_get(request, ARES_SECTION_ADDITIONAL, 0);
  EXPECT_EQ(size != 0, rr != nullptr);
  if (rr) {
    EXPECT_EQ(size, ares_dns_rr_get_u16(rr, ARES_RR_OPT_UDP_SIZE));
    EXPECT_EQ(padded, !!ares_dns_rr_get_opt_byid(rr, ARES_RR_OPT_OPTIONS,
                                                 ARES_OPT_PARAM_PADDING,
                                                 nullptr, nullptr));
  }
  ares_dns_record_destroy(request);
}

class DiscoveryMockTest : public DDRMockTest {
public:
  explicit DiscoveryMockTest(int count = 1, int timeout = kDDRTimeoutMs,
                             int tries = 1,
                             int flags = ARES_FLAG_DNS_DDR | ARES_FLAG_EDNS,
                             int cache = 0, int family = AF_INET)
    : DDRMockTest(Options(flags, timeout, tries, cache), count, family)
  {
    answer.set_response()
      .set_aa()
      .add_question(new DNSQuestion("name.test", T_A))
      .add_answer(new DNSARR("name.test", 120, { 1, 2, 3, 4 }));
    ON_CALL(server_, OnRequest("name.test", T_A))
      .WillByDefault(SetReply(&server_, &answer));
    ON_CALL(server_, OnRequest(discovery, ARES_REC_TYPE_SVCB))
      .WillByDefault([this] { ReplySvcb(server_); });
  }

  void Start(QueryResult &out)
  {
    EXPECT_EQ(ARES_SUCCESS,
              ares_query_dnsrec(channel_, "name.test", ARES_CLASS_IN,
                                ARES_REC_TYPE_A, QueryCallback, &out, nullptr));
  }

  void Lookup()
  {
    QueryResult out;
    Start(out);
    Process(8000);
    ASSERT_TRUE(out.done_) << "Missing name.test callback";
    EXPECT_EQ(ARES_SUCCESS, out.status_);
    EXPECT_EQ(0u, out.timeouts_);
  }

  DNSPacket answer;
};

TEST_F(DiscoveryMockTest, Concurrent)
{
  testing::InSequence seq;
  EXPECT_CALL(server_, OnRequest(discovery, ARES_REC_TYPE_SVCB)).Times(1);
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(2);
  QueryResult a, b;
  Start(a);
  Start(b);
  EXPECT_EQ(3u, ares_queue_active_queries(channel_));
  Process(5000);
  EXPECT_TRUE(a.done_ && b.done_) << "Both parked lookups must finish";
  EXPECT_EQ(ARES_SUCCESS, a.status_);
  EXPECT_EQ(ARES_SUCCESS, b.status_);
}

TEST_F(DiscoveryMockTest, QueueCounts)
{
  QueryResult q;
  Start(q);
  EXPECT_EQ(2u, ares_queue_active_queries(channel_));
  if (ares_threadsafety()) {
    EXPECT_EQ(ARES_ETIMEOUT, ares_queue_wait_empty(channel_, 1));
  }
  Process(5000);
  EXPECT_TRUE(q.done_);
  EXPECT_EQ(0u, ares_queue_active_queries(channel_));
}

TEST_F(DiscoveryMockTest, ChannelEDNS)
{
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  EXPECT_CALL(server_, OnRequest(discovery, ARES_REC_TYPE_SVCB))
    .WillOnce([this] {
      CheckEdns(server_, 1400, false);
      ReplySvcb(server_);
    });
  Lookup();
}

TEST_F(DiscoveryMockTest, UpgradeAliasOneHop)
{
  testing::InSequence seq;
  EXPECT_CALL(server_, OnRequest(discovery, ARES_REC_TYPE_SVCB))
    .WillOnce([this] { ReplySvcb(server_, ARES_RCODE_NOERROR, "alias.test"); });
  EXPECT_CALL(server_, OnRequest("alias.test", ARES_REC_TYPE_SVCB))
    .WillOnce([this] { ReplySvcb(server_); });
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  Lookup();
}

TEST_F(DiscoveryMockTest, AliasLimit)
{
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  EXPECT_CALL(server_, OnRequest(testing::_, ARES_REC_TYPE_SVCB))
    .Times(5)
    .WillRepeatedly(
      [this] { ReplySvcb(server_, ARES_RCODE_NOERROR, "loop.test"); });
  Lookup();
}

TEST_F(DiscoveryMockTest, Non853)
{
  DDRSocket sockets;
  sockets.refuse = true;
  sockets.Install(channel_, server_.tcpport());
  EXPECT_CALL(server_, OnRequest(discovery, ARES_REC_TYPE_SVCB))
    .WillOnce(
      [this] { ReplySvcb(server_, ARES_RCODE_NOERROR, "dot.test", 8443); });
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(2);
  Lookup();
  Lookup();
  EXPECT_EQ(0u, sockets.attempts);
  ares_destroy(channel_);
  channel_ = nullptr;
}

class RetryDDRMockTest : public DiscoveryMockTest {
public:
  RetryDDRMockTest()
    : DiscoveryMockTest(2, 1000, 3, ARES_FLAG_DNS_DDR | ARES_FLAG_NOCHECKRESP)
  {
  }
};

TEST_F(RetryDDRMockTest, PinnedRetry)
{
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  EXPECT_CALL(*servers_[1], OnRequest(testing::_, testing::_)).Times(0);
  EXPECT_CALL(server_, OnRequest(discovery, ARES_REC_TYPE_SVCB))
    .Times(3)
    .WillRepeatedly([this] {
      CheckEdns(server_, 0, false);
      ReplySvcb(server_, ARES_RCODE_REFUSED);
    });
  Lookup();
}

TEST_F(RetryDDRMockTest, DropFirst)
{
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  EXPECT_CALL(server_, OnRequest(discovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReplyData(&server_, std::vector<byte>()))
    .WillOnce(testing::DoDefault());
  Lookup();
}

TEST_F(RetryDDRMockTest, DiscoveryErrorKeepsServerOrder)
{
  int failures = 0;
  ares_set_server_state_callback(
    channel_,
    [](const char *, ares_bool_t ok, int, void *arg) {
      if (!ok) {
        ++*static_cast<int *>(arg);
      }
    },
    &failures);
  EXPECT_CALL(server_, OnRequest(discovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReplyData(&server_, std::vector<byte>()))
    .WillOnce([this] { ReplySvcb(server_, ARES_RCODE_SERVFAIL); })
    .WillOnce([this] { ReplySvcb(server_, ARES_RCODE_SERVFAIL); });
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(2);
  EXPECT_CALL(*servers_[1], OnRequest(testing::_, testing::_)).Times(0);
  Lookup();
  Lookup();
  ares_set_server_state_callback(channel_, nullptr, nullptr);
  EXPECT_EQ(0, failures);
}

class CacheDDRMockTest : public DiscoveryMockTest {
public:
  CacheDDRMockTest()
    : DiscoveryMockTest(1, kDDRTimeoutMs, 1, ARES_FLAG_DNS_DDR, 600)
  {
  }
};

TEST_F(CacheDDRMockTest, OffSwitchCacheHit)
{
  EXPECT_CALL(server_, OnRequest(discovery, ARES_REC_TYPE_SVCB)).Times(1);
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(1);
  Lookup();
  QueryResult q;
  Start(q);
  EXPECT_TRUE(q.done_) << "Second query should be served from cache";
  EXPECT_EQ(0u, ares_queue_active_queries(channel_));
  ares_cancel(channel_);
}

TEST_F(CacheDDRMockTest, CacheIsolation)
{
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  EXPECT_CALL(server_, OnRequest(discovery, ARES_REC_TYPE_SVCB))
    .Times(2)
    .WillRepeatedly(
      [this] { ReplySvcb(server_, ARES_RCODE_NOERROR, "svc.test", 8443); });
  Lookup();
  QueryResult q;
  ares_query_dnsrec(channel_, discovery, ARES_CLASS_IN, ARES_REC_TYPE_SVCB,
                    QueryCallback, &q, nullptr);
  Process(5000);
  EXPECT_TRUE(q.done_);
  EXPECT_EQ(ARES_SUCCESS, q.status_);
}

TEST_F(DiscoveryMockTest, PausedCancelCallbackStartsNewQuery)
{
  struct Context {
    DiscoveryMockTest *test;
    QueryResult        next;
    int                count;
  } ctx = { this, {}, 0 };

  ares_query_dnsrec(
    channel_, "first.test", ARES_CLASS_IN, ARES_REC_TYPE_A,
    [](void *arg, ares_status_t status, size_t, const ares_dns_record_t *) {
      auto c = static_cast<Context *>(arg);
      ++c->count;
      EXPECT_EQ(ARES_ECANCELLED, status);
      c->test->Start(c->next);
    },
    &ctx, nullptr);
  ares_cancel(channel_);
  EXPECT_EQ(1, ctx.count);
  EXPECT_EQ(2u, ares_queue_active_queries(channel_));
  Process(5000);
  EXPECT_TRUE(ctx.next.done_);
  EXPECT_EQ(ARES_SUCCESS, ctx.next.status_);
}

TEST_F(DiscoveryMockTest, PausedDestroy)
{
  QueryResult q;
  Start(q);
  ares_destroy(channel_);
  channel_ = nullptr;
  EXPECT_TRUE(q.done_);
  EXPECT_EQ(ARES_EDESTRUCTION, q.status_);
}

TEST_F(DiscoveryMockTest, PausedSetServersCsv)
{
  QueryResult q;
  Start(q);
  auto replacement = BuildServers(1, AF_INET, 0);
  auto port        = replacement.front()->udpport();
  EXPECT_CALL(*replacement.front(), OnRequest(discovery, ARES_REC_TYPE_SVCB))
    .WillOnce([this] { ReplySvcb(*servers_.front()); });
  EXPECT_CALL(*replacement.front(), OnRequest("name.test", T_A))
    .WillOnce(SetReply(replacement.front().get(), &answer));
  ASSERT_EQ(ARES_SUCCESS,
            ares_set_servers_csv(
              channel_, ("127.0.0.1:" + std::to_string(port)).c_str()));
  servers_.swap(replacement);
  timeval tv;
  ASSERT_NE(nullptr, ares_timeout(channel_, nullptr, &tv));
  EXPECT_EQ(0, tv.tv_sec);
  EXPECT_EQ(0, tv.tv_usec);
  ares_process_fd(channel_, ARES_SOCKET_BAD, ARES_SOCKET_BAD);
  Process(5000);
  EXPECT_TRUE(q.done_) << "Parked lookup was not moved to replacement";
  EXPECT_EQ(ARES_SUCCESS, q.status_);
}

class WaitDDRMockTest : public DiscoveryMockTest {
public:
  WaitDDRMockTest() : DiscoveryMockTest(1, 5000)
  {
  }
};

TEST_F(WaitDDRMockTest, FirstWait)
{
  EXPECT_CALL(server_, OnRequest(discovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReplyData(&server_, std::vector<byte>()));
  QueryResult q;
  Start(q);
  timeval tv;
  ASSERT_NE(nullptr, ares_timeout(channel_, nullptr, &tv));
  EXPECT_LE(tv.tv_sec * 1000 + tv.tv_usec / 1000, 2000);
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).WillOnce([this] {
    EXPECT_EQ(2u, ares_queue_active_queries(channel_));
    server_.SetReply(&answer);
  });
  Process(8000);
  EXPECT_TRUE(q.done_);
  EXPECT_EQ(ARES_SUCCESS, q.status_);
}

class ShortDDRMockTest : public DiscoveryMockTest {
public:
  ShortDDRMockTest() : DiscoveryMockTest(1, 500)
  {
  }
};

TEST_F(ShortDDRMockTest, ShortTimeout)
{
  QueryResult q;
  Start(q);
  timeval tv;
  ASSERT_NE(nullptr, ares_timeout(channel_, nullptr, &tv));
  EXPECT_LE(tv.tv_sec * 1000 + tv.tv_usec / 1000, 500);
  ares_cancel(channel_);
}

TEST_F(ShortDDRMockTest, TimeoutReentry)
{
  EXPECT_CALL(server_, OnRequest(discovery, ARES_REC_TYPE_SVCB));

  struct Context {
    ares_channel_t *ch;
    int             count;
  } ctx = { channel_, 0 };

  EXPECT_CALL(server_, OnRequest("silent.test", T_A))
    .WillOnce(SetReplyData(&server_, std::vector<byte>()));
  ares_query_dnsrec(
    channel_, "silent.test", ARES_CLASS_IN, ARES_REC_TYPE_A,
    [](void *arg, ares_status_t status, size_t timeouts,
       const ares_dns_record_t *) {
      auto c = static_cast<Context *>(arg);
      ++c->count;
      EXPECT_EQ(ARES_ETIMEOUT, status);
      EXPECT_EQ(1u, timeouts);
      ares_cancel(c->ch);
    },
    &ctx, nullptr);
  Process(5000);
  EXPECT_EQ(1, ctx.count);
  EXPECT_EQ(0u, ares_queue_active_queries(channel_));
}

TEST_F(DiscoveryMockTest, AnswerReentry)
{
  struct Context {
    DiscoveryMockTest *test;
    int                count;
    QueryResult        next;
  } ctx = { this, 0, {} };

  ares_query_dnsrec(
    channel_, "name.test", ARES_CLASS_IN, ARES_REC_TYPE_A,
    [](void *arg, ares_status_t status, size_t, const ares_dns_record_t *) {
      auto c = static_cast<Context *>(arg);
      EXPECT_EQ(ARES_SUCCESS, status);
      if (++c->count == 1) {
        c->test->Start(c->next);
      }
    },
    &ctx, nullptr);
  Process(5000);
  EXPECT_EQ(1, ctx.count);
  EXPECT_TRUE(ctx.next.done_);
  EXPECT_EQ(ARES_SUCCESS, ctx.next.status_);
  EXPECT_EQ(0u, ares_queue_active_queries(channel_));
}

TEST_F(DiscoveryMockTest, CancelWhileSendingDiscovery)
{
  QueryResult result;
  ares_set_socket_callback(
    channel_,
    [](ares_socket_t, int, void *data) -> int {
      ares_cancel(static_cast<ares_channel_t *>(data));
      return 0;
    },
    channel_);
  ares_query_dnsrec(channel_, "name.test", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &result, nullptr);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ECANCELLED, result.status_);
  EXPECT_EQ(0u, ares_queue_active_queries(channel_));
}

TEST_F(DiscoveryMockTest, SendReentry)
{
  struct Context {
    ares_channel_t *ch;
    int             count;
  } ctx = { channel_, 0 };

  ares_set_socket_callback(
    channel_, [](ares_socket_t, int, void *) -> int { return -1; }, nullptr);
  ares_query_dnsrec(
    channel_, "name.test", ARES_CLASS_IN, ARES_REC_TYPE_A,
    [](void *arg, ares_status_t status, size_t, const ares_dns_record_t *) {
      auto c = static_cast<Context *>(arg);
      ++c->count;
      EXPECT_EQ(ARES_ECONNREFUSED, status);
      EXPECT_EQ(ARES_SUCCESS,
                ares_set_servers_csv(c->ch, ARES_TEST_DEAD_SERVER));
    },
    &ctx, nullptr);
  // Both opens fail synchronously. There is no descriptor to select on.
  EXPECT_EQ(0, ctx.count);
  ares_process_fd(channel_, ARES_SOCKET_BAD, ARES_SOCKET_BAD);
  EXPECT_EQ(1, ctx.count);
  EXPECT_EQ(0u, ares_queue_active_queries(channel_));
}

TEST_F(DiscoveryMockTest, TruncationRetryBeforeUpgrade)
{
  testing::InSequence seq;
  EXPECT_CALL(server_, OnRequest(discovery, ARES_REC_TYPE_SVCB))
    .WillOnce([this] {
      EXPECT_FALSE(server_.LastRequestTCP());
      ReplySvcb(server_, ARES_RCODE_NOERROR, nullptr, 0, 0, true);
    })
    .WillOnce([this] {
      EXPECT_TRUE(server_.LastRequestTCP());
      ReplySvcb(server_);
    });
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).WillOnce([this] {
    EXPECT_FALSE(server_.LastRequestTCP());
    server_.SetReply(&answer);
  });
  Lookup();
}

TEST_F(WaitDDRMockTest, LateJoin)
{
  struct Context {
    WaitDDRMockTest *test;
    ares_status_t    first;
    QueryResult      second;
  } ctx = { this, ARES_ENODATA, {} };

  EXPECT_CALL(server_, OnRequest(discovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReplyData(&server_, std::vector<byte>()));
  EXPECT_CALL(server_, OnRequest("name.test", T_A))
    .WillOnce(SetReply(&server_, &answer))
    .WillOnce([this] {
      EXPECT_EQ(2u, ares_queue_active_queries(channel_))
        << "Second lookup waited until discovery timed out";
      server_.SetReply(&answer);
    });
  ares_query_dnsrec(
    channel_, "name.test", ARES_CLASS_IN, ARES_REC_TYPE_A,
    [](void *arg, ares_status_t status, size_t, const ares_dns_record_t *) {
      auto c   = static_cast<Context *>(arg);
      c->first = status;
      c->test->Start(c->second);
    },
    &ctx, nullptr);
  Process(8000);
  EXPECT_EQ(ARES_SUCCESS, ctx.first);
  EXPECT_TRUE(ctx.second.done_);
  EXPECT_EQ(ARES_SUCCESS, ctx.second.status_);
}

class TwoDDRMockTest : public DiscoveryMockTest {
public:
  TwoDDRMockTest() : DiscoveryMockTest(2, 1000)
  {
  }
};

TEST_F(TwoDDRMockTest, WakeOneServer)
{
  auto       &second = *servers_[1];
  QueryResult first, next;
  EXPECT_CALL(server_, OnRequest(discovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReplyData(&server_, std::vector<byte>()));
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).WillOnce([this, &next] {
    EXPECT_TRUE(next.done_)
      << "Second resolver released a lookup waiting for the first";
    server_.SetReply(&answer);
  });
  EXPECT_CALL(second, OnRequest(discovery, ARES_REC_TYPE_SVCB))
    .WillOnce([&second] { ReplySvcb(second); });
  EXPECT_CALL(second, OnRequest("name.test", T_A))
    .WillOnce(SetReply(&second, &answer));
  Start(first);
  ares_addr_port_node *list = nullptr;
  ASSERT_EQ(ARES_SUCCESS, ares_get_servers_ports(channel_, &list));
  auto last  = list->next;
  list->next = nullptr;
  last->next = list;
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_ports(channel_, last));
  ares_free_data(last);
  Start(next);
  Process(6000);
  EXPECT_TRUE(first.done_ && next.done_);
  EXPECT_EQ(ARES_SUCCESS, first.status_);
  EXPECT_EQ(ARES_SUCCESS, next.status_);
}

TEST_F(TwoDDRMockTest, SilenceRotateTotalCap)
{
  DNSPacket sf;
  sf.set_response().set_rcode(SERVFAIL).add_question(
    new DNSQuestion("name.test", T_A));
  EXPECT_CALL(server_, OnRequest(discovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReplyData(&server_, std::vector<byte>()));
  EXPECT_CALL(server_, OnRequest("name.test", T_A))
    .WillOnce(SetReply(&server_, &sf));
  auto &second = *servers_[1];
  EXPECT_CALL(second, OnRequest(discovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReplyData(&second, std::vector<byte>()));
  EXPECT_CALL(second, OnRequest("name.test", T_A)).WillOnce([this, &second] {
    EXPECT_LE(2u, ares_queue_active_queries(channel_))
      << "Second discovery already timed out";
    second.SetReply(&answer);
  });
  Lookup();
}

class ProbeDDRMockTest : public DDRMockTest {
public:
  ProbeDDRMockTest() : DDRMockTest(ProbeOptions(), 2)
  {
  }

  static ares_options ProbeOptions()
  {
    auto opts = Options(ARES_FLAG_DNS_DDR, 1000, 1);
    opts.server_failover_opts.retry_chance = 1;
    opts.server_failover_opts.retry_delay  = 0;
    return opts;
  }
};

TEST_F(ProbeDDRMockTest, ProbeUnexploredServerDoesNotSendUserQuestion)
{
  DNSPacket failure, success;
  failure.set_response().set_rcode(SERVFAIL).add_question(
    new DNSQuestion("fail.test", T_A));
  success.set_response()
    .set_aa()
    .add_question(new DNSQuestion("fail.test", T_A))
    .add_answer(new DNSARR("fail.test", 10, { 1, 2, 3, 4 }));
  auto &other = *servers_[1];
  EXPECT_CALL(server_, OnRequest(discovery, ARES_REC_TYPE_SVCB))
    .Times(2)
    .WillRepeatedly([this] { ReplySvcb(server_); });
  EXPECT_CALL(server_, OnRequest("fail.test", T_A))
    .WillOnce(SetReply(&server_, &failure));
  EXPECT_CALL(server_, OnRequest("private.test", T_A)).Times(0);
  ON_CALL(other, OnRequest(discovery, ARES_REC_TYPE_SVCB))
    .WillByDefault([&other] { ReplySvcb(other); });
  ON_CALL(other, OnRequest("fail.test", T_A))
    .WillByDefault(SetReply(&other, &success));
  QueryResult first;
  ares_query_dnsrec(channel_, "fail.test", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &first, nullptr);
  Process(5000);
  ASSERT_TRUE(first.done_);
  ASSERT_EQ(ARES_SUCCESS, first.status_);
  ASSERT_EQ(ARES_SUCCESS, ares_reinit_after_restore(channel_));
  DNSPacket reply;
  reply.set_response()
    .set_aa()
    .add_question(new DNSQuestion("private.test", T_A))
    .add_answer(new DNSARR("private.test", 10, { 1, 2, 3, 4 }));
  ON_CALL(other, OnRequest("private.test", T_A))
    .WillByDefault(SetReply(&other, &reply));
  QueryResult next, probe;
  ares_query_dnsrec(channel_, "private.test", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &next, nullptr);
  Process(5000);
  ares_query_dnsrec(channel_, "private.test", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &probe, nullptr);
  Process(5000);
  EXPECT_TRUE(next.done_ && probe.done_);
  EXPECT_EQ(ARES_SUCCESS, probe.status_);
}

#  if defined(CARES_CRYPTO_OPENSSL) && !defined(_WIN32) && !defined(__APPLE__)
#    define DDR_TEST_CA_FILE
#  endif

class EndpointDDRMockTest : public DiscoveryMockTest {
public:
  explicit EndpointDDRMockTest(int family = AF_INET, int count = 1,
                               int flags = ARES_FLAG_EDNS | ARES_FLAG_STAYOPEN |
                                           ARES_FLAG_DNS_DDR,
                               int timeout = kDDRTimeoutMs)
    : DiscoveryMockTest(count, timeout, 1, flags, 0, family), af(family)
  {
    servers_.emplace_back(new NiceMockServer(af, 0));
    sockets.Install(channel_, Dot().tcpport());
    ON_CALL(server_, OnRequest(discovery, ARES_REC_TYPE_SVCB))
      .WillByDefault([this] {
        ReplySvcb(server_, ARES_RCODE_NOERROR, "dot.test", 853, 120, false, af);
      });
    // Any answer confirms the endpoint. An error leaves the server with too few
    // samples for a latency average, which would cut its timeout to as little
    // as 250 ms for the rest of the test.
    ON_CALL(Dot(), OnRequest(discovery, ARES_REC_TYPE_SVCB))
      .WillByDefault([this] { ReplySvcb(Dot(), ARES_RCODE_REFUSED); });
    ON_CALL(Dot(), OnRequest("name.test", T_A))
      .WillByDefault(SetReply(&Dot(), &answer));
    ares_set_server_state_callback(
      channel_,
      [](const char *, ares_bool_t ok, int, void *arg) {
        if (!ok) {
          ++*static_cast<int *>(arg);
        }
      },
      &failures);
  }

  ~EndpointDDRMockTest() override
  {
    // The hooks refer to locals of the test body.
    sockets.opening = nullptr;
    sockets.writing = nullptr;
    ares_destroy(channel_);
    channel_ = nullptr;
  }

  MockServer &Dot()
  {
    return *servers_.back();
  }

  void SetUp() override
  {
    tls_ctx_ =
      TlsServerCtx::Create(af == AF_INET ? kTlsCertIPv4 : kTlsCertIPv6);
    if (!tls_ctx_ || tls_ctx_->alpn == TlsServerCtx::Unavailable) {
      GTEST_SKIP() << "Mock TLS with ALPN unavailable";
    }
    tls_ctx_->alpn = TlsServerCtx::Dot;
    Dot().SetTLSCtx(tls_ctx_);
#  ifdef DDR_TEST_CA_FILE
    // The first TLS connection loads the trust anchors. Doing so for a whole
    // system bundle can block a slow CI leg for longer than a query may take.
    bundle.reset(new TempFile(tls_ctx_->CaPEM()));
    env.reset(new EnvValue("SSL_CERT_FILE", bundle->filename()));
#  endif
  }

  void PlainFallback()
  {
    EXPECT_CALL(server_, OnRequest(discovery, ARES_REC_TYPE_SVCB));
    EXPECT_CALL(server_, OnRequest("name.test", T_A));
    EXPECT_CALL(Dot(), OnRequest("name.test", T_A)).Times(0);
    Lookup();
    EXPECT_EQ(1u, sockets.attempts);
  }

  int       af;
  int       failures = 0;
  DDRSocket sockets;

#  ifdef DDR_TEST_CA_FILE
private:
  std::unique_ptr<TempFile> bundle;
  std::unique_ptr<EnvValue> env;
#  endif
};

TEST_F(EndpointDDRMockTest, EndpointHealth)
{
  sockets.refuse = true;
  PlainFallback();
  EXPECT_EQ(0, failures);
}

TEST_F(EndpointDDRMockTest, HandshakeStall)
{
  Dot().SetTLSHandshakeMode(MockServer::kTlsHsStall);
  PlainFallback();
  EXPECT_EQ(0, failures);
}

TEST_F(EndpointDDRMockTest, ReinitDuringOpen)
{
  int resets      = 0;
  sockets.opening = [this, &resets] {
    ++resets;
    EXPECT_EQ(ARES_SUCCESS, ares_reinit_after_restore(channel_));
  };
  int writes      = 0;
  sockets.writing = [&writes] { ++writes; };
  PlainFallback();
  EXPECT_EQ(1, resets);
  EXPECT_EQ(0, writes);
}

TEST_F(EndpointDDRMockTest, ReconfigureDuringWrite)
{
  servers_.emplace_back(new NiceMockServer(AF_INET, 0));
  auto replacement = servers_.back().get();
  ON_CALL(*replacement, OnRequest(discovery, ARES_REC_TYPE_SVCB))
    .WillByDefault([replacement] { ReplySvcb(*replacement); });
  EXPECT_CALL(*replacement, OnRequest(discovery, ARES_REC_TYPE_SVCB))
    .Times(testing::AnyNumber());
  EXPECT_CALL(*replacement, OnRequest("name.test", T_A))
    .WillOnce(SetReply(replacement, &answer));
  int replaced    = 0;
  sockets.writing = [this, &replaced, replacement] {
    if (replaced++ == 0) {
      EXPECT_EQ(
        ARES_SUCCESS,
        ares_set_servers_csv(
          channel_,
          ("127.0.0.1:" + std::to_string(replacement->udpport())).c_str()));
    }
  };
  sockets.fail_write = true;
  QueryResult q;
  Start(q);

  Process(5000);
  EXPECT_GE(replaced, 1);
  EXPECT_EQ(ARES_SUCCESS, q.status_);
  EXPECT_TRUE(q.done_);
  EXPECT_EQ(0u, ares_queue_active_queries(channel_));
}

TEST_F(EndpointDDRMockTest, OffSwitchServerAlreadyDoT)
{
  ASSERT_EQ(ARES_SUCCESS,
            ares_set_servers_csv(channel_, ("dns+tls://127.0.0.1:" +
                                            std::to_string(Dot().tcpport()) +
                                            "?verify=opportunistic")
                                             .c_str()));
  EXPECT_CALL(Dot(), OnRequest(discovery, ARES_REC_TYPE_SVCB)).Times(0);
  EXPECT_CALL(Dot(), OnRequest("name.test", T_A));
  Lookup();
  EXPECT_EQ(0u, sockets.attempts);
}

TEST_F(EndpointDDRMockTest, ManualDoTCloseStillCounts)
{
  Dot().SetTLSHandshakeMode(MockServer::kTlsHsCloseDuringHandshake);
  ASSERT_EQ(
    ARES_SUCCESS,
    ares_set_servers_csv(
      channel_,
      ("dns+tls://127.0.0.1:" + std::to_string(Dot().tcpport())).c_str()));
  QueryResult q;
  Start(q);
  Process(5000);
  EXPECT_TRUE(q.done_);
  EXPECT_NE(ARES_SUCCESS, q.status_);
  EXPECT_GT(failures, 0);
}

class TierDDRMockTest : public EndpointDDRMockTest {
public:
  explicit TierDDRMockTest(int extra = 0)
    : EndpointDDRMockTest(AF_INET, 1, ARES_FLAG_DNS_DDR | extra)
  {
    EXPECT_EQ(
      ARES_SUCCESS,
      ares_set_servers_csv(
        channel_, ("dns+tls://127.0.0.1:" + std::to_string(Dot().tcpport()) +
                   ",dns://127.0.0.1:" + std::to_string(server_.udpport()) +
                   "?tcpport=" + std::to_string(server_.tcpport()))
                    .c_str()));
  }
};

TEST_F(TierDDRMockTest, NoDiscoveryBelowConfiguredDoT)
{
  Dot().SetTLSHandshakeMode(MockServer::kTlsHsCloseDuringHandshake);
  EXPECT_CALL(server_, OnRequest(testing::_, testing::_)).Times(0);
  QueryResult q;
  Start(q);
  Process(5000);
  EXPECT_TRUE(q.done_);
  EXPECT_NE(ARES_SUCCESS, q.status_);
}

class DowngradeDDRMockTest : public TierDDRMockTest {
public:
  DowngradeDDRMockTest() : TierDDRMockTest(ARES_FLAG_DNS_ALLOW_DOWNGRADE)
  {
  }
};

TEST_F(DowngradeDDRMockTest, DiscoveryAfterAllowedDowngrade)
{
  Dot().SetTLSHandshakeMode(MockServer::kTlsHsCloseDuringHandshake);
  EXPECT_CALL(server_, OnRequest(discovery, ARES_REC_TYPE_SVCB))
    .WillOnce([this] { ReplySvcb(server_); });
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  Lookup();
}

#  ifdef DDR_TEST_CA_FILE
// The endpoint's certificate is trusted here through the environment. This also
// exercises the public path when all internal symbols are hidden.
class TrustedDDRMockTest : public EndpointDDRMockTest {
public:
  using EndpointDDRMockTest::EndpointDDRMockTest;

  void Upgrade()
  {
    EXPECT_CALL(server_, OnRequest(discovery, ARES_REC_TYPE_SVCB));
    EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(0);
    EXPECT_CALL(Dot(), OnRequest(discovery, ARES_REC_TYPE_SVCB));
    EXPECT_CALL(Dot(), OnRequest("name.test", T_A));
    Lookup();
    EXPECT_TRUE(tls_ctx_->negotiated_dot);
    testing::Mock::VerifyAndClearExpectations(&server_);
    testing::Mock::VerifyAndClearExpectations(&Dot());
  }
};

class FamilyDDRMockTest : public TrustedDDRMockTest,
                          public testing::WithParamInterface<int> {
public:
  FamilyDDRMockTest() : TrustedDDRMockTest(GetParam())
  {
  }
};

TEST_P(FamilyDDRMockTest, UpgradeBasic)
{
  ON_CALL(Dot(), OnRequest(discovery, ARES_REC_TYPE_SVCB))
    .WillByDefault([this] { ReplySvcb(Dot()); });
  Upgrade();
}

INSTANTIATE_TEST_SUITE_P(Addresses, FamilyDDRMockTest,
                         testing::Values(AF_INET, AF_INET6));

TEST_F(TrustedDDRMockTest, ExternalVisibilityUnchangedAfterUpgrade)
{
  char *before = ares_get_servers_csv(channel_);
  Upgrade();
  char *after = ares_get_servers_csv(channel_);
  EXPECT_STREQ(before, after);
  ares_free_string(before);
  ares_free_string(after);
}

TEST_F(TrustedDDRMockTest, UpgradeConfirmErrorRcode)
{
  ON_CALL(Dot(), OnRequest(discovery, ARES_REC_TYPE_SVCB))
    .WillByDefault([this] { ReplySvcb(Dot(), ARES_RCODE_REFUSED); });
  Upgrade();
}

TEST_F(TrustedDDRMockTest, ConfirmBeforeUse)
{
  EXPECT_CALL(Dot(), OnRequest(discovery, ARES_REC_TYPE_SVCB)).WillOnce([this] {
    Dot().SetReplyData({});
  });
  PlainFallback();
}

TEST_F(TrustedDDRMockTest, PaddingOnUpgrade)
{
  ON_CALL(Dot(), OnRequest("name.test", T_A)).WillByDefault([this] {
    CheckEdns(Dot(), 1400, true);
    Dot().SetReply(&answer);
  });
  Upgrade();
}

TEST_F(TrustedDDRMockTest, IdleReconnect)
{
  // Not every TLS library can accept early data as a server.
  bool early = tls_ctx_->SetEarlyData(16384);
  Upgrade();
  EXPECT_EQ(0u, Dot().TLSEarlyDataQueries());
  Dot().Disconnect();
  EXPECT_CALL(Dot(), OnRequest("name.test", T_A));
  Lookup();
  EXPECT_EQ(2u, sockets.attempts);
  EXPECT_EQ(early ? 1u : 0u, Dot().TLSEarlyDataQueries());
}

TEST_F(TrustedDDRMockTest, EndpointRefusedSingleTry)
{
  Upgrade();
  Dot().Disconnect();
  sockets.refuse = true;
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  Lookup();
  EXPECT_EQ(2u, sockets.attempts);
  EXPECT_EQ(0, failures);
}

TEST_F(TrustedDDRMockTest, EndpointWriteFailsSingleTry)
{
  Upgrade();
  sockets.fail_write = true;
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  Lookup();
  EXPECT_EQ(0, failures);
}

TEST_F(TrustedDDRMockTest, HandshakeLoss)
{
  Upgrade();
  Dot().Disconnect();
  Dot().SetTLSHandshakeMode(MockServer::kTlsHsCloseDuringHandshake);
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  Lookup();
  EXPECT_EQ(2u, sockets.attempts);
}

TEST_F(TrustedDDRMockTest, SlowNameKeepsEndpoint)
{
  Upgrade();
  EXPECT_CALL(Dot(), OnRequest("silent.test", T_A)).WillOnce([this] {
    Dot().SetReplyData({});
  });
  QueryResult slow;
  ares_query_dnsrec(channel_, "silent.test", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &slow, nullptr);
  Process(8000);
  EXPECT_TRUE(slow.done_);
  EXPECT_EQ(ARES_ETIMEOUT, slow.status_);
  EXPECT_EQ(1u, slow.timeouts_);
  EXPECT_CALL(Dot(), OnRequest("name.test", T_A));
  Lookup();
}

class MultiDDRMockTest : public TrustedDDRMockTest {
public:
  MultiDDRMockTest() : TrustedDDRMockTest(AF_INET, 2)
  {
  }

  void Failover(bool silent)
  {
    Upgrade();
    DNSPacket sf;
    sf.set_response().set_rcode(SERVFAIL).add_question(
      new DNSQuestion("name.test", T_A));
    EXPECT_CALL(Dot(), OnRequest("name.test", T_A))
      .WillOnce([this, &sf, silent] {
        if (silent) {
          Dot().SetReplyData({});
        } else {
          Dot().SetReply(&sf);
        }
      });
    auto &second = *servers_[1];
    EXPECT_CALL(second, OnRequest(discovery, ARES_REC_TYPE_SVCB))
      .WillOnce([&second] { ReplySvcb(second); });
    EXPECT_CALL(second, OnRequest("name.test", T_A))
      .WillOnce(SetReply(&second, &answer));
    QueryResult q;
    Start(q);
    Process(8000);
    EXPECT_TRUE(q.done_);
    EXPECT_EQ(ARES_SUCCESS, q.status_);
    EXPECT_EQ(silent ? 1u : 0u, q.timeouts_);
    EXPECT_EQ(1, failures);
  }
};

TEST_F(MultiDDRMockTest, UpgradedServfailFailsOver)
{
  Failover(false);
}

TEST_F(MultiDDRMockTest, UpgradedTimeoutFailsOver)
{
  Failover(true);
}

TEST_F(MultiDDRMockTest, CloseTwice)
{
  Upgrade();
  EXPECT_CALL(Dot(), OnRequest("name.test", T_A))
    .Times(2)
    .WillRepeatedly([this] {
      const auto &wire = Dot().LastRequest();
      Dot().SetReplyQID(((wire[0] << 8) + wire[1] + 1) & 0xffff);
      Dot().SetReply(&answer);
      Dot().DisconnectAfterReply();
    });
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  Lookup();
  EXPECT_EQ(2u, sockets.attempts);
}

TEST_F(TrustedDDRMockTest, SharedConnectionLoss)
{
  Upgrade();
  QueryResult a, b;
  Start(a);
  Start(b);
  Dot().Disconnect();
  EXPECT_CALL(Dot(), OnRequest("name.test", T_A)).Times(2);
  Process(8000);
  EXPECT_TRUE(a.done_ && b.done_);
  EXPECT_EQ(ARES_SUCCESS, a.status_);
  EXPECT_EQ(ARES_SUCCESS, b.status_);
  EXPECT_EQ(2u, sockets.attempts);
}

class CaseDDRMockTest : public TrustedDDRMockTest {
public:
  CaseDDRMockTest()
    : TrustedDDRMockTest(
        AF_INET, 1, ARES_FLAG_DNS_DDR | ARES_FLAG_DNS0x20 | ARES_FLAG_STAYOPEN)
  {
  }
};

TEST_F(CaseDDRMockTest, FallbackCase)
{
  Upgrade();
  sockets.refuse = true;
  Dot().Disconnect();
  EXPECT_CALL(server_, OnRequest("name.test", T_A))
    .WillOnce([this] {
      EXPECT_FALSE(server_.LastRequestTCP());
      const auto        &wire    = server_.LastRequest();
      ares_dns_record_t *request = nullptr;
      ASSERT_EQ(ARES_SUCCESS,
                ares_dns_parse(wire.data(), wire.size(), 0, &request));
      const char *name = nullptr;
      ASSERT_EQ(ARES_SUCCESS,
                ares_dns_record_query_get(request, 0, &name, nullptr, nullptr));
      std::string wrong = name;
      wrong[0]          = wrong[0] == 'n' ? 'N' : 'n';
      DNSPacket mismatch;
      mismatch.set_response()
        .set_aa()
        .add_question(new DNSQuestion(wrong, T_A))
        .add_answer(new DNSARR(wrong, 120, { 1, 2, 3, 4 }));
      server_.SetReplyData(mismatch.data());
      ares_dns_record_destroy(request);
    })
    .WillOnce([this] {
      EXPECT_TRUE(server_.LastRequestTCP());
      server_.SetReply(&answer);
    });
  Lookup();
}

TEST_F(TrustedDDRMockTest, NoReplyBeforeUpgrade)
{
  EXPECT_CALL(Dot(), OnRequest(discovery, ARES_REC_TYPE_SVCB)).WillOnce([this] {
    const auto &wire = Dot().LastRequest();
    Dot().SetReplyQID(((wire[0] << 8) + wire[1] + 1) & 0xffff);
    ReplySvcb(Dot());
  });
  PlainFallback();
}

class TCPDDRMockTest : public TrustedDDRMockTest {
public:
  TCPDDRMockTest()
    : TrustedDDRMockTest(
        AF_INET, 1, ARES_FLAG_DNS_DDR | ARES_FLAG_USEVC | ARES_FLAG_STAYOPEN)
  {
  }
};

TEST_F(TCPDDRMockTest, UsevcUpgradesToDDRAndFallsBackToPlainTCP)
{
  Upgrade();
  sockets.fail_write = true;
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).WillOnce([this] {
    EXPECT_TRUE(server_.LastRequestTCP());
    server_.SetReply(&answer);
  });
  Lookup();
}
#  endif

#  ifdef CARES_THREADS
class DDREventMockTest : public MockEventThreadOptsTest {
public:
  DDREventMockTest() : DDREventMockTest(Options())
  {
  }

private:
  static ares_options Options()
  {
    ares_options opts = {};
    opts.timeout      = 5000;
    opts.tries        = 1;
    opts.flags        = ARES_FLAG_DNS_DDR;
    return opts;
  }

  explicit DDREventMockTest(ares_options opts)
    : MockEventThreadOptsTest(1, ARES_EVSYS_DEFAULT, AF_INET, false, &opts,
                              ARES_OPT_FLAGS | ARES_OPT_TIMEOUTMS |
                                ARES_OPT_TRIES)
  {
  }
};

TEST_F(DDREventMockTest, FirstWait)
{
  QueryResult q;
  ares_query_dnsrec(channel_, "name.test", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &q, nullptr);
  timeval tv;
  ASSERT_NE(nullptr, ares_timeout(channel_, nullptr, &tv));
  EXPECT_LE(tv.tv_sec * 1000 + tv.tv_usec / 1000, 2000);
  ares_cancel(channel_);
}

TEST_F(DDREventMockTest, PausedReinitWakesEventThread)
{
  DNSPacket answer;
  answer.set_response()
    .set_aa()
    .add_question(new DNSQuestion("name.test", T_A))
    .add_answer(new DNSARR("name.test", 10, { 1, 2, 3, 4 }));
  ON_CALL(server_, OnRequest("name.test", T_A))
    .WillByDefault(SetReply(&server_, &answer));
  ON_CALL(server_, OnRequest(discovery, ARES_REC_TYPE_SVCB))
    .WillByDefault([this] { ReplySvcb(server_); });
  QueryResult q;
  ares_query_dnsrec(channel_, "name.test", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &q, nullptr);
  timeval tv;
  ASSERT_NE(nullptr, ares_timeout(channel_, nullptr, &tv));
  const auto initial = tv.tv_sec * 1000000 + tv.tv_usec;
  ASSERT_EQ(ARES_SUCCESS, ares_reinit_after_restore(channel_));
  if (ares_timeout(channel_, nullptr, &tv)) {
    // The event thread may already have dispatched the lookup and replaced
    // the expired wait with its normal five-second response timeout.
    const auto next = tv.tv_sec * 1000000 + tv.tv_usec;
    EXPECT_TRUE(next == 0 || next > initial) << "Discovery wait still pending";
  }
  Process();
  EXPECT_TRUE(q.done_) << "Event thread did not release parked lookup";
  EXPECT_EQ(ARES_SUCCESS, q.status_);
}
#  endif
#endif

}  // namespace test
}  // namespace ares
