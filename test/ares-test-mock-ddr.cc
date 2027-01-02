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
/* Discovery of Designated Resolvers: what is asked, and when */
#include "ares-test-ddr.h"

using testing::DoAll;
using testing::InSequence;
using testing::InvokeWithoutArgs;

namespace ares {
namespace test {

DDRSocket::DDRSocket()
{
  memset(&funcs_, 0, sizeof(funcs_));
  funcs_.aconnect = Connect;
  funcs_.asendv   = Send;
  funcs_.aclose   = Close;
}

int DDRSocket::Connect(ares_socket_t sock, const struct sockaddr *addr,
                       ares_socklen_t len, void *arg)
{
  DDRSocket              *self = static_cast<DDRSocket *>(arg);
  struct sockaddr_storage storage;
  unsigned short         *port;

  memcpy(&storage, addr, static_cast<size_t>(len));
  port = addr->sa_family == AF_INET
           ? &reinterpret_cast<struct sockaddr_in *>(&storage)->sin_port
           : &reinterpret_cast<struct sockaddr_in6 *>(&storage)->sin6_port;
  if (*port == htons(853)) {
    self->attempts++;
    if (self->on_connect) {
      self->on_connect();
    }
    if (self->port == 0) {
#ifdef USE_WINSOCK
      WSASetLastError(WSAECONNREFUSED);
#else
      errno = ECONNREFUSED;
#endif
      return -1;
    }
    *port = htons(self->port);
    self->tls_.insert(sock);
  }
  return connect(sock, reinterpret_cast<struct sockaddr *>(&storage), len);
}

ares_ssize_t DDRSocket::Send(ares_socket_t sock, const struct iovec *vec,
                             int len, void *arg)
{
  DDRSocket *self = static_cast<DDRSocket *>(arg);
  bool       fail = self->fail_send > 0 && --self->fail_send == 0;

  if (self->tls_.count(sock) != 0) {
    if (self->on_tls_send) {
      self->on_tls_send();
    }
    /* That may have closed the connection */
    fail = fail || self->fail_tls_send || self->tls_.count(sock) == 0;
  } else {
    fail = fail || self->fail_plain_send;
  }
  if (fail) {
    LibraryTest::SetFailSend();
  }
  return LibraryTest::ares_sendv_fail(sock, vec, len, NULL);
}

int DDRSocket::Close(ares_socket_t sock, void *arg)
{
  static_cast<DDRSocket *>(arg)->tls_.erase(sock);
  return sclose(sock);
}

struct ares_options *DDRMockTest::FillOptions(struct ares_options *opts,
                                              int flags, int tries,
                                              unsigned int cache_ttl)
{
  memset(opts, 0, sizeof(*opts));
  opts->flags          = flags;
  opts->ednspsz        = 1400;
  opts->tries          = tries;
  opts->timeout        = 1000;
  opts->qcache_max_ttl = cache_ttl;
  return opts;
}

DDRMockTest::DDRMockTest(int count, int flags, int tries, int family,
                         unsigned int cache_ttl)
  : MockChannelOptsTest(
      count, family, false, false, FillOptions(&opts_, flags, tries, cache_ttl),
      ARES_OPT_FLAGS | ARES_OPT_EDNSPSZ | ARES_OPT_TRIES | ARES_OPT_TIMEOUTMS |
        ARES_OPT_QUERY_CACHE | ARES_OPT_NOROTATE)
{
  answer_.set_response()
    .set_aa()
    .add_question(new DNSQuestion("name.test", T_A))
    .add_answer(new DNSARR("name.test", 100, { 1, 2, 3, 4 }));
  nodata_.set_response().set_aa().add_question(
    new DNSQuestion(kDiscovery, ARES_REC_TYPE_SVCB));
  for (auto &server : servers_) {
    ON_CALL(*server, OnRequest("name.test", T_A))
      .WillByDefault(SetReply(server.get(), &answer_));
    ON_CALL(*server, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
      .WillByDefault(SetReply(server.get(), &nodata_));
  }
  socket_.Install(channel_);
  ares_set_server_state_callback(
    channel_,
    [](const char *, ares_bool_t success, int state_flags, void *arg) {
      ServerStates *states = static_cast<ServerStates *>(arg);
      if (success) {
        states->good++;
      } else {
        states->failed++;
      }
      states->flags = state_flags;
    },
    &states_);
}

/* The channel uses the members of this class until it is destroyed */
DDRMockTest::~DDRMockTest()
{
  if (channel_ != NULL) {
    ares_destroy(channel_);
    channel_ = NULL;
  }
}

void DDRMockTest::Start(QueryResult *result)
{
  ares_query_dnsrec(channel_, "name.test", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, result, NULL);
}

void DDRMockTest::Lookup()
{
  QueryResult result;
  Start(&result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_EQ(0, result.timeouts_);
}

void DDRMockTest::ProcessServers()
{
  for (;;) {
    std::set<ares_socket_t> server_fds = fds();
    fd_set                  readers;
    struct timeval          tv;
    int                     nfds = 0;
    FD_ZERO(&readers);
    for (ares_socket_t fd : server_fds) {
      FD_SET(fd, &readers);
      if (static_cast<int>(fd) >= nfds) {
        nfds = static_cast<int>(fd) + 1;
      }
    }
    tv.tv_sec  = 0;
    tv.tv_usec = 20000;
    if (select(nfds, &readers, NULL, NULL, &tv) <= 0) {
      break;
    }
    for (ares_socket_t fd : server_fds) {
      if (FD_ISSET(fd, &readers)) {
        ProcessFD(fd);
      }
    }
  }
}

void DDRMockTest::ProcessTogether()
{
  fd_set         readers;
  fd_set         writers;
  struct timeval tv;
  int            nfds;

  ProcessServers();
  FD_ZERO(&readers);
  FD_ZERO(&writers);
  nfds = ares_fds(channel_, &readers, &writers);
  memset(&tv, 0, sizeof(tv));
  select(nfds, &readers, &writers, NULL, &tv);
  ares_process(channel_, &readers, &writers);
}

class DDRFlagOffMockTest : public DDRMockTest {
public:
  DDRFlagOffMockTest() : DDRMockTest(1, ARES_FLAG_EDNS)
  {
  }
};

TEST_F(DDRFlagOffMockTest, NoDiscovery)
{
  EXPECT_CALL(server_, OnRequest(testing::_, ARES_REC_TYPE_SVCB)).Times(0);
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  Lookup();
}

#ifndef CARES_USE_CRYPTO
TEST_F(DDRMockTest, NoDiscoveryWithoutTLSSupport)
{
  EXPECT_CALL(server_, OnRequest(testing::_, ARES_REC_TYPE_SVCB)).Times(0);
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  Lookup();
}
#else

/* DNS over TLS at the loopback address, or an alias if the port is 0 */
struct DNSDesignationRR : public DNSRR {
  DNSDesignationRR(const std::string &name, const std::string &target, int port)
    : DNSRR(name, static_cast<ares_dns_rec_type_t>(ARES_REC_TYPE_SVCB), 100),
      target_(target), port_(port)
  {
  }

  std::vector<byte> data(const ares_dns_record_t *dnsrec) const override
  {
    std::vector<byte> data = DNSRR::data(dnsrec);
    std::vector<byte> rdata;
    std::vector<byte> target = EncodeString(target_);
    PushInt16(&rdata, port_ != 0 ? 1 : 0);
    rdata.insert(rdata.end(), target.begin(), target.end());
    if (port_ != 0) {
      const std::vector<byte> alpn  = { 3, 'd', 'o', 't' };
      const std::vector<byte> hint4 = { 127, 0, 0, 1 };
      std::vector<byte>       hint6(16, 0);
      hint6[15] = 1;
      PushParam(&rdata, ARES_SVCB_PARAM_ALPN, alpn);
      PushParam(&rdata, ARES_SVCB_PARAM_PORT,
                { static_cast<byte>(port_ >> 8), static_cast<byte>(port_) });
      PushParam(&rdata, ARES_SVCB_PARAM_IPV4HINT, hint4);
      PushParam(&rdata, ARES_SVCB_PARAM_IPV6HINT, hint6);
    }
    PushInt16(&data, static_cast<int>(rdata.size()));
    data.insert(data.end(), rdata.begin(), rdata.end());
    return data;
  }

private:
  static void PushParam(std::vector<byte> *data, int key,
                        const std::vector<byte> &value)
  {
    PushInt16(data, key);
    PushInt16(data, static_cast<int>(value.size()));
    data->insert(data->end(), value.begin(), value.end());
  }

  std::string target_;
  int         port_;
};

void SetDesignation(DNSPacket *rsp, const std::string &name,
                    const std::string &target, int port)
{
  rsp->set_response()
    .set_aa()
    .add_question(new DNSQuestion(name, ARES_REC_TYPE_SVCB))
    .add_answer(new DNSDesignationRR(name, target, port));
}

class DDRFamilyMockTest : public DDRMockTest,
                          public ::testing::WithParamInterface<int> {
public:
  DDRFamilyMockTest()
    : DDRMockTest(1, ARES_FLAG_DNS_DDR | ARES_FLAG_EDNS, 1, GetParam())
  {
  }
};

/* The server is asked once, after the query of the application was sent.  A
 * designation that doesn't work does not change how queries are sent. */
TEST_P(DDRFamilyMockTest, Candidate)
{
  InSequence seq;
  DNSPacket  designation;
  SetDesignation(&designation, kDiscovery, "dot.test", 853);

  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &designation));
  EXPECT_CALL(server_, OnRequest("name.test", T_A));

  Lookup();
  EXPECT_EQ(1, socket_.attempts);
  Lookup();
  EXPECT_EQ(1, socket_.attempts);
  EXPECT_FALSE(server_.LastRequestTCP());
}

INSTANTIATE_TEST_SUITE_P(AddressFamilies, DDRFamilyMockTest,
                         ::testing::ValuesIn(ares::test::families),
                         PrintFamily);

TEST_F(DDRMockTest, NoDesignation)
{
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB)).Times(1);
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(2);
  Lookup();
  Lookup();
  EXPECT_EQ(0, socket_.attempts);
}

/* RFC 9461 section 4.2 */
TEST_F(DDRMockTest, OtherPort)
{
  DNSPacket designation;
  SetDesignation(&designation, kDiscovery, "dot.test", 8443);
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &designation));
  Lookup();
  EXPECT_EQ(0, socket_.attempts);
}

TEST_F(DDRMockTest, ChannelEDNS)
{
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce([this] {
      const std::vector<byte> &wire    = server_.LastRequest();
      ares_dns_record_t       *request = NULL;
      ASSERT_EQ(ARES_SUCCESS,
                ares_dns_parse(wire.data(), wire.size(), 0, &request));
      const ares_dns_rr_t *opt =
        ares_dns_record_rr_get(request, ARES_SECTION_ADDITIONAL, 0);
      EXPECT_NE(nullptr, opt);
      if (opt != NULL) {
        EXPECT_EQ(1400, ares_dns_rr_get_u16(opt, ARES_RR_OPT_UDP_SIZE));
      }
      ares_dns_record_destroy(request);
      server_.SetReply(&nodata_);
    });
  Lookup();
}

/* Concurrent queries cause a single discovery.  It counts as an active query,
 * and neither query waits for it. */
TEST_F(DDRMockTest, Concurrent)
{
  struct Result {
    ares_channel_t *channel;
    size_t          done;
    size_t          last_active;
  } result = { channel_, 0, 0 };

  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(2);
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReplyData(&server_, std::vector<byte>()));
  for (size_t i = 0; i < 2; i++) {
    ares_query_dnsrec(
      channel_, "name.test", ARES_CLASS_IN, ARES_REC_TYPE_A,
      [](void *arg, ares_status_t status, size_t, const ares_dns_record_t *) {
        Result *res = static_cast<Result *>(arg);
        EXPECT_EQ(ARES_SUCCESS, status);
        res->done++;
        res->last_active = ares_queue_active_queries(res->channel);
      },
      &result, NULL);
  }
  EXPECT_EQ(3, ares_queue_active_queries(channel_));
  if (ares_threadsafety()) {
    EXPECT_EQ(ARES_ETIMEOUT, ares_queue_wait_empty(channel_, 1));
  }
  Process();
  EXPECT_EQ(2, result.done);
  /* Only the discovery was left when the last one was answered */
  EXPECT_EQ(1, result.last_active);
  EXPECT_EQ(0, socket_.attempts);
}

/* RFC 9460 section 2.4.2 */
TEST_F(DDRMockTest, Alias)
{
  InSequence seq;
  DNSPacket  alias;
  DNSPacket  designation;
  SetDesignation(&alias, kDiscovery, "alias.test", 0);
  SetDesignation(&designation, "alias.test", "dot.test", 853);

  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &alias));
  EXPECT_CALL(server_, OnRequest("alias.test", ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &designation));
  Lookup();
  EXPECT_EQ(1, socket_.attempts);
}

TEST_F(DDRMockTest, AliasLimit)
{
  DNSPacket alias;
  DNSPacket loop;
  SetDesignation(&alias, kDiscovery, "loop.test", 0);
  SetDesignation(&loop, "loop.test", "loop.test", 0);

  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &alias));
  EXPECT_CALL(server_, OnRequest("loop.test", ARES_REC_TYPE_SVCB))
    .Times(4)
    .WillRepeatedly(SetReply(&server_, &loop));
  Lookup();
  EXPECT_EQ(0, socket_.attempts);
}

TEST_F(DDRMockTest, CancelThenDiscoverAgain)
{
  QueryResult result;
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(2);
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB)).Times(2);
  Start(&result);
  EXPECT_EQ(2, ares_queue_active_queries(channel_));
  ares_cancel(channel_);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ECANCELLED, result.status_);
  EXPECT_EQ(0, ares_queue_active_queries(channel_));
  Lookup();
}

/* The same, before the question has been sent */
TEST_F(DDRMockTest, CancelBeforeDiscovery)
{
  QueryResult result;
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(2);
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  ares_set_query_enqueue_cb(
    channel_,
    [](void *arg) { ares_cancel(static_cast<ares_channel_t *>(arg)); },
    channel_);
  Start(&result);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ECANCELLED, result.status_);
  EXPECT_EQ(0, ares_queue_active_queries(channel_));
  ares_set_query_enqueue_cb(channel_, NULL, NULL);
  Lookup();
}

TEST_F(DDRMockTest, DestroyWhileDiscovering)
{
  QueryResult result;
  Start(&result);
  EXPECT_EQ(2, ares_queue_active_queries(channel_));
  ares_destroy(channel_);
  channel_ = NULL;
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_EDESTRUCTION, result.status_);
}

/* The answer to a discovery from before a reset says nothing about the network
 * the channel is on now, even if it arrives last. */
TEST_F(DDRMockTest, ReinitWhileDiscovering)
{
  DNSPacket      designation;
  QueryResult    result;
  unsigned short old_qid = 0;
  SetDesignation(&designation, kDiscovery, "dot.test", 853);

  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(2);
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(DoAll(InvokeWithoutArgs([&]() {
                      const std::vector<byte> &wire = server_.LastRequest();
                      old_qid =
                        static_cast<unsigned short>((wire[0] << 8) | wire[1]);
                    }),
                    SetReplyData(&server_, std::vector<byte>())))
    .WillOnce(DoAll(InvokeWithoutArgs([&]() {
                      const std::vector<byte> &wire = server_.LastRequest();
                      server_.SendUnsolicited(
                        &nodata_,
                        static_cast<unsigned short>((wire[0] << 8) | wire[1]));
                      server_.SendUnsolicited(&designation, old_qid);
                    }),
                    SetReplyData(&server_, std::vector<byte>())));

  Start(&result);
  EXPECT_EQ(ARES_SUCCESS, ares_reinit(channel_));
  EXPECT_EQ(2, ares_queue_active_queries(channel_));
  Lookup();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_EQ(0, socket_.attempts);
}

TEST_F(DDRMockTest, RestoreDiscoversAgain)
{
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(2);
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB)).Times(2);
  Lookup();
  EXPECT_EQ(ARES_SUCCESS, ares_reinit_after_restore(channel_));
  Lookup();
}

TEST_F(DDRMockTest, SameServersKeepState)
{
  struct ares_addr_port_node *servers = NULL;
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(2);
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB)).Times(1);
  Lookup();
  EXPECT_EQ(ARES_SUCCESS, ares_get_servers_ports(channel_, &servers));
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_ports(channel_, servers));
  ares_free_data(servers);
  Lookup();
}

/* A configured DNS over TLS server needs no discovery, and a server that no
 * query is sent to is left alone. */
TEST_F(DDRMockTest, ConfiguredDoT)
{
  tls_ctx_ = TlsServerCtx::Create(kTlsCertIPv4);
  if (!tls_ctx_) {
    GTEST_SKIP() << "Mock TLS server unavailable";
  }
  NiceMockServer dot(AF_INET, 0);
  dot.SetTLSCtx(tls_ctx_);
  ASSERT_EQ(
    ARES_SUCCESS,
    ares_set_servers_csv(
      channel_,
      ("dns+tls://127.0.0.1:" + std::to_string(dot.tcpport()) +
       "?verify=opportunistic,127.0.0.1:" + std::to_string(server_.udpport()))
        .c_str()));
  QueryResult result;
  EXPECT_CALL(server_, OnRequest(testing::_, testing::_)).Times(0);
  Start(&result);
  EXPECT_EQ(1, ares_queue_active_queries(channel_));
  ares_cancel(channel_);
}

class DDRCacheMockTest : public DDRMockTest {
public:
  DDRCacheMockTest() : DDRMockTest(1, ARES_FLAG_DNS_DDR, 1, AF_INET, 600)
  {
  }
};

/* The answer depends on the server, so it is kept out of the cache that all
 * servers share */
TEST_F(DDRCacheMockTest, AnswerNotCached)
{
  DNSPacket   designation;
  QueryResult result;
  SetDesignation(&designation, kDiscovery, "dot.test", 853);
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(1);
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .Times(2)
    .WillRepeatedly(SetReply(&server_, &designation));
  Lookup();
  Lookup();
  ares_query_dnsrec(channel_, kDiscovery, ARES_CLASS_IN, ARES_REC_TYPE_SVCB,
                    QueryCallback, &result, NULL);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
}

class DDRTwoServersMockTest : public DDRMockTest {
public:
  explicit DDRTwoServersMockTest(int flags = ARES_FLAG_DNS_DDR, int tries = 4)
    : DDRMockTest(2, flags, tries)
  {
    truncated_.set_response().set_aa().set_tc().add_question(
      new DNSQuestion(kDiscovery, ARES_REC_TYPE_SVCB));
  }

  /* Discovery failed, which must not have had an effect on the order of the
   * servers or have been reported.  Only the queries were. */
  void CheckOrder()
  {
    EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(2);
    EXPECT_CALL(*servers_[1], OnRequest(testing::_, testing::_)).Times(0);
    Lookup();
    EXPECT_EQ(0, socket_.attempts);
    Lookup();
    EXPECT_EQ(2, states_.good);
    EXPECT_EQ(0, states_.failed);
  }

protected:
  DNSPacket truncated_;
};

/* If there is no answer, the same server is asked again.  An error response is
 * an answer. */
TEST_F(DDRTwoServersMockTest, FailureKeepsOrder)
{
  DNSPacket servfail;
  servfail.set_response().set_rcode(SERVFAIL).add_question(
    new DNSQuestion(kDiscovery, ARES_REC_TYPE_SVCB));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReplyData(&server_, std::vector<byte>()))
    .WillOnce(SetReply(&server_, &servfail));
  CheckOrder();
}

/* Discovery starts over if there is no answer for the target of an alias */
TEST_F(DDRTwoServersMockTest, AliasUnanswered)
{
  InSequence seq;
  DNSPacket  alias;
  DNSPacket  designation;
  SetDesignation(&alias, kDiscovery, "alias.test", 0);
  SetDesignation(&designation, "alias.test", "dot.test", 853);

  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &alias));
  EXPECT_CALL(server_, OnRequest("alias.test", ARES_REC_TYPE_SVCB))
    .WillOnce(SetReplyData(&server_, std::vector<byte>()));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &alias));
  EXPECT_CALL(server_, OnRequest("alias.test", ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &designation));
  Lookup();
  EXPECT_EQ(1, socket_.attempts);
}

TEST_F(DDRTwoServersMockTest, TCPOpenFailureKeepsOrder)
{
  ares_set_socket_callback(
    channel_,
    [](ares_socket_t, int type, void *) -> int {
      return type == SOCK_STREAM ? -1 : 0;
    },
    NULL);
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .Times(3)
    .WillRepeatedly(SetReply(&server_, &truncated_));
  CheckOrder();
}

TEST_F(DDRTwoServersMockTest, TCPDisconnectKeepsOrder)
{
  /* Three tries at most, each over UDP and then TCP */
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .Times(6)
    .WillRepeatedly([this] {
      if (server_.LastRequestTCP()) {
        server_.Disconnect();
        server_.SetReplyData(std::vector<byte>());
      } else {
        server_.SetReply(&truncated_);
      }
    });
  CheckOrder();
}

TEST_F(DDRTwoServersMockTest, TruncatedReply)
{
  DNSPacket designation;
  SetDesignation(&designation, kDiscovery, "dot.test", 853);
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &truncated_))
    .WillOnce(SetReply(&server_, &designation));
  EXPECT_CALL(*servers_[1], OnRequest(testing::_, testing::_)).Times(0);
  Lookup();
  EXPECT_TRUE(server_.LastRequestTCP());
  EXPECT_EQ(1, socket_.attempts);
}

/* Each server is asked itself, when a query is first sent to it */
TEST_F(DDRTwoServersMockTest, Failover)
{
  DNSPacket servfail;
  servfail.set_response().set_rcode(SERVFAIL).add_question(
    new DNSQuestion("name.test", T_A));
  EXPECT_CALL(server_, OnRequest("name.test", T_A))
    .WillOnce(SetReply(&server_, &servfail));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  EXPECT_CALL(*servers_[1], OnRequest("name.test", T_A));
  EXPECT_CALL(*servers_[1], OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  Lookup();
}

/* Running out of memory does not keep the server from being asked later */
TEST_F(DDRMockTest, DiscoverAgainAfterOutOfMemory)
{
  DNSPacket designation;
  SetDesignation(&designation, kDiscovery, "dot.test", 853);
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(testing::AnyNumber());
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillRepeatedly(SetReply(&server_, &designation));
  for (int i = 1; i <= 64; i++) {
    QueryResult result;
    const int   attempts = socket_.attempts;
    ASSERT_EQ(ARES_SUCCESS, ares_reinit_after_restore(channel_));
    SetAllocFail(i);
    Start(&result);
    Process();
    ClearFails();
    EXPECT_TRUE(result.done_);
    Lookup();
    EXPECT_LT(attempts, socket_.attempts);
  }
}

/* The discovery of a removed server ends, the query moves on */
TEST_F(DDRTwoServersMockTest, RemoveServerWhileDiscovering)
{
  QueryResult result;
  EXPECT_CALL(*servers_[1], OnRequest("name.test", T_A));
  EXPECT_CALL(*servers_[1], OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  Start(&result);
  EXPECT_EQ(2, ares_queue_active_queries(channel_));
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_servers_ports_csv(
              channel_,
              ("127.0.0.1:" + std::to_string(servers_[1]->udpport())).c_str()));
  EXPECT_EQ(2, ares_queue_active_queries(channel_));
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
}

/* When out of memory, the query of a discovery can be left behind instead of
 * being sent again, here over TCP, and only end when its server is gone.  By
 * then the other query is done, and so is the discovery of the other server. */
TEST_F(DDRTwoServersMockTest, RemoveServerOutOfMemory)
{
  char *servers = ares_get_servers_csv(channel_);
  ASSERT_NE(nullptr, servers);
  const std::string both   = servers;
  const std::string second = both.substr(both.find(',') + 1);
  ares_free_string(servers);
  ASSERT_EQ(ARES_SUCCESS, ares_set_servers_ports_csv(channel_, second.c_str()));
  Lookup();
  int fail = 0;
  // An answer that can't be read for lack of memory is asked for again.
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(testing::AtLeast(40));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillRepeatedly(
      DoAll(SetReply(&server_, &truncated_), InvokeWithoutArgs([&] {
              if (server_.LastRequestTCP()) {
                ClearFails();
              } else {
                SetAllocFail(fail);
              }
            })));
  for (fail = 1; fail <= 40; fail++) {
    QueryResult result;
    ASSERT_EQ(ARES_SUCCESS, ares_set_servers_ports_csv(channel_, both.c_str()));
    Start(&result);
    EXPECT_EQ(2, ares_queue_active_queries(channel_));
    Process();
    ClearFails();
    EXPECT_TRUE(result.done_);
    ASSERT_EQ(ARES_SUCCESS,
              ares_set_servers_ports_csv(channel_, second.c_str()));
    ares_cancel(channel_);
    EXPECT_EQ(0, ares_queue_active_queries(channel_));
  }
}

/* A query and the discovery share a connection, which fails when something is
 * sent.  That is held against the server no matter which of the two was sent,
 * so the query moves on to the other server. */
class DDRSendFailureMockTest : public DDRTwoServersMockTest {
public:
  DDRSendFailureMockTest() : DDRTwoServersMockTest(ARES_FLAG_DNS_DDR, 1)
  {
    EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(1);
    EXPECT_CALL(*servers_[1], OnRequest("name.test", T_A)).Times(1);
    EXPECT_CALL(*servers_[1], OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
      .Times(1);
  }
};

TEST_F(DDRSendFailureMockTest, SendDiscovery)
{
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB)).Times(0);
  socket_.fail_send = 2;
  Lookup();
  EXPECT_EQ(1, states_.failed);
  EXPECT_EQ(1, states_.good);
}

TEST_F(DDRSendFailureMockTest, SendQueryWhileDiscovering)
{
  struct Second {
    DDRSendFailureMockTest *test;
    DDRSocket              *socket;
    QueryResult             result;
  } second = { this, &socket_, {} };

  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReplyData(&server_, std::vector<byte>()));
  ares_query_dnsrec(
    channel_, "name.test", ARES_CLASS_IN, ARES_REC_TYPE_A,
    [](void *arg, ares_status_t status, size_t, const ares_dns_record_t *) {
      Second *next = static_cast<Second *>(arg);
      EXPECT_EQ(ARES_SUCCESS, status);
      next->socket->fail_send = 1;
      next->test->Start(&next->result);
    },
    &second, NULL);
  Process();
  EXPECT_TRUE(second.result.done_);
  EXPECT_EQ(ARES_SUCCESS, second.result.status_);
  EXPECT_EQ(1, states_.failed);
  EXPECT_EQ(2, states_.good);
}

class DDRTCPMockTest : public DDRMockTest {
public:
  DDRTCPMockTest() : DDRMockTest(1, ARES_FLAG_DNS_DDR | ARES_FLAG_USEVC, 2)
  {
  }
};

/* The question about the target of an alias is sent after the callbacks for the
 * answers that arrived together, and one of those may cancel it */
TEST_F(DDRTCPMockTest, CancelBeforeAlias)
{
  DNSPacket   alias;
  QueryResult result;
  SetDesignation(&alias, kDiscovery, "alias.test", 0);
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(3);
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &alias))
    .WillOnce(SetReply(&server_, &nodata_));
  EXPECT_CALL(server_, OnRequest("alias.test", testing::_)).Times(0);
  Start(&result);
  ares_query_dnsrec(
    channel_, "name.test", ARES_CLASS_IN, ARES_REC_TYPE_A,
    [](void *arg, ares_status_t status, size_t, const ares_dns_record_t *) {
      EXPECT_EQ(ARES_SUCCESS, status);
      ares_cancel(static_cast<ares_channel_t *>(arg));
    },
    channel_, NULL);
  /* With TCP Fast Open the first answer can arrive before the others */
  for (int i = 0; i < 20 && ares_queue_active_queries(channel_) != 0; i++) {
    ProcessTogether();
  }
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_EQ(0, ares_queue_active_queries(channel_));
  Lookup();
}

/* A question that could not be written is asked again right away, no other
 * query has to be sent for that */
TEST_F(DDRTCPMockTest, PendingWriteFailure)
{
  bool        pending = false;
  QueryResult result;
  DNSPacket   alias;
  SetDesignation(&alias, kDiscovery, "alias.test", 0);
  ares_set_pending_write_cb(
    channel_, [](void *arg) { *static_cast<bool *>(arg) = true; }, &pending);
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &alias))
    .WillOnce(SetReply(&server_, &nodata_));
  EXPECT_CALL(server_, OnRequest("alias.test", testing::_)).Times(0);

  Start(&result);
  for (int i = 0; i < 20 && !pending; i++) {
    ProcessTogether();
  }
  EXPECT_TRUE(result.done_);
  EXPECT_TRUE(pending);
  EXPECT_EQ(1, ares_queue_active_queries(channel_));
  socket_.fail_send = 1;
  ares_process_pending_write(channel_);
  EXPECT_EQ(1, ares_queue_active_queries(channel_));
  Process();
  ares_set_pending_write_cb(channel_, NULL, NULL);
}

/* The same if the connection is lost and only its events are handled, as an
 * application may leave the timeouts for later */
TEST_F(DDRTCPMockTest, ReadFailure)
{
  bool        lost = false;
  QueryResult result;
  auto        process_events = [this]() {
    ares_socket_t socks[ARES_GETSOCK_MAXNUM] = {};
    int           bits = ares_getsock(channel_, socks, ARES_GETSOCK_MAXNUM);
    for (int i = 0; i < ARES_GETSOCK_MAXNUM; i++) {
      ares_fd_events_t event = { socks[i], ARES_FD_EVENT_NONE };
      if (ARES_GETSOCK_READABLE(bits, i)) {
        event.events |= ARES_FD_EVENT_READ;
      }
      if (ARES_GETSOCK_WRITABLE(bits, i)) {
        event.events |= ARES_FD_EVENT_WRITE;
      }
      if (event.events != ARES_FD_EVENT_NONE) {
        EXPECT_EQ(
          ARES_SUCCESS,
          ares_process_fds(channel_, &event, 1, ARES_PROCESS_FLAG_SKIP_NON_FD));
      }
    }
  };
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(InvokeWithoutArgs([&]() {
      server_.Disconnect();
      lost = true;
    }))
    .WillOnce(SetReply(&server_, &nodata_));

  Start(&result);
  for (int i = 0; i < 20 && !lost; i++) {
    ProcessServers();
    process_events();
  }
  /* The answer and the end of the connection can be two events */
  process_events();
  EXPECT_TRUE(lost);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(1, ares_queue_active_queries(channel_));
  Process();
}

class DDRNoCheckRespMockTest : public DDRTwoServersMockTest {
public:
  DDRNoCheckRespMockTest()
    : DDRTwoServersMockTest(ARES_FLAG_DNS_DDR | ARES_FLAG_NOCHECKRESP |
                            ARES_FLAG_IGNTC)
  {
  }
};

TEST_F(DDRNoCheckRespMockTest, ErrorResponse)
{
  DNSPacket refused;
  SetDesignation(&refused, kDiscovery, "dot.test", 853);
  refused.set_rcode(REFUSED);
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &refused));
  CheckOrder();
}

TEST_F(DDRNoCheckRespMockTest, TruncatedResponse)
{
  DNSPacket truncated;
  SetDesignation(&truncated, kDiscovery, "dot.test", 853);
  truncated.set_tc();
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReply(&server_, &truncated));
  CheckOrder();
}

#endif /* CARES_USE_CRYPTO */

}  // namespace test
}  // namespace ares
