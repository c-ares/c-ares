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
/* Discovery of Designated Resolvers: use of the DNS over TLS service */
#include "ares-test-ddr.h"

using testing::AtLeast;
using testing::AtMost;
using testing::DoAll;
using testing::InSequence;
using testing::InvokeWithoutArgs;

namespace ares {
namespace test {

#ifdef CARES_USE_CRYPTO

/* The first server, or the only one, has a DNS over TLS service with a
 * certificate that is trusted */
class DDRUpgradeMockTest : public DDRMockTest {
public:
  explicit DDRUpgradeMockTest(int flags = ARES_FLAG_STAYOPEN, int count = 1,
                              int tries = 1, int family = AF_INET)
    : DDRMockTest(count, ARES_FLAG_DNS_DDR | ARES_FLAG_EDNS | flags, tries,
                  family),
      family_(family)
  {
    SetDesignation(&designation_, kDiscovery, "dot.test", 853);
    ON_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
      .WillByDefault(SetReply(&server_, &designation_));
    AddDot();
  }

  void SetUp() override
  {
    tls_ctx_ =
      TlsServerCtx::Create(family_ == AF_INET ? kTlsCertIPv4 : kTlsCertIPv6);
    if (!tls_ctx_ || tls_ctx_->alpn == TlsServerCtx::Unavailable) {
      GTEST_SKIP() << "Mock TLS server with ALPN unavailable";
    }
    tls_ctx_->alpn = TlsServerCtx::Dot;
    Trust(*tls_ctx_);
    UseDot();
  }

  MockServer &Dot()
  {
    return *servers_.back();
  }

  /* The next connection is made to a server of its own, which keeps it apart
   * from the ones before */
  void MoveDot()
  {
    AddDot();
    UseDot();
  }

  /* The certificates of the system are left out, loading them can take longer
   * than a query may */
  void Trust(const TlsServerCtx &ctx)
  {
    const std::string pem = ctx.CaPEM();
    EXPECT_EQ(ARES_SUCCESS,
              ares_set_tls_cadata(
                channel_, reinterpret_cast<const unsigned char *>(pem.data()),
                pem.size(), ARES_TLS_CADATA_EXCLUSIVE));
  }

  /* The next query is sent in plain text */
  void LookupPlain(int count = 1)
  {
    EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(count);
    EXPECT_CALL(Dot(), OnRequest("name.test", T_A)).Times(0);
    for (int i = 0; i < count; i++) {
      Lookup();
    }
    Verify();
  }

  void LookupTLS(int count = 1)
  {
    EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(0);
    EXPECT_CALL(Dot(), OnRequest("name.test", T_A)).Times(count);
    for (int i = 0; i < count; i++) {
      Lookup();
    }
    Verify();
  }

  /* The first query is sent in plain text and causes the discovery, which is
   * followed by the confirmation */
  void Upgrade()
  {
    EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
    EXPECT_CALL(Dot(), OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
    LookupPlain();
  }

  /* The timeout depends on how long the answers took.  This makes it a second
   * or more, enough for another handshake while a query is waiting. */
  void UpgradeSlowly()
  {
    ON_CALL(server_, OnRequest("name.test", T_A))
      .WillByDefault(DoAll(InvokeWithoutArgs([]() { ares_sleep_time(600); }),
                           SetReply(&server_, &answer_)));
    Upgrade();
    ON_CALL(server_, OnRequest("name.test", T_A))
      .WillByDefault(SetReply(&server_, &answer_));
  }

  /* The service is discovered, but it can't be used */
  void NoUpgrade()
  {
    EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
    LookupPlain(3);
    EXPECT_EQ(1, socket_.attempts);
    EXPECT_EQ(0, states_.failed);
  }

  /* Handle what there is to do next */
  void Step()
  {
    fd_set         readers;
    fd_set         writers;
    struct timeval max = { 1, 0 };
    struct timeval tv;
    FD_ZERO(&readers);
    FD_ZERO(&writers);
    int                     nfds   = ares_fds(channel_, &readers, &writers);
    std::set<ares_socket_t> extras = fds();
    for (ares_socket_t fd : extras) {
      FD_SET(fd, &readers);
      if (fd >= static_cast<ares_socket_t>(nfds)) {
        nfds = static_cast<int>(fd) + 1;
      }
    }
    ASSERT_LE(0, select(nfds, &readers, &writers, nullptr,
                        ares_timeout(channel_, &max, &tv)));
    ares_process(channel_, &readers, &writers);
    for (ares_socket_t fd : extras) {
      if (FD_ISSET(fd, &readers)) {
        ProcessFD(fd);
      }
    }
  }

  /* Gives up at some point, as a step waits for up to a second */
  void StepUntil(const std::function<bool()> &done)
  {
    for (int i = 0; i < 100 && !done(); i++) {
      Step();
    }
    EXPECT_TRUE(done());
  }

  /* The server closes the connection while no query is using it */
  void DisconnectIdle()
  {
    Dot().Disconnect();
    Step();
  }

  void Verify()
  {
    testing::Mock::VerifyAndClearExpectations(&server_);
    testing::Mock::VerifyAndClearExpectations(&Dot());
  }

protected:
  int       family_;
  DNSPacket designation_;

private:
  void AddDot()
  {
    servers_.emplace_back(new NiceMockServer(family_, 0));
    ON_CALL(Dot(), OnRequest("name.test", T_A))
      .WillByDefault(SetReply(&Dot(), &answer_));
    ON_CALL(Dot(), OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
      .WillByDefault(SetReply(&Dot(), &nodata_));
  }

  void UseDot()
  {
    Dot().SetTLSCtx(tls_ctx_);
    socket_.port = Dot().tcpport();
  }
};

class DDRUpgradeFamilyMockTest : public DDRUpgradeMockTest,
                                 public ::testing::WithParamInterface<int> {
public:
  DDRUpgradeFamilyMockTest()
    : DDRUpgradeMockTest(ARES_FLAG_STAYOPEN, 1, 1, GetParam())
  {
  }
};

/* The service is asked itself before it is used.  That does not change which
 * servers are reported to be configured. */
TEST_P(DDRUpgradeFamilyMockTest, Upgrade)
{
  InSequence seq;
  char      *before = ares_get_servers_csv(channel_);
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  EXPECT_CALL(Dot(), OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  EXPECT_CALL(Dot(), OnRequest("name.test", T_A)).Times(2);
  Lookup();
  Lookup();
  Lookup();
  EXPECT_EQ(1, socket_.attempts);
  EXPECT_TRUE(tls_ctx_->negotiated_dot);
  EXPECT_EQ(3, states_.good);
  EXPECT_EQ(0, states_.failed);
  char *after = ares_get_servers_csv(channel_);
  EXPECT_STREQ(before, after);
  ares_free_string(before);
  ares_free_string(after);
}

INSTANTIATE_TEST_SUITE_P(AddressFamilies, DDRUpgradeFamilyMockTest,
                         ::testing::ValuesIn(ares::test::families),
                         PrintFamily);

/* The server state callback tells the transport that was used */
TEST_F(DDRUpgradeMockTest, StateCallback)
{
  Upgrade();
  EXPECT_EQ(ARES_SERV_STATE_UDP, states_.flags);
  LookupTLS();
  EXPECT_EQ(ARES_SERV_STATE_TCP, states_.flags);
}

/* What counts is that the service answers, not what.  It is only asked once. */
TEST_F(DDRUpgradeMockTest, AnyAnswerConfirms)
{
  DNSPacket error;
  error.set_response().add_question(
    new DNSQuestion(kDiscovery, ARES_REC_TYPE_SVCB));
  ON_CALL(Dot(), OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&Dot(), &error));
  for (int rcode : { REFUSED, FORMERR }) {
    error.set_rcode(rcode);
    Upgrade();
    LookupTLS();
    EXPECT_EQ(ARES_SUCCESS, ares_reinit(channel_));
  }
  EXPECT_EQ(0, states_.failed);
}

TEST_F(DDRUpgradeMockTest, PlainWhileConfirming)
{
  QueryResult result;
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(2);
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  EXPECT_CALL(Dot(), OnRequest("name.test", T_A)).Times(0);
  EXPECT_CALL(Dot(), OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(DoAll(InvokeWithoutArgs([&]() { Start(&result); }),
                    SetReply(&Dot(), &nodata_)));
  Lookup();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  Verify();
  LookupTLS();
}

TEST_F(DDRUpgradeMockTest, Refused)
{
  socket_.port = 0;
  NoUpgrade();
}

TEST_F(DDRUpgradeMockTest, WrongCertificate)
{
  std::shared_ptr<TlsServerCtx> wrong = TlsServerCtx::Create(kTlsCertIPv4Wrong);
  ASSERT_TRUE(wrong != nullptr);
  wrong->alpn = TlsServerCtx::Dot;
  Dot().SetTLSCtx(wrong);
  Trust(*wrong);
  EXPECT_CALL(Dot(), OnRequest(testing::_, testing::_)).Times(0);
  NoUpgrade();
}

TEST_F(DDRUpgradeMockTest, HandshakeStall)
{
  Dot().SetTLSHandshakeMode(MockServer::kTlsHsStall);
  NoUpgrade();
}

TEST_F(DDRUpgradeMockTest, ConfirmationUnanswered)
{
  EXPECT_CALL(Dot(), OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(SetReplyData(&Dot(), std::vector<byte>()));
  NoUpgrade();
}

TEST_F(DDRUpgradeMockTest, ConfirmationLost)
{
  EXPECT_CALL(Dot(), OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(InvokeWithoutArgs([this]() { Dot().Disconnect(); }));
  NoUpgrade();
}

/* An idle connection that is closed says nothing about the service */
TEST_F(DDRUpgradeMockTest, IdleReconnect)
{
  Upgrade();
  LookupTLS();
  DisconnectIdle();
  LookupTLS(2);
  EXPECT_EQ(2, socket_.attempts);
  EXPECT_EQ(0, states_.failed);
}

/* The same, but the next query is sent before that is noticed */
TEST_F(DDRUpgradeMockTest, IdleReconnectUnnoticed)
{
  Upgrade();
  LookupTLS();
  Dot().Disconnect();
  LookupTLS(2);
  EXPECT_EQ(2, socket_.attempts);
  EXPECT_EQ(0, states_.failed);
}

TEST_F(DDRUpgradeMockTest, WriteReconnect)
{
  Upgrade();
  socket_.fail_send = 1;
  LookupTLS(2);
  EXPECT_EQ(2, socket_.attempts);
  EXPECT_EQ(0, states_.failed);
}

/* All queries on the connection are sent again */
TEST_F(DDRUpgradeMockTest, InFlightReconnect)
{
  QueryResult result;
  Upgrade();
  EXPECT_CALL(Dot(), OnRequest("name.test", T_A))
    .Times(3)
    .WillOnce(InvokeWithoutArgs([this]() { Dot().Disconnect(); }))
    .WillRepeatedly(SetReply(&Dot(), &answer_));
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(0);
  Start(&result);
  Lookup();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  Verify();
  LookupTLS();
  EXPECT_EQ(2, socket_.attempts);
  EXPECT_EQ(0, states_.failed);
}

/* When the service is lost, the query that finds out goes on in plain text */
TEST_F(DDRUpgradeMockTest, LostRefused)
{
  Upgrade();
  DisconnectIdle();
  socket_.port = 0;
  LookupPlain(3);
  EXPECT_EQ(2, socket_.attempts);
  EXPECT_EQ(0, states_.failed);
}

/* The query is on its second connection when it finds out */
TEST_F(DDRUpgradeMockTest, LostReconnectRefused)
{
  Upgrade();
  Dot().Disconnect();
  socket_.port = 0;
  LookupPlain(3);
  EXPECT_EQ(2, socket_.attempts);
  EXPECT_EQ(0, states_.failed);
}

/* That it is refused may not be known at once, and is tried again if the
 * connection fails before the handshake times out */
TEST_F(DDRUpgradeMockTest, LostNotListening)
{
  ares_socket_t      sock = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in addr;
  ares_socklen_t     len = sizeof(addr);
  memset(&addr, 0, sizeof(addr));
  addr.sin_family      = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  ASSERT_EQ(0, bind(sock, reinterpret_cast<struct sockaddr *>(&addr), len));
  ASSERT_EQ(
    0, getsockname(sock, reinterpret_cast<struct sockaddr *>(&addr), &len));
  Upgrade();
  DisconnectIdle();
  socket_.port = ntohs(addr.sin_port);
  QueryResult result;
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  Start(&result);
  Process();
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  Verify();
  LookupPlain(2);
  EXPECT_LE(2, socket_.attempts);
  EXPECT_GE(3, socket_.attempts);
  EXPECT_EQ(0, states_.failed);
  sclose(sock);
}

TEST_F(DDRUpgradeMockTest, LostWrite)
{
  Upgrade();
  socket_.fail_tls_send = true;
  LookupPlain(3);
  EXPECT_EQ(2, socket_.attempts);
  EXPECT_EQ(0, states_.failed);
}

/* The server closes the connection each time it is asked */
TEST_F(DDRUpgradeMockTest, LostInFlight)
{
  Upgrade();
  EXPECT_CALL(Dot(), OnRequest("name.test", T_A))
    .Times(2)
    .WillRepeatedly(InvokeWithoutArgs([this]() { Dot().Disconnect(); }));
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  Lookup();
  Verify();
  LookupPlain(2);
  EXPECT_EQ(2, socket_.attempts);
  EXPECT_EQ(0, states_.failed);
}

/* All queries that wait for the handshake go on at the first timeout */
TEST_F(DDRUpgradeMockTest, LostStall)
{
  QueryResult results[3];
  Upgrade();
  DisconnectIdle();
  Dot().SetTLSHandshakeMode(MockServer::kTlsHsStall);
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(3);
  for (QueryResult &result : results) {
    Start(&result);
  }
  Process();
  for (const QueryResult &result : results) {
    EXPECT_TRUE(result.done_);
    EXPECT_EQ(ARES_SUCCESS, result.status_);
  }
  Verify();
  LookupPlain();
  EXPECT_EQ(2, socket_.attempts);
  EXPECT_EQ(0, states_.failed);
}

TEST_F(DDRUpgradeMockTest, LostReconnectStall)
{
  QueryResult result;
  Upgrade();
  Dot().Disconnect();
  Dot().SetTLSHandshakeMode(MockServer::kTlsHsStall);
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  Start(&result);
  Process();
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  Verify();
  LookupPlain();
  EXPECT_EQ(2, socket_.attempts);
  EXPECT_EQ(0, states_.failed);
}

/* Callbacks that run because the handshake timed out don't run until the
 * connection has been dealt with */
TEST_F(DDRUpgradeMockTest, LostStallDeferred)
{
  struct Lost {
    const DDRSocket *socket;
    int              done;
  } lost = { &socket_, 0 };

  Upgrade();
  DisconnectIdle();
  Dot().SetTLSHandshakeMode(MockServer::kTlsHsStall);
  socket_.fail_plain_send = true;
  for (int i = 0; i < 2; i++) {
    ares_query_dnsrec(
      channel_, "name.test", ARES_CLASS_IN, ARES_REC_TYPE_A,
      [](void *arg, ares_status_t status, size_t, const ares_dns_record_t *) {
        Lost *l = static_cast<Lost *>(arg);
        l->done++;
        EXPECT_NE(ARES_SUCCESS, status);
        EXPECT_FALSE(l->socket->TLSOpen());
      },
      &lost, NULL);
  }
  EXPECT_TRUE(socket_.TLSOpen());
  Process();
  EXPECT_EQ(2, lost.done);
}

/* The application handles events while it is told about one of the queries of a
 * server that is being removed.  By then the other one has timed out, and it
 * still is on the connection that is being closed. */
TEST_F(DDRUpgradeMockTest, RemoveWhileStalledProcessInCallback)
{
  struct Nested {
    ares_channel_t *channel;
    int             done;
  } nested = { channel_, 0 };

  Upgrade();
  DisconnectIdle();
  Dot().SetTLSHandshakeMode(MockServer::kTlsHsStall);
  for (int i = 0; i < 2; i++) {
    ares_query_dnsrec(
      channel_, "name.test", ARES_CLASS_IN, ARES_REC_TYPE_A,
      [](void *arg, ares_status_t status, size_t, const ares_dns_record_t *) {
        Nested *n = static_cast<Nested *>(arg);
        EXPECT_NE(ARES_SUCCESS, status);
        if (n->done++ == 0) {
          ares_sleep_time(1100);
          ares_process_fd(n->channel, ARES_SOCKET_BAD, ARES_SOCKET_BAD);
          EXPECT_EQ(2, n->done);
        }
      },
      &nested, NULL);
  }
  socket_.fail_plain_send = true;
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_servers_csv(channel_, ARES_TEST_DEAD_SERVER));
  EXPECT_EQ(2, nested.done);
}

/* A query that the service does not answer is an ordinary failure.  The
 * service stays in use, on another connection although there still is a query
 * on this one. */
TEST_F(DDRUpgradeMockTest, SlowNameKeepsUpgrade)
{
  QueryResult result;
  QueryResult later;
  Upgrade();
  EXPECT_CALL(Dot(), OnRequest("silent.test", T_A))
    .Times(2)
    .WillRepeatedly(SetReplyData(&Dot(), std::vector<byte>()));
  ares_query_dnsrec(channel_, "silent.test", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &result, NULL);
  ares_sleep_time(50);
  ares_query_dnsrec(channel_, "silent.test", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &later, NULL);
  while (!result.done_) {
    Step();
  }
  EXPECT_EQ(ARES_ETIMEOUT, result.status_);
  EXPECT_EQ(1, result.timeouts_);
  Verify();
  LookupTLS();
  EXPECT_EQ(2, socket_.attempts);
  EXPECT_EQ(ARES_ETIMEOUT, later.status_);
  EXPECT_EQ(2, states_.failed);
}

/* A connection is lost that was in use before a reset */
TEST_F(DDRUpgradeMockTest, LostRetiredConnection)
{
  Upgrade();
  EXPECT_CALL(Dot(), OnRequest("name.test", T_A))
    .WillOnce(InvokeWithoutArgs([this]() {
      Trust(*tls_ctx_);
      Dot().Disconnect();
    }));
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  EXPECT_CALL(Dot(), OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  Lookup();
  Verify();
  LookupTLS();
  EXPECT_EQ(2, socket_.attempts);
  EXPECT_EQ(0, states_.failed);
}

/* The same, while the service is being confirmed again */
TEST_F(DDRUpgradeMockTest, LostRetiredConnectionWhileConfirming)
{
  QueryResult result;
  MockServer &before = Dot();
  Upgrade();
  EXPECT_CALL(before, OnRequest("name.test", T_A))
    .WillOnce(SetReplyData(&before, std::vector<byte>()));
  Start(&result);
  Trust(*tls_ctx_);

  MoveDot();
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  EXPECT_CALL(Dot(), OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(DoAll(InvokeWithoutArgs([&before]() { before.Disconnect(); }),
                    SetReplyData(&Dot(), std::vector<byte>())));
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(2);
  Lookup();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_EQ(2, socket_.attempts);
  EXPECT_EQ(0, states_.failed);
}

/* The parameter is whether the query has lost a connection before */
class DDRUpgradeRetiredMockTest : public DDRUpgradeMockTest,
                                  public ::testing::WithParamInterface<bool> {};

/* The same, after the service was confirmed again.  It stays in use, and the
 * query is only sent to it if it has not lost a connection before. */
TEST_P(DDRUpgradeRetiredMockTest, LostWhileActive)
{
  const int   times = GetParam() ? 2 : 1;
  int         asked = 0;
  QueryResult result;
  QueryResult next;
  MockServer &before = Dot();
  UpgradeSlowly();
  EXPECT_CALL(before, OnRequest("name.test", T_A))
    .Times(times)
    .WillRepeatedly(InvokeWithoutArgs([&]() {
      before.SetReplyData(std::vector<byte>());
      if (++asked < times) {
        before.Disconnect();
      }
    }));
  Start(&result);
  StepUntil([&]() { return asked == times; });

  Trust(*tls_ctx_);
  MoveDot();
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  EXPECT_CALL(Dot(), OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  EXPECT_CALL(Dot(), OnRequest("name.test", T_A)).Times(2 - times);
  Start(&next);
  StepUntil([&]() { return ares_queue_active_queries(channel_) <= 1; });
  EXPECT_EQ(ARES_SUCCESS, next.status_);
  EXPECT_FALSE(result.done_);
  before.Disconnect();
  Process();
  EXPECT_EQ(GetParam() ? ARES_ECONNREFUSED : ARES_SUCCESS, result.status_);
  EXPECT_EQ(0, result.timeouts_);
  Verify();
  LookupTLS();
  EXPECT_EQ(times + 1, socket_.attempts);
  EXPECT_EQ(0, states_.failed);
}

INSTANTIATE_TEST_SUITE_P(LostBefore, DDRUpgradeRetiredMockTest,
                         ::testing::Bool());

/* A connection is lost that one query was sent on first and another one again.
 * The first opens the next connection, then the other one gives up on the
 * service.  The connection is closed as soon as it has carried the answer. */
TEST_F(DDRUpgradeMockTest, LostAgainAfterReconnect)
{
  int         asked = 0;
  QueryResult first;
  QueryResult again;
  QueryResult next;
  MockServer &before = Dot();
  UpgradeSlowly();
  EXPECT_CALL(before, OnRequest("name.test", T_A))
    .WillOnce(InvokeWithoutArgs([&]() {
      before.SetReplyData(std::vector<byte>());
      asked++;
    }));
  Start(&again);
  StepUntil([&]() { return asked == 1; });

  Trust(*tls_ctx_);
  MoveDot();
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(2);
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  EXPECT_CALL(Dot(), OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  EXPECT_CALL(Dot(), OnRequest("name.test", T_A))
    .Times(3)
    .WillRepeatedly(InvokeWithoutArgs([&]() {
      Dot().SetReplyData(std::vector<byte>());
      if (++asked == 4) {
        Dot().SetReply(&answer_);
      }
    }));
  Start(&next);
  StepUntil([&]() { return ares_queue_active_queries(channel_) == 1; });
  Start(&first);
  StepUntil([&]() { return asked == 2; });
  before.Disconnect();
  StepUntil([&]() { return asked == 3; });
  EXPECT_EQ(1U, socket_.Open());
  Dot().Disconnect();
  Process();
  EXPECT_EQ(ARES_SUCCESS, next.status_);
  EXPECT_EQ(ARES_SUCCESS, first.status_);
  EXPECT_EQ(ARES_SUCCESS, again.status_);
  Verify();
  EXPECT_EQ(0U, socket_.Open());
  LookupPlain();
  EXPECT_EQ(3, socket_.attempts);
  EXPECT_EQ(0, states_.failed);
}

class DDRUpgradeTwoServersMockTest : public DDRUpgradeMockTest {
public:
  DDRUpgradeTwoServersMockTest() : DDRUpgradeMockTest(ARES_FLAG_STAYOPEN, 2, 2)
  {
  }
};

TEST_F(DDRUpgradeTwoServersMockTest, ServfailCounts)
{
  DNSPacket servfail;
  servfail.set_response().set_rcode(SERVFAIL).add_question(
    new DNSQuestion("name.test", T_A));
  Upgrade();
  EXPECT_CALL(Dot(), OnRequest("name.test", T_A))
    .WillOnce(SetReply(&Dot(), &servfail));
  EXPECT_CALL(*servers_[1], OnRequest("name.test", T_A));
  EXPECT_CALL(*servers_[1], OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  Lookup();
  EXPECT_EQ(1, states_.failed);
}

/* Each of the servers goes back to plain text once */
TEST_F(DDRUpgradeTwoServersMockTest, LostOnBothServers)
{
  MockServer &second = *servers_[1];
  DNSPacket   servfail;
  servfail.set_response().set_rcode(SERVFAIL).add_question(
    new DNSQuestion("name.test", T_A));
  ON_CALL(second, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&second, &designation_));
  Upgrade();
  EXPECT_CALL(Dot(), OnRequest("name.test", T_A))
    .WillOnce(SetReply(&Dot(), &servfail));
  EXPECT_CALL(Dot(), OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  EXPECT_CALL(second, OnRequest("name.test", T_A));
  EXPECT_CALL(second, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  Lookup();
  Verify();

  /* Now the second server is the first choice */
  testing::Mock::VerifyAndClearExpectations(&second);
  EXPECT_CALL(Dot(), OnRequest("name.test", T_A))
    .Times(3)
    .WillRepeatedly(InvokeWithoutArgs([this]() { Dot().Disconnect(); }));
  EXPECT_CALL(second, OnRequest("name.test", T_A))
    .WillOnce(SetReply(&second, &servfail));
  EXPECT_CALL(server_, OnRequest("name.test", T_A));
  Lookup();
  EXPECT_EQ(4, socket_.attempts);
  EXPECT_EQ(2, states_.failed);
}

/* The query is still there when its server is gone */
TEST_F(DDRUpgradeTwoServersMockTest, ReconfigureDuringWrite)
{
  const std::string other =
    "127.0.0.1:" + std::to_string(servers_[1]->udpport());
  Upgrade();
  socket_.on_tls_send = [this, &other]() {
    EXPECT_EQ(ARES_SUCCESS,
              ares_set_servers_ports_csv(channel_, other.c_str()));
  };
  /* Closing the connection may still send what was waiting, depending on the
   * TLS backend */
  EXPECT_CALL(Dot(), OnRequest("name.test", T_A)).Times(AtMost(1));
  EXPECT_CALL(*servers_[1], OnRequest("name.test", T_A));
  EXPECT_CALL(*servers_[1], OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  Lookup();
}

/* Answers over TCP are not checked for the case of the name.  These have it in
 * lowercase, whatever the question was. */
class DDRUpgradeCaseMockTest : public DDRUpgradeMockTest {
public:
  DDRUpgradeCaseMockTest()
    : DDRUpgradeMockTest(ARES_FLAG_STAYOPEN | ARES_FLAG_DNS0x20)
  {
    for (auto &server : servers_) {
      ON_CALL(*server, OnRequest("name.test", T_A))
        .WillByDefault(SetReplyData(server.get(), answer_.data()));
    }
    ON_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
      .WillByDefault(SetReplyData(&server_, designation_.data()));
    ON_CALL(Dot(), OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
      .WillByDefault(SetReplyData(&Dot(), nodata_.data()));
  }
};

TEST_F(DDRUpgradeCaseMockTest, CaseNotPreserved)
{
  /* Each question is asked over TCP as well, unless all letters happen to be
   * lowercase */
  EXPECT_CALL(server_, OnRequest(testing::_, testing::_)).Times(AtLeast(2));
  Lookup();
  Verify();
  LookupTLS();
}

/* When the service is lost, the answer is checked as usual.  The question is
 * asked over TCP as it does not have the same case, which a name of this length
 * can't have by accident. */
TEST_F(DDRUpgradeCaseMockTest, CaseCheckedAfterLoss)
{
  const std::string name = std::string(60, 'a') + ".test";
  DNSPacket         answer;
  QueryResult       result;
  answer.set_response()
    .set_aa()
    .add_question(new DNSQuestion(name, T_A))
    .add_answer(new DNSARR(name, 100, { 1, 2, 3, 4 }));
  Lookup();
  socket_.fail_tls_send = true;
  EXPECT_CALL(Dot(), OnRequest(testing::_, testing::_)).Times(0);
  EXPECT_CALL(server_, OnRequest(name, T_A))
    .Times(2)
    .WillRepeatedly(SetReplyData(&server_, answer.data()));
  ares_query_dnsrec(channel_, name.c_str(), ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &result, NULL);
  Process();
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_TRUE(server_.LastRequestTCP());
}

/* With ARES_FLAG_USEVC, the plaintext TCP connection is kept apart */
class DDRUpgradeTCPMockTest : public DDRUpgradeMockTest {
public:
  DDRUpgradeTCPMockTest()
    : DDRUpgradeMockTest(ARES_FLAG_STAYOPEN | ARES_FLAG_USEVC)
  {
  }
};

/* The service is not contacted before the callbacks for the answers that
 * arrived together with the designation, and one of those may cancel that */
TEST_F(DDRUpgradeTCPMockTest, CancelBeforeConfirming)
{
  QueryResult result;
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(2);
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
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
  EXPECT_EQ(0, socket_.attempts);
  Verify();
  Upgrade();
  LookupTLS();
}

TEST_F(DDRUpgradeTCPMockTest, PlainTCPAfterLoss)
{
  Upgrade();
  LookupTLS();
  socket_.fail_tls_send = true;
  LookupPlain(2);
  EXPECT_TRUE(server_.LastRequestTCP());
  EXPECT_EQ(2, socket_.attempts);
}

TEST_F(DDRUpgradeMockTest, ReplaceCA)
{
  std::shared_ptr<TlsServerCtx> other = TlsServerCtx::Create(kTlsCertIPv4);
  ASSERT_TRUE(other != nullptr);
  Upgrade();
  LookupTLS();

  Trust(*other);
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  EXPECT_CALL(Dot(), OnRequest(testing::_, testing::_)).Times(0);
  LookupPlain(3);
  EXPECT_EQ(2, socket_.attempts);
  EXPECT_EQ(0, states_.failed);

  Trust(*tls_ctx_);
  Upgrade();
  LookupTLS();
  EXPECT_EQ(3, socket_.attempts);
}

/* A session is only kept if it is not the server that closes the connection */
class DDRUpgradeResumeMockTest : public DDRUpgradeMockTest {
public:
  DDRUpgradeResumeMockTest() : DDRUpgradeMockTest(0)
  {
  }
};

/* The new connection may resume a session that was verified with the previous
 * certificates, depending on the TLS backend.  That must not lead to another
 * session. */
TEST_F(DDRUpgradeResumeMockTest, ReplaceCADuringOpen)
{
  std::shared_ptr<TlsServerCtx> other = TlsServerCtx::Create(kTlsCertIPv4);
  ASSERT_TRUE(other != nullptr);
  Upgrade();

  socket_.on_connect = [this, &other]() {
    if (socket_.attempts == 2) {
      Trust(*other);
    }
  };
  EXPECT_CALL(server_, OnRequest("name.test", T_A)).Times(AtMost(1));
  EXPECT_CALL(Dot(), OnRequest("name.test", T_A)).Times(AtMost(1));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  Lookup();
  Verify();
  LookupPlain(2);
  EXPECT_EQ(3, socket_.attempts);

  /* By now that connection is closed */
  EXPECT_EQ(ARES_SUCCESS, ares_reinit(channel_));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  LookupPlain(2);
  EXPECT_EQ(4, socket_.attempts);
}

/* The answer arrives on a connection that was verified with certificates that
 * have been replaced since */
TEST_F(DDRUpgradeMockTest, ReplaceCAWhileConfirming)
{
  std::shared_ptr<TlsServerCtx> other = TlsServerCtx::Create(kTlsCertIPv4);
  ASSERT_TRUE(other != nullptr);
  EXPECT_CALL(Dot(), OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(DoAll(InvokeWithoutArgs([&]() { Trust(*other); }),
                    SetReply(&Dot(), &nodata_)));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB)).Times(2);
  LookupPlain(3);
  EXPECT_EQ(2, socket_.attempts);
}

TEST_F(DDRUpgradeMockTest, ReinitDiscoversAgain)
{
  Upgrade();
  LookupTLS();
  EXPECT_EQ(ARES_SUCCESS, ares_reinit(channel_));
  Upgrade();
  LookupTLS();
  EXPECT_EQ(2, socket_.attempts);
}

TEST_F(DDRUpgradeMockTest, RestoreConfirmsAgain)
{
  Upgrade();
  LookupTLS();
  EXPECT_EQ(ARES_SUCCESS, ares_reinit_after_restore(channel_));
  Upgrade();
  LookupTLS();
  EXPECT_EQ(2, socket_.attempts);
}

/* The confirmation that was going on does not count, and as it is a query to
 * the server it causes the next discovery */
TEST_F(DDRUpgradeMockTest, ReinitDuringOpen)
{
  socket_.on_connect = [this]() {
    if (socket_.attempts == 1) {
      EXPECT_EQ(ARES_SUCCESS, ares_reinit_after_restore(channel_));
    }
  };
  /* There are two handshakes at a time.  The timeout depends on how long the
   * answers took, and this makes it a second or more. */
  EXPECT_CALL(server_, OnRequest("name.test", T_A))
    .WillOnce(DoAll(InvokeWithoutArgs([]() { ares_sleep_time(600); }),
                    SetReply(&server_, &answer_)));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB)).Times(2);
  EXPECT_CALL(Dot(), OnRequest(kDiscovery, ARES_REC_TYPE_SVCB)).Times(2);
  Lookup();
  Verify();
  LookupTLS();
  EXPECT_EQ(2, socket_.attempts);
}

TEST_F(DDRUpgradeMockTest, CancelWhileConfirming)
{
  EXPECT_CALL(Dot(), OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(DoAll(InvokeWithoutArgs([this]() { ares_cancel(channel_); }),
                    SetReply(&Dot(), &nodata_)));
  EXPECT_CALL(server_, OnRequest(kDiscovery, ARES_REC_TYPE_SVCB));
  LookupPlain();
  EXPECT_EQ(0, ares_queue_active_queries(channel_));
  Upgrade();
  LookupTLS();
}

TEST_F(DDRUpgradeMockTest, DestroyWhileConfirming)
{
  bool        asked = false;
  QueryResult result;
  EXPECT_CALL(Dot(), OnRequest(kDiscovery, ARES_REC_TYPE_SVCB))
    .WillOnce(DoAll(InvokeWithoutArgs([&]() { asked = true; }),
                    SetReplyData(&Dot(), std::vector<byte>())));
  Start(&result);
  StepUntil([&]() { return asked; });
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(1, ares_queue_active_queries(channel_));
  ares_destroy(channel_);
  channel_ = NULL;
}

#endif /* CARES_USE_CRYPTO */

}  // namespace test
}  // namespace ares
