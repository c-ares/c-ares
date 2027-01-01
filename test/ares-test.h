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
// -*- mode: c++ -*-
#ifndef ARES_TEST_H
#define ARES_TEST_H

#include "ares_setup.h"
#include "dns-proto.h"
// Include ares internal file for DNS protocol constants
#include "ares_nameser.h"

#include "gtest/gtest.h"
#include "gmock/gmock.h"

#include "ares-test-tls-server.h"

#if defined(HAVE_USER_NAMESPACE) && defined(HAVE_UTS_NAMESPACE)
#  define HAVE_CONTAINER
#endif

#include <functional>
#include <list>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>
#include <chrono>

#if defined(HAVE_CLOSESOCKET)
#  define sclose(x) closesocket(x)
#elif defined(HAVE_CLOSESOCKET_CAMEL)
#  define sclose(x) CloseSocket(x)
#elif defined(HAVE_CLOSE_S)
#  define sclose(x) close_s(x)
#else
#  define sclose(x) close(x)
#endif

#ifndef HAVE_WRITEV
extern "C" {
/* Structure for scatter/gather I/O. */
struct iovec {
  void  *iov_base; /* Pointer to data. */
  size_t iov_len;  /* Length of data.  */
};
};
#endif

/* Addresses of "dead" DNS servers: nothing listens there, so queries sent to
 * them go unanswered (or are refused).  The ports are below 1024 on purpose:
 * test shards run as concurrent processes and every MockServer binds port 0,
 * so it can be given any ephemeral port.  A dead server on an ephemeral port
 * could therefore be another shard's live MockServer, which would then receive
 * a stray query.  No supported OS hands out ports below 1024 as ephemeral
 * ports, so a dead server there can never collide with a concurrently running
 * MockServer, and nothing listens there either.  The numbered variants are for
 * tests that need several distinct dead servers. */
#define ARES_TEST_DEAD_PORT    1
#define ARES_TEST_DEAD_SERVER  "127.0.0.1:1"
#define ARES_TEST_DEAD_SERVER2 "127.0.0.1:2"
#define ARES_TEST_DEAD_SERVER3 "127.0.0.1:3"
#define ARES_TEST_DEAD_SERVER6 "[::1]:1"

namespace ares {

typedef unsigned char byte;

namespace test {

extern bool                                    verbose;
extern unsigned short                          mock_port;
extern const std::vector<int>                  both_families;
extern const std::vector<int>                  ipv4_family;
extern const std::vector<int>                  ipv6_family;

extern const std::vector<std::pair<int, bool>> both_families_both_modes;
extern const std::vector<std::pair<int, bool>> ipv4_family_both_modes;
extern const std::vector<std::pair<int, bool>> ipv6_family_both_modes;

extern const std::vector<std::tuple<ares_evsys_t, int, bool>>
  all_evsys_ipv4_family_both_modes;
extern const std::vector<std::tuple<ares_evsys_t, int, bool>>
  all_evsys_ipv6_family_both_modes;
extern const std::vector<std::tuple<ares_evsys_t, int, bool>>
  all_evsys_both_families_both_modes;

extern const std::vector<std::tuple<ares_evsys_t, int>> all_evsys_ipv4_family;
extern const std::vector<std::tuple<ares_evsys_t, int>> all_evsys_ipv6_family;
extern const std::vector<std::tuple<ares_evsys_t, int>> all_evsys_both_families;

// Which parameters to use in tests
extern std::vector<int>                                 families;
extern std::vector<std::tuple<ares_evsys_t, int>>       evsys_families;
/* Test name for an evsys_families parameter (ares-test-mock-et.cc) */
std::string PrintEvsysFamily(
  const testing::TestParamInfo<std::tuple<ares_evsys_t, int>> &info);
extern std::vector<std::pair<int, bool>>                families_modes;
extern std::vector<std::tuple<ares_evsys_t, int, bool>> evsys_families_modes;

// Hopefully a more accurate sleep than sleep_for()
void                    ares_sleep_time(unsigned int ms);

// Process all pending work on ares-owned file descriptors, plus
// optionally the given set-of-FDs + work function.
void                    ProcessWork(ares_channel_t                          *channel,
                                    std::function<std::set<ares_socket_t>()> get_extrafds,
                                    std::function<void(ares_socket_t)>       process_extra,
                                    unsigned int                             cancel_ms = 0);
std::set<ares_socket_t> NoExtraFDs();

const char             *af_tostr(int af);
const char             *mode_tostr(bool mode);
std::string
  PrintFamilyMode(const testing::TestParamInfo<std::pair<int, bool>> &info);
std::string PrintFamily(const testing::TestParamInfo<int> &info);

// Test fixture that ensures library initialization, and allows
// memory allocations to be failed.
class LibraryTest : public ::testing::Test {
public:
  LibraryTest()
  {
    EXPECT_EQ(ARES_SUCCESS, ares_library_init_mem(
                              ARES_LIB_INIT_ALL, &LibraryTest::amalloc,
                              &LibraryTest::afree, &LibraryTest::arealloc));
  }

  ~LibraryTest()
  {
    ares_library_cleanup();
    ClearFails();
  }

  // Set the n-th malloc call (of any size) from the library to fail.
  // (nth == 1 means the next call)
  static void  SetAllocFail(int nth);
  // Set the next malloc call for the given size to fail.
  static void  SetAllocSizeFail(size_t size);
  // Whether a failure armed by SetAllocSizeFail(size) is still pending, i.e.
  // no allocation of exactly that size has been requested since.
  static bool AllocSizeFailPending(size_t size);
  // Remove any pending alloc failures.
  static void  ClearFails();

  static void *amalloc(size_t size);
  static void *arealloc(void *ptr, size_t size);
  static void  afree(void *ptr);

  static void SetFailSend(void);
  static ares_ssize_t ares_sendv_fail(ares_socket_t socket, const struct iovec *vec, int len,
                                      void *user_data);


private:
  static bool                  ShouldAllocFail(size_t size);
  static unsigned long long    fails_;
  static std::map<size_t, int> size_fails_;
  static std::mutex            lock_;
  static bool                  failsend_;
};

// Test fixture that uses a default channel.
class DefaultChannelTest : public LibraryTest {
public:
  DefaultChannelTest() : channel_(nullptr)
  {
    /* Enable query cache for live tests */
    struct ares_options opts;
    memset(&opts, 0, sizeof(opts));
    opts.qcache_max_ttl = 300;
    int optmask         = ARES_OPT_QUERY_CACHE;
    EXPECT_EQ(ARES_SUCCESS, ares_init_options(&channel_, &opts, optmask));
    EXPECT_NE(nullptr, channel_);
  }

  ~DefaultChannelTest()
  {
    ares_destroy(channel_);
    channel_ = nullptr;
  }

  // Process all pending work on ares-owned file descriptors.
  void Process(unsigned int cancel_ms = 0);

protected:
  ares_channel_t *channel_;
};

// Test fixture that uses a file-only channel.
class FileChannelTest : public LibraryTest {
public:
  FileChannelTest() : channel_(nullptr)
  {
    struct ares_options opts;
    memset(&opts, 0, sizeof(opts));
    opts.lookups = strdup("f");
    int optmask  = ARES_OPT_LOOKUPS;
    EXPECT_EQ(ARES_SUCCESS, ares_init_options(&channel_, &opts, optmask));
    EXPECT_NE(nullptr, channel_);
    free(opts.lookups);
  }

  ~FileChannelTest()
  {
    ares_destroy(channel_);
    channel_ = nullptr;
  }

  // Process all pending work on ares-owned file descriptors.
  void Process(unsigned int cancel_ms = 0);

protected:
  ares_channel_t *channel_;
};

// Test fixture that uses a default channel with the specified lookup mode.
class DefaultChannelModeTest
  : public LibraryTest,
    public ::testing::WithParamInterface<std::string> {
public:
  DefaultChannelModeTest() : channel_(nullptr)
  {
    struct ares_options opts;
    memset(&opts, 0, sizeof(opts));
    opts.lookups = strdup(GetParam().c_str());
    int optmask  = ARES_OPT_LOOKUPS;
    EXPECT_EQ(ARES_SUCCESS, ares_init_options(&channel_, &opts, optmask));
    EXPECT_NE(nullptr, channel_);
    free(opts.lookups);
  }

  ~DefaultChannelModeTest()
  {
    ares_destroy(channel_);
    channel_ = nullptr;
  }

  // Process all pending work on ares-owned file descriptors.
  void Process(unsigned int cancel_ms = 0);

protected:
  ares_channel_t *channel_;
};

// Mock DNS server to allow responses to be scripted by tests.
class MockServer {
public:
  MockServer(int family, unsigned short port);
  ~MockServer();

  // Mock method indicating the processing of a particular <name, RRtype>
  // request.
  MOCK_METHOD2(OnRequest, void(const std::string &name, int rrtype));

  // Set the reply to be sent next; the query ID field will be overwritten
  // with the value from the request.
  void SetReplyData(const std::vector<byte> &reply)
  {
    exact_reply_ = reply;
    reply_       = nullptr;
  }

  void SetReply(const DNSPacket *reply)
  {
    reply_ = reply;
    exact_reply_.clear();
  }

  // Set the reply to be sent next as well as the request (in string form) that
  // the server should expect to receive; the query ID field in the reply will
  // be overwritten with the value from the request.
  void SetReplyExpRequest(const DNSPacket *reply, const std::string &request)
  {
    expected_request_ = request;
    reply_            = reply;
  }

  void SetReplyQID(int qid)
  {
    qid_ = qid;
  }

  void Disconnect()
  {
    reply_ = nullptr;
    exact_reply_.clear();
    disconnect_after_reply_ = false;
    for (ares_socket_t fd : connfds_) {
      sclose(fd);
    }
    connfds_.clear();
#ifdef CARES_USE_CRYPTO
    tls_conns_.clear();
#endif
    free(tcp_data_);
    tcp_data_     = NULL;
    tcp_data_len_ = 0;
  }

  void DisconnectAfterReply()
  {
    disconnect_after_reply_ = true;
  }

  // Send reply, with the given query ID, to the client of the most recent
  // request this server received, on the socket that request arrived on.  The
  // client did not send this server a request with that query ID: this models
  // a server answering a query that was only sent to some other server.
  void SendUnsolicited(const DNSPacket *reply, unsigned short qid);

  // Send an empty datagram to the most recent requester.  UDP only.
  void SendEmptyDatagram();

  // The set of file descriptors that the server handles.
  std::set<ares_socket_t> fds() const;

  // Process activity on a file descriptor.
  void                    ProcessFD(ares_socket_t fd);

  // Ports the server is responding to
  unsigned short          udpport() const
  {
    return udpport_;
  }

  unsigned short tcpport() const
  {
    return tcpport_;
  }

  // The most recent request, without the length prefix of TCP.
  const std::vector<byte> &LastRequest() const
  {
    return last_request_;
  }

  // Whether the most recent request arrived over TCP.
  bool LastRequestTCP() const
  {
    return last_fd_ != ARES_SOCKET_BAD && last_fd_ != udpfd_;
  }
#ifdef CARES_USE_CRYPTO
  // Terminate TLS on accepted TCP connections using the given (backend-
  // agnostic) server context, turning this into a mock DoT server.  Must be
  // set before the client connects.
  void SetTLSCtx(std::shared_ptr<test::TlsServerCtx> ctx)
  {
    tls_ctx_ = ctx;
  }

  // Injected server misbehavior during the TLS handshake, for testing the
  // client's error/timeout handling.
  enum TlsHandshakeMode {
    kTlsHsNormal = 0,
    kTlsHsCloseDuringHandshake,  // drop the connection after the first flight
    kTlsHsStall                  // accept but never respond (client times out)
  };

  void SetTLSHandshakeMode(TlsHandshakeMode mode)
  {
    tls_hs_mode_ = mode;
  }

  // Corrupt (flip a byte of) every application-data TLS record sent to the
  // client from now on, to test that a tampered record fails the connection
  // cleanly rather than hanging or being misclassified as a transient error.
  void SetTLSCorruptAppData()
  {
    tls_corrupt_app_ = true;
  }

  // Advance any handshake deferred by kTlsHsStall using the client bytes
  // already buffered, emitting the server's flight.  Lets a test release a
  // stalled handshake even though the client is blocked waiting on the server
  // (so no fresh client bytes would arrive to drive ProcessFD).
  void ResumeStalledHandshakes()
  {
    for (auto &it : tls_conns_) {
      test::TlsServerConn *conn = it.second.get();
      if (conn->Established()) {
        continue;
      }
      bool fatal = false;
      conn->Handshake(&fatal);
      FlushTLS(it.first, conn);
    }
  }

  // Send count KeyUpdates that request one in return on every established TLS
  // connection, all in one write so the client receives them together.
  // Returns false if there is none or the TLS backend can't.
  bool RequestKeyUpdate(size_t count = 1)
  {
    bool sent = false;
    for (auto &it : tls_conns_) {
      size_t i;
      if (!it.second->Established()) {
        continue;
      }
      for (i = 0; i < count; i++) {
        if (!it.second->RequestKeyUpdate()) {
          break;
        }
      }
      FlushTLS(it.first, it.second.get());
      if (count > 0 && i == count) {
        sent = true;
      }
    }
    return sent;
  }

  // Number of accepted TLS connections whose handshake hasn't completed.
  size_t PendingTLSHandshakes() const
  {
    size_t n = 0;
    for (const auto &it : tls_conns_) {
      if (!it.second->Established()) {
        n++;
      }
    }
    return n;
  }

  // Send a record without data in it on every established TLS connection.
  // Returns false if there is none or the TLS backend can't.
  bool SendEmptyRecord()
  {
    bool sent = false;
    for (auto &it : tls_conns_) {
      if (it.second->Established() && it.second->WriteEmptyRecord()) {
        FlushTLS(it.first, it.second.get());
        sent = true;
      }
    }
    return sent;
  }

  // Count of completed TLS handshakes that were full vs. resumed sessions.
  int TLSFullHandshakes() const
  {
    return tls_full_handshakes_;
  }

  int TLSResumedHandshakes() const
  {
    return tls_resumed_handshakes_;
  }

  // Count of requests that arrived entirely within TLS 1.3 early data.
  size_t TLSEarlyDataQueries() const
  {
    return tls_early_queries_;
  }
#endif

private:
  void           ProcessRequest(ares_socket_t fd, struct sockaddr_storage *addr,
                                ares_socklen_t addrlen, const std::vector<byte> &req,
                                const std::string &reqstr, int qid, const char *name,
                                int rrtype);
  void           ProcessPacket(ares_socket_t fd, struct sockaddr_storage *addr,
                               ares_socklen_t addrlen, byte *data, int len);
  void           SendData(ares_socket_t fd, struct sockaddr_storage *addr,
                          ares_socklen_t addrlen, int qid,
                          std::vector<byte> reply);
  // Append received TCP bytes to tcp_data_ and dispatch any complete
  // length-prefixed frames.  Returns the number of frames dispatched.
  size_t ProcessTCPFrames(ares_socket_t fd, struct sockaddr_storage *addr,
                          ares_socklen_t addrlen, const byte *data, size_t len);
  // Close and forget a TCP (or TLS) connection fd.
  void CloseConn(ares_socket_t fd);
#ifdef CARES_USE_CRYPTO
  // Write any pending outbound ciphertext for a TLS connection to its socket.
  void FlushTLS(ares_socket_t fd, test::TlsServerConn *conn,
                bool corrupt = false);
#endif
  unsigned short udpport_;
  unsigned short tcpport_;
  ares_socket_t  udpfd_;
  ares_socket_t  tcpfd_;
  std::set<ares_socket_t> connfds_;
  std::vector<byte>       exact_reply_;
  const DNSPacket        *reply_;
  std::string             expected_request_;
  int                     qid_;
  bool                    disconnect_after_reply_;
  unsigned char          *tcp_data_;
  size_t                  tcp_data_len_;
  std::vector<byte>       last_request_;
  // Where the most recent request came from, for SendUnsolicited().
  ares_socket_t           last_fd_;
  struct sockaddr_storage last_addr_;
  ares_socklen_t          last_addrlen_;
#ifdef CARES_USE_CRYPTO
  std::shared_ptr<test::TlsServerCtx>                           tls_ctx_;
  std::map<ares_socket_t, std::unique_ptr<test::TlsServerConn>> tls_conns_;
  TlsHandshakeMode tls_hs_mode_            = kTlsHsNormal;
  int              tls_full_handshakes_    = 0;
  int              tls_resumed_handshakes_ = 0;
  size_t           tls_early_queries_      = 0;
  bool             tls_corrupt_app_        = false;
#endif
};

#ifdef CARES_USE_CRYPTO
/*! Loopback transport shared by public DDR tests and internal CA tests. */
struct DDRSocket {
  /*! Redirect loopback TCP ports 853 and 8443 for the lifetime of the channel.
   *  \param ch   Borrowed test channel, destroyed before this object.
   *  \param port Listening port of the mock TLS server.
   */
  void Install(ares_channel_t *ch, unsigned short port);
  /*! Destination port on loopback. */
  unsigned short        target = 0;
  /*! Number of attempts to open an advertised endpoint, usable or not. */
  unsigned int          attempts = 0;
  /*! Borrowed socket used to identify writes to the endpoint. */
  ares_socket_t         endpoint = ARES_SOCKET_BAD;
  /*! Simulate connection refusal. */
  bool                  refuse = false;
  /*! Fail writes to the designated socket. */
  bool                  fail_write = false;
  /*! Hook called during connection setup. */
  std::function<void()> opening;
  /*! Hook called during a write. */
  std::function<void()> writing;
};

/*! Reply to the last SVCB question with an optional designation.
 *  \param server Borrowed mock receiving the question.
 *  \param code   Response code.
 *  \param target Borrowed target name, or null for no answer record.
 *  \param port   Service port, or zero for an alias.
 *  \param ttl    Record lifetime in seconds.
 *  \param tc     Set the truncated bit.
 *  \param family Address family for the loopback hint.
 */
void ReplySvcb(MockServer &server, ares_dns_rcode_t code = ARES_RCODE_NOERROR,
               const char *target = nullptr, unsigned short port = 0,
               unsigned int ttl = 120, bool tc = false, int family = AF_INET);
#endif

// Optional DNS-over-TLS setup for MockChannelOptsTest.  With a server
// context, the mock servers terminate TLS with it (a mock DoT server) and the
// channel is configured with dns+tls:// servers instead of plain ones.
struct MockTLSConfig {
  MockTLSConfig()
  {
  }
#ifdef CARES_USE_CRYPTO
  MockTLSConfig(std::shared_ptr<TlsServerCtx> c, bool t, const char *v,
                const char *h)
    : ctx(c), trust(t), verify(v), hostname(h)
  {
  }

  // Server-side TLS; nullptr for plain DNS
  std::shared_ptr<TlsServerCtx> ctx;
#endif
  // Inject the server's CA into the client trust store
  bool        trust = true;
  // URI verify= mode
  const char *verify = "strict";
  // URI hostname= (SNI / authentication name), none if nullptr
  const char *hostname = nullptr;
};

// Test fixture that uses a mock DNS server.
class MockChannelOptsTest : public LibraryTest {
public:
  MockChannelOptsTest(int count, int family, bool force_tcp,
                      bool honor_sysconfig, struct ares_options *givenopts,
                      int optmask, const MockTLSConfig &tls = MockTLSConfig());
  ~MockChannelOptsTest();

  // Process all pending work on ares-owned and mock-server-owned file
  // descriptors.
  void ProcessAltChannel(ares_channel_t *chan, unsigned int cancel_ms = 0);
  void Process(unsigned int cancel_ms = 0);

protected:
  // NiceMockServer doesn't complain about uninteresting calls.
  typedef testing::NiceMock<MockServer>                NiceMockServer;
  typedef std::vector<std::unique_ptr<NiceMockServer>> NiceMockServers;

  std::set<ares_socket_t>                              fds() const;
  void                   ProcessFD(ares_socket_t fd);

  static NiceMockServers BuildServers(int count, int family,
                                      unsigned short base_port);

  NiceMockServers        servers_;
  // Convenience reference to first server.
  NiceMockServer        &server_;
  ares_channel_t        *channel_;
#ifdef CARES_USE_CRYPTO
  // Server-side TLS of the mock servers, if they are DoT servers
  std::shared_ptr<TlsServerCtx> tls_ctx_;
#endif

private:
  // Point the channel at the mock servers as dns+tls:// servers
  void ConfigureDoTServers(int family, const MockTLSConfig &tls);
};

class MockChannelTest
  : public MockChannelOptsTest,
    public ::testing::WithParamInterface<std::pair<int, bool>> {
public:
  MockChannelTest()
    : MockChannelOptsTest(1, GetParam().first, GetParam().second, false,
                          nullptr, 0)
  {
  }
};

class MockUDPChannelTest : public MockChannelOptsTest,
                           public ::testing::WithParamInterface<int> {
public:
  MockUDPChannelTest()
    : MockChannelOptsTest(1, GetParam(), false, false, nullptr, 0)
  {
  }
};

class MockTCPChannelTest : public MockChannelOptsTest,
                           public ::testing::WithParamInterface<int> {
public:
  MockTCPChannelTest()
    : MockChannelOptsTest(1, GetParam(), true, false, nullptr, 0)
  {
  }
};

class MockEventThreadOptsTest : public MockChannelOptsTest {
public:
  MockEventThreadOptsTest(int count, ares_evsys_t evsys, int family,
                          bool force_tcp, struct ares_options *givenopts,
                          int                  optmask,
                          const MockTLSConfig &tls = MockTLSConfig())
    : MockChannelOptsTest(count, family, force_tcp, false,
                          FillOptionsET(&evopts_, givenopts, evsys),
                          optmask | ARES_OPT_EVENT_THREAD, tls)
  {
  }

  ~MockEventThreadOptsTest()
  {
  }

  static struct ares_options *FillOptionsET(struct ares_options *opts,
                                            struct ares_options *givenopts,
                                            ares_evsys_t         evsys)
  {
    if (givenopts) {
      memcpy(opts, givenopts, sizeof(*opts));
    } else {
      memset(opts, 0, sizeof(*opts));
    }
    opts->evsys = evsys;
    return opts;
  }

  void Process(unsigned int cancel_ms = 0);

  // Process until no queries remain, calling ares_cancel() once, as soon as
  // cancel_cond() returns true.  Lets a test cancel on observable channel
  // state rather than after a fixed amount of wall-clock time.
  void ProcessCancelWhen(const std::function<bool()> &cancel_cond);

private:
  // Wait up to tv for activity on the mock servers' descriptors and serve it.
  void ProcessMockFDs(struct timeval *tv);

  struct ares_options evopts_;
};

class MockEventThreadTest
  : public MockEventThreadOptsTest,
    public ::testing::WithParamInterface<std::tuple<ares_evsys_t, int, bool>> {
public:
  MockEventThreadTest()
    : MockEventThreadOptsTest(1, std::get<0>(GetParam()),
                              std::get<1>(GetParam()), std::get<2>(GetParam()),
                              nullptr, 0)
  {
  }
};

class MockUDPEventThreadTest
  : public MockEventThreadOptsTest,
    public ::testing::WithParamInterface<std::tuple<ares_evsys_t, int>> {
public:
  MockUDPEventThreadTest()
    : MockEventThreadOptsTest(1, std::get<0>(GetParam()),
                              std::get<1>(GetParam()), false, nullptr, 0)
  {
  }
};

class MockTCPEventThreadTest
  : public MockEventThreadOptsTest,
    public ::testing::WithParamInterface<std::tuple<ares_evsys_t, int>> {
public:
  MockTCPEventThreadTest()
    : MockEventThreadOptsTest(1, std::get<0>(GetParam()),
                              std::get<1>(GetParam()), true, nullptr, 0)
  {
  }
};

// gMock action to set the reply for a mock server.
ACTION_P2(SetReplyData, mockserver, data)
{
  mockserver->SetReplyData(data);
}

ACTION_P2(SetReplyAndFailSend, mockserver, reply)
{
  mockserver->SetReply(reply);
  LibraryTest::SetFailSend();
}

ACTION_P2(SetReply, mockserver, reply)
{
  mockserver->SetReply(reply);
}

// gMock action to set the reply for a mock server, as well as the request (in
// string form) that the server should expect to receive.
ACTION_P3(SetReplyExpRequest, mockserver, reply, request)
{
  mockserver->SetReplyExpRequest(reply, request);
}

ACTION_P2(SetReplyQID, mockserver, qid)
{
  mockserver->SetReplyQID(qid);
}

// gMock action to cancel a channel.
ACTION_P2(CancelChannel, mockserver, channel)
{
  ares_cancel(channel);
}

// gMock action to disconnect all connections.
ACTION_P(Disconnect, mockserver)
{
  mockserver->Disconnect();
}

ACTION_P(DisconnectAfterReply, mockserver)
{
  mockserver->DisconnectAfterReply();
}

// C++ wrapper for struct hostent.
struct HostEnt {
  HostEnt() : addrtype_(-1)
  {
  }

  HostEnt(const struct hostent *hostent);
  std::string              name_;
  std::vector<std::string> aliases_;
  int                      addrtype_;  // AF_INET or AF_INET6
  std::vector<std::string> addrs_;
};

std::ostream &operator<<(std::ostream &os, const HostEnt &result);

// Structure that describes the result of an ares_host_callback invocation.
struct HostResult {
  HostResult() : done_(false), status_(0), timeouts_(0)
  {
  }

  // Whether the callback has been invoked.
  bool    done_;
  // Explicitly provided result information.
  int     status_;
  int     timeouts_;
  // Contents of the hostent structure, if provided.
  HostEnt host_;
};

std::ostream &operator<<(std::ostream &os, const HostResult &result);

// C++ wrapper for ares_dns_record_t.
struct AresDnsRecord {
  ~AresDnsRecord()
  {
    ares_dns_record_destroy(dnsrec_);
    dnsrec_ = NULL;
  }

  AresDnsRecord() : dnsrec_(NULL)
  {
  }

  void SetDnsRecord(const ares_dns_record_t *dnsrec)
  {
    if (dnsrec_ != NULL) {
      ares_dns_record_destroy(dnsrec_);
    }
    if (dnsrec == NULL) {
      return;
    }
    dnsrec_ = ares_dns_record_duplicate(dnsrec);
  }

  ares_dns_record_t *dnsrec_ = NULL;
};

std::ostream &operator<<(std::ostream &os, const AresDnsRecord &result);

// Structure that describes the result of an ares_host_callback invocation.
struct QueryResult {
  QueryResult() : done_(false), status_(ARES_SUCCESS), timeouts_(0)
  {
  }

  // Whether the callback has been invoked.
  bool          done_;
  // Explicitly provided result information.
  ares_status_t status_;
  size_t        timeouts_;
  // Contents of the ares_dns_record_t structure if provided
  AresDnsRecord dnsrec_;
};

std::ostream &operator<<(std::ostream &os, const QueryResult &result);

// Structure that describes the result of an ares_callback invocation.
struct SearchResult {
  // Whether the callback has been invoked.
  bool              done_;
  // Explicitly provided result information.
  int               status_;
  int               timeouts_;
  std::vector<byte> data_;
};

std::ostream &operator<<(std::ostream &os, const SearchResult &result);

// Structure that describes the result of an ares_nameinfo_callback invocation.
struct NameInfoResult {
  // Whether the callback has been invoked.
  bool        done_;
  // Explicitly provided result information.
  int         status_;
  int         timeouts_;
  std::string node_;
  std::string service_;
};

std::ostream &operator<<(std::ostream &os, const NameInfoResult &result);

struct AddrInfoDeleter {
  void operator()(ares_addrinfo *ptr)
  {
    if (ptr) {
      ares_freeaddrinfo(ptr);
    }
  }
};

// C++ wrapper for struct ares_addrinfo.
using AddrInfo = std::unique_ptr<ares_addrinfo, AddrInfoDeleter>;

std::ostream &operator<<(std::ostream &os, const AddrInfo &result);

// Structure that describes the result of an ares_addrinfo_callback invocation.
struct AddrInfoResult {
  AddrInfoResult() : done_(false), status_(-1), timeouts_(0)
  {
  }

  // Whether the callback has been invoked.
  bool     done_;
  // Explicitly provided result information.
  int      status_;
  int      timeouts_;
  // Contents of the ares_addrinfo structure, if provided.
  AddrInfo ai_;
};

std::ostream &operator<<(std::ostream &os, const AddrInfoResult &result);

// Standard implementation of ares callbacks that fill out the corresponding
// structures.
void HostCallback(void *data, int status, int timeouts,
                  struct hostent *hostent);
void          QueryCallback(void *data, ares_status_t status, size_t timeouts,
                            const ares_dns_record_t *dnsrec);
void SearchCallback(void *data, int status, int timeouts, unsigned char *abuf,
                    int alen);
void SearchCallbackDnsRec(void *data, ares_status_t status, size_t timeouts,
                          const ares_dns_record_t *dnsrec);
void NameInfoCallback(void *data, int status, int timeouts, char *node,
                      char *service);
void AddrInfoCallback(void *data, int status, int timeouts,
                      struct ares_addrinfo *res);

// Retrieve the name servers used by a channel.
std::string GetNameServers(ares_channel_t *channel);

// RAII class to temporarily create a directory of a given name.
class TransientDir {
public:
  TransientDir(const std::string &dirname);
  ~TransientDir();

private:
  std::string dirname_;
};

// C++ wrapper around tempnam()
std::string TempNam(const char *dir, const char *prefix);

// RAII class to temporarily create file of a given name and contents.
class TransientFile {
public:
  TransientFile(const std::string &filename, const std::string &contents);
  ~TransientFile();

protected:
  std::string filename_;
};

// RAII class for a temporary file with the given contents.
class TempFile : public TransientFile {
public:
  TempFile(const std::string &contents);

  const char *filename() const
  {
    return filename_.c_str();
  }
};

// Set a file's access and modification times to mtime (seconds since epoch).
int SetFileMtime(const char *filename, time_t mtime);

#ifdef _WIN32
extern "C" {

static int setenv(const char *name, const char *value, int overwrite)
{
  char  *buffer;
  size_t buf_size;

  if (name == NULL) {
    return -1;
  }

  if (value == NULL) {
    value = ""; /* For unset */
  }

  if (!overwrite && getenv(name) != NULL) {
    return -1;
  }

  buf_size = strlen(name) + strlen(value) + 1 /* = */ + 1 /* NULL */;
  buffer   = (char *)malloc(buf_size);
  _snprintf(buffer, buf_size, "%s=%s", name, value);
  _putenv(buffer);
  free(buffer);
  return 0;
}

static int unsetenv(const char *name)
{
  return setenv(name, NULL, 1);
}

} /* extern "C" */
#endif

// RAII class for a temporary environment variable value.
class EnvValue {
public:
  EnvValue(const char *name, const char *value) : name_(name), restore_(false)
  {
    char *original = getenv(name);
    if (original) {
      restore_  = true;
      original_ = original;
    }
    setenv(name_.c_str(), value, 1);
  }

  ~EnvValue()
  {
    if (restore_) {
      setenv(name_.c_str(), original_.c_str(), 1);
    } else {
      unsetenv(name_.c_str());
    }
  }

private:
  std::string name_;
  bool        restore_;
  std::string original_;
};


#ifdef HAVE_CONTAINER
// Linux-specific functionality for running code in a container, implemented
// in ares-test-ns.cc
typedef std::function<int(void)>                         VoidToIntFn;
typedef std::vector<std::pair<std::string, std::string>> NameContentList;

class ContainerFilesystem {
public:
  explicit ContainerFilesystem(NameContentList files);
  ~ContainerFilesystem();

  std::string root() const
  {
    return rootdir_;
  }

private:
  void                   EnsureDirExists(const std::string &dir);
  std::string                                 rootdir_;
  std::list<std::string> dirs_;
  std::vector<std::unique_ptr<TransientFile>> files_;
};

int RunInContainer(ContainerFilesystem *fs, const std::string &hostname,
                   const std::string &domainname, VoidToIntFn fn);

#  define ICLASS_NAME(casename, testname) Contained##casename##_##testname
#  define CONTAINED_TEST_F(casename, testname, hostname, domainname, files)   \
    class ICLASS_NAME(casename, testname) : public casename {                 \
    public:                                                                   \
      ICLASS_NAME(casename, testname)()                                       \
      {                                                                       \
      }                                                                       \
      static int InnerTestBody();                                             \
    };                                                                        \
    TEST_F(ICLASS_NAME(casename, testname), _)                                \
    {                                                                         \
      ContainerFilesystem chroot(files);                                      \
      VoidToIntFn         fn(ICLASS_NAME(casename, testname)::InnerTestBody); \
      EXPECT_EQ(0, RunInContainer(&chroot, hostname, domainname, fn));        \
    }                                                                         \
    int ICLASS_NAME(casename, testname)::InnerTestBody()


/* Derived from googletest/include/gtest/gtest-param-test.h, specifically the
 * TEST_P() macro, and some fixes to try to be compatible with different
 * versions. */
#  ifndef GTEST_ATTRIBUTE_UNUSED_
#    define GTEST_ATTRIBUTE_UNUSED_
#  endif
#  ifndef GTEST_INTERNAL_ATTRIBUTE_MAYBE_UNUSED
#    define GTEST_INTERNAL_ATTRIBUTE_MAYBE_UNUSED
#  endif
#  define CONTAINED_TEST_P(test_suite_name, test_name, hostname, domainname, \
                           files)                                            \
    class GTEST_TEST_CLASS_NAME_(test_suite_name, test_name)                 \
      : public test_suite_name {                                             \
    public:                                                                  \
      GTEST_TEST_CLASS_NAME_(test_suite_name, test_name)()                   \
      {                                                                      \
      }                                                                      \
      int InnerTestBody();                                                   \
      void TestBody()                                                        \
      {                                                                      \
        ContainerFilesystem chroot(files);                                   \
        VoidToIntFn         fn = [this](void) -> int {                       \
          ares_reinit(this->channel_);                                       \
          ares_sleep_time(100);                                              \
          return this->InnerTestBody();                                      \
        };                                                                   \
        EXPECT_EQ(0, RunInContainer(&chroot, hostname, domainname, fn));     \
      }                                                                      \
                                                                             \
    private:                                                                 \
      static int AddToRegistry()                                             \
      {                                                                      \
        ::testing::UnitTest::GetInstance()                                   \
          ->parameterized_test_registry()                                    \
          .GetTestSuitePatternHolder<test_suite_name>(                       \
            GTEST_STRINGIFY_(test_suite_name),                               \
            ::testing::internal::CodeLocation(__FILE__, __LINE__))           \
          ->AddTestPattern(                                                  \
            GTEST_STRINGIFY_(test_suite_name), GTEST_STRINGIFY_(test_name),  \
            new ::testing::internal::TestMetaFactory<GTEST_TEST_CLASS_NAME_( \
              test_suite_name, test_name)>(),                                \
            ::testing::internal::CodeLocation(__FILE__, __LINE__));          \
        return 0;                                                            \
      }                                                                      \
      GTEST_INTERNAL_ATTRIBUTE_MAYBE_UNUSED static int                       \
        gtest_registering_dummy_ GTEST_ATTRIBUTE_UNUSED_;                    \
    };                                                                       \
    int GTEST_TEST_CLASS_NAME_(test_suite_name,                              \
                               test_name)::gtest_registering_dummy_ =        \
      GTEST_TEST_CLASS_NAME_(test_suite_name, test_name)::AddToRegistry();   \
    int GTEST_TEST_CLASS_NAME_(test_suite_name, test_name)::InnerTestBody()

#endif

/* Assigns virtual IO functions to a channel. These functions simply call
 * the actual system functions.
 */
class VirtualizeIO {
public:
  VirtualizeIO(ares_channel);
  ~VirtualizeIO();

  static const ares_socket_functions default_functions;

private:
  ares_channel_t *channel_;
};

/*
 * Slightly white-box macro to generate two runs for a given test case:
 * One with no modifications, and one with all IO functions set to use
 * the virtual io structure.
 * Since no magic socket setup or anything is done in the latter case
 * this should probably only be used for test with very vanilla IO
 * requirements.
 */
#define VCLASS_NAME(casename, testname) Virt##casename##_##testname
#define VIRT_NONVIRT_TEST_F(casename, testname)                    \
  class VCLASS_NAME(casename, testname) : public casename {        \
  public:                                                          \
    VCLASS_NAME(casename, testname)()                              \
    {                                                              \
    }                                                              \
    void InnerTestBody();                                          \
  };                                                               \
  GTEST_TEST_(casename, testname, VCLASS_NAME(casename, testname), \
              ::testing::internal::GetTypeId<casename>())          \
  {                                                                \
    InnerTestBody();                                               \
  }                                                                \
  GTEST_TEST_(casename, testname##_virtualized,                    \
              VCLASS_NAME(casename, testname),                     \
              ::testing::internal::GetTypeId<casename>())          \
  {                                                                \
    VirtualizeIO vio(channel_);                                    \
    InnerTestBody();                                               \
  }                                                                \
  void VCLASS_NAME(casename, testname)::InnerTestBody()

}  // namespace test
}  // namespace ares

#endif
