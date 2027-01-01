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

/* Retries, failover and requeue run from the queue dispatch.  Answer, timeout
 * and connection-close processing only record the outcome of a transaction,
 * and the transaction is sent again once that processing has unwound. */

#include "ares-test.h"
#include "dns-proto.h"

#include <algorithm>
#include <functional>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

/* Only for the channel's default socket functions, which the socket log wraps.
 * No internal function is called, so these tests also run with symbol
 * hiding. */
extern "C" {
#include "ares_private.h"
}

namespace ares {
namespace test {

namespace {

/* Nesting depth of the callbacks below.  A callback that runs from inside
 * another one shows up as a depth of 2. */
int g_cb_depth     = 0;
int g_cb_max_depth = 0;

struct RetryResult {
  int                   calls    = 0;
  ares_status_t         status   = ARES_SUCCESS;
  size_t                timeouts = 0;
  /* Run from the callback, after the fields above are filled in */
  std::function<void()> on_done;
};

void RetryCallback(void *arg, ares_status_t status, size_t timeouts,
                   const ares_dns_record_t *dnsrec)
{
  RetryResult          *result  = static_cast<RetryResult *>(arg);
  std::function<void()> on_done = result->on_done;

  (void)dnsrec;
  g_cb_depth++;
  g_cb_max_depth = (std::max)(g_cb_max_depth, g_cb_depth);
  result->calls++;
  result->status   = status;
  result->timeouts = timeouts;
  if (on_done) {
    on_done();
  }
  g_cb_depth--;
}

struct RetryAddrInfoResult {
  int calls  = 0;
  int status = ARES_SUCCESS;
};

void RetryAddrInfoCallback(void *arg, int status, int timeouts,
                           struct ares_addrinfo *ai)
{
  RetryAddrInfoResult *result = static_cast<RetryAddrInfoResult *>(arg);

  (void)timeouts;
  g_cb_depth++;
  g_cb_max_depth = (std::max)(g_cb_max_depth, g_cb_depth);
  result->calls++;
  result->status = status;
  ares_freeaddrinfo(ai);
  g_cb_depth--;
}

std::string Key(const std::string &name, int rrtype)
{
  return name + "/" + std::to_string(rrtype);
}

/* Scripted answers.  Each try of a name gets the next reply on its list,
 * whichever server it reaches, and the last reply repeats.  A NULL reply, or a
 * name with no list, gets no answer.  Also records which server saw each
 * request. */
struct Script {
  void Add(const std::string &name, int rrtype,
           std::vector<const DNSPacket *> replies)
  {
    replies_[Key(name, rrtype)] = replies;
  }

  void OnRequest(MockServer *server, int idx, const std::string &name,
                 int rrtype)
  {
    std::string key = Key(name, rrtype);
    size_t      n   = (size_t)tries[key]++;

    wire.push_back(std::make_pair(key, idx));
    if (on_request) {
      on_request(key);
    }
    const DNSPacket *reply = nullptr;
    if (replies_.count(key) != 0 && !replies_[key].empty()) {
      const std::vector<const DNSPacket *> &list = replies_[key];
      reply = list[(std::min)(n, list.size() - 1)];
    }
    if (reply == nullptr) {
      server->SetReplyData(std::vector<byte>());
    } else if (raw.count(reply) != 0) {
      server->SetReplyData(raw[reply]);
    } else {
      server->SetReply(reply);
    }
  }

  /* Number of requests a name got, over every server */
  int Count(const std::string &name, int rrtype = T_A)
  {
    return tries[Key(name, rrtype)];
  }

  /* Servers that saw a name, in order */
  std::vector<int> Servers(const std::string &name, int rrtype = T_A) const
  {
    std::vector<int> out;
    for (const auto &entry : wire) {
      if (entry.first == Key(name, rrtype)) {
        out.push_back(entry.second);
      }
    }
    return out;
  }

  std::map<std::string, int>                     tries;
  /* What to send instead of a reply on the lists, byte for byte: the server
   * only fills in the query ID, and does not copy the case of the name */
  std::map<const DNSPacket *, std::vector<byte>> raw;
  std::vector<std::pair<std::string, int>>       wire;
  std::function<void(const std::string &)>       on_request;

private:
  std::map<std::string, std::vector<const DNSPacket *>> replies_;
};

/* Socket functions that log what the library does with its sockets.  They
 * can fail one receive, which the library handles as a connection error, and
 * run test code from inside a connect or a send. */
struct SockLog {
  struct ares_socket_functions_ex defaults;
  std::vector<std::string>        events;
  int                             recvs = 0;
  /* Receive to fail with ECONNREFUSED, counting from 1.  0 fails none. */
  int                             fail_recv_at = 0;
  ares_socket_t                   failed_fd    = ARES_SOCKET_BAD;
  /* Number of socket opens, and of sends, to fail with ECONNREFUSED.  A
   * negative number fails all of them. */
  int                             fail_sockets = 0;
  int                             fail_sends   = 0;
  /* Each runs once, from the next connect or send */
  std::function<void()>           on_connect;
  std::function<void()>           on_send;

  std::string Joined() const
  {
    std::string out;
    for (const std::string &event : events) {
      out += event + " ";
    }
    return out;
  }
};

std::string FdEvent(const char *what, ares_socket_t fd)
{
  return std::string(what) + ":" + std::to_string((long long)fd);
}

void SetRefused()
{
#ifdef USE_WINSOCK
  WSASetLastError(WSAECONNREFUSED);
#else
  errno = ECONNREFUSED;
#endif
}

/* Should this call fail?  Counts down a fail_sockets or fail_sends budget. */
bool TakeFailure(int *budget)
{
  if (*budget == 0) {
    return false;
  }
  if (*budget > 0) {
    (*budget)--;
  }
  SetRefused();
  return true;
}

ares_socket_t LogSocket(int domain, int type, int protocol, void *user_data)
{
  SockLog      *log = static_cast<SockLog *>(user_data);
  ares_socket_t fd;

  if (TakeFailure(&log->fail_sockets)) {
    log->events.push_back("socketfail");
    return ARES_SOCKET_BAD;
  }
  fd = log->defaults.asocket(domain, type, protocol, NULL);

  log->events.push_back(FdEvent("socket", fd));
  return fd;
}

int LogClose(ares_socket_t sock, void *user_data)
{
  SockLog *log = static_cast<SockLog *>(user_data);

  log->events.push_back(FdEvent("close", sock));
  return log->defaults.aclose(sock, NULL);
}

int LogConnect(ares_socket_t sock, const struct sockaddr *address,
               ares_socklen_t address_len, unsigned int flags, void *user_data)
{
  SockLog              *log = static_cast<SockLog *>(user_data);
  std::function<void()> hook;

  log->events.push_back(FdEvent("connect", sock));
  hook.swap(log->on_connect);
  if (hook) {
    hook();
  }
  return log->defaults.aconnect(sock, address, address_len, flags, NULL);
}

ares_ssize_t LogRecvfrom(ares_socket_t sock, void *buffer, size_t length,
                         int flags, struct sockaddr *address,
                         ares_socklen_t *address_len, void *user_data)
{
  SockLog *log = static_cast<SockLog *>(user_data);

  log->recvs++;
  log->events.push_back(FdEvent("recv", sock));
  if (log->recvs == log->fail_recv_at) {
    log->failed_fd = sock;
    log->events.push_back(FdEvent("recvfail", sock));
    SetRefused();
    return -1;
  }
  return log->defaults.arecvfrom(sock, buffer, length, flags, address,
                                 address_len, NULL);
}

ares_ssize_t LogSendto(ares_socket_t sock, const void *buffer, size_t length,
                       int flags, const struct sockaddr *address,
                       ares_socklen_t address_len, void *user_data)
{
  SockLog              *log = static_cast<SockLog *>(user_data);
  std::function<void()> hook;
  ares_ssize_t          rv;

  if (TakeFailure(&log->fail_sends)) {
    log->events.push_back(FdEvent("sendfail", sock));
    return -1;
  }
  log->events.push_back(FdEvent("send", sock));
  rv = log->defaults.asendto(sock, buffer, length, flags, address, address_len,
                             NULL);
  hook.swap(log->on_send);
  if (hook) {
    hook();
  }
  return rv;
}

bool StartsWith(const std::string &s, const char *prefix)
{
  return s.compare(0, strlen(prefix), prefix) == 0;
}

/* The connection whose receive failed was closed before anything was opened,
 * connected or sent for the transactions it held: the library did not send
 * from inside the processing of the failure. */
void ExpectNothingSentBeforeClose(const SockLog &log)
{
  ASSERT_NE(ARES_SOCKET_BAD, log.failed_fd);
  auto failed = std::find(log.events.begin(), log.events.end(),
                          FdEvent("recvfail", log.failed_fd));
  ASSERT_NE(log.events.end(), failed) << log.Joined();
  auto closed =
    std::find(failed, log.events.end(), FdEvent("close", log.failed_fd));
  ASSERT_NE(log.events.end(), closed) << log.Joined();
  for (auto it = failed + 1; it != closed; ++it) {
    EXPECT_FALSE(StartsWith(*it, "socket:") || StartsWith(*it, "connect:") ||
                 StartsWith(*it, "send:"))
      << *it << " in " << log.Joined();
  }
}

/* No recovery probes: each would be one more request the server sees */
const int retry_optmask =
  ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES | ARES_OPT_SERVER_FAILOVER;

/* Nothing opened, connected or sent between the first and the last read of
 * the events from \a from on: every answer read in one pass was processed
 * before anything was sent again. */
void ExpectNothingSentBetweenReads(const SockLog &log, size_t from)
{
  size_t first = log.events.size();
  size_t last  = 0;

  for (size_t i = from; i < log.events.size(); i++) {
    if (StartsWith(log.events[i], "recv:")) {
      first = (std::min)(first, i);
      last  = i;
    }
  }
  ASSERT_LT(first, last) << log.Joined();
  for (size_t i = first; i < last; i++) {
    EXPECT_FALSE(StartsWith(log.events[i], "socket:") ||
                 StartsWith(log.events[i], "connect:") ||
                 StartsWith(log.events[i], "send:"))
      << log.events[i] << " in " << log.Joined();
  }
}

struct ares_options *RetryUDPMaxQueries(struct ares_options *opts, int max)
{
  opts->udp_max_queries = max;
  return opts;
}

struct ares_options *RetryOptions(struct ares_options *opts, int tries)
{
  memset(opts, 0, sizeof(*opts));
  opts->timeout                           = 250;
  opts->tries                             = tries;
  opts->server_failover_opts.retry_chance = 0;
  opts->server_failover_opts.retry_delay  = 5000; /* the default */
  return opts;
}

} /* namespace */

class RetryFixture : public MockChannelOptsTest {
public:
  RetryFixture(int count, int family, bool tcp, int udp_max_queries = 0)
    : MockChannelOptsTest(
        count, family, tcp, false,
        RetryUDPMaxQueries(RetryOptions(&opts_, 3), udp_max_queries),
        retry_optmask | ARES_OPT_UDP_MAX_QUERIES),
      family_(family)
  {
    g_cb_depth     = 0;
    g_cb_max_depth = 0;
    for (size_t i = 0; i < servers_.size(); i++) {
      MockServer *server = servers_[i].get();
      int         idx    = (int)i;
      ON_CALL(*servers_[i], OnRequest(testing::_, testing::_))
        .WillByDefault([this, server, idx](const std::string &name, int type) {
          script_.OnRequest(server, idx, name, type);
        });
    }
  }

protected:
  DNSPacket *NewPacket(const std::string &name, int rrtype)
  {
    packets_.push_back(std::unique_ptr<DNSPacket>(new DNSPacket()));
    DNSPacket *p = packets_.back().get();
    p->set_response().set_aa().add_question(new DNSQuestion(name, rrtype));
    return p;
  }

  const DNSPacket *Ok(const std::string &name, int rrtype = T_A)
  {
    static const byte v6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0,
                                 0,    0,    0,    0,    0, 0, 0, 1 };
    DNSPacket        *p      = NewPacket(name, rrtype);
    if (rrtype == T_AAAA) {
      p->add_answer(new DNSAaaaRR(name, 100, v6, sizeof(v6)));
    } else {
      p->add_answer(new DNSARR(name, 100, { 192, 0, 2, 1 }));
    }
    return p;
  }

  const DNSPacket *Rcode(const std::string &name, int rcode, int rrtype = T_A)
  {
    DNSPacket *p = NewPacket(name, rrtype);
    p->set_rcode(rcode);
    return p;
  }

  /* Asks for a retry over TCP, RFC 1035 section 4.2.1 */
  const DNSPacket *Truncated(const std::string &name)
  {
    DNSPacket *p = NewPacket(name, T_A);
    p->set_tc();
    return p;
  }

  /* Truncated in the middle of a record, so it does not parse, but asks for a
   * retry over TCP all the same, RFC 2181 section 9.  The name must have no
   * letters, as the server does not copy their case. */
  const DNSPacket *CutOff(const std::string &name)
  {
    DNSPacket *p = NewPacket(name, T_A);
    p->set_tc().add_answer(new DNSARR(name, 100, { 192, 0, 2, 1 }));
    std::vector<byte> data = p->data();
    data.resize(data.size() - 2);
    script_.raw[p] = data;
    return p;
  }

  /* An answer that does not preserve the case of the name, DNS 0x20: the query
   * is retried over TCP */
  const DNSPacket *CaseNotKept(const std::string &name)
  {
    const DNSPacket *p = Ok(name);
    script_.raw[p]     = p->data();
    return p;
  }

  /* An answer to a client cookie that was not sent: the query is retried over
   * TCP, RFC 7873 section 5.3 */
  const DNSPacket *OtherClientCookie(const std::string &name)
  {
    DNSPacket *p = NewPacket(name, T_A);
    p->add_answer(new DNSARR(name, 100, { 192, 0, 2, 1 }))
      .add_additional(
        new DNSOptRR(0, 0, 0, 1280, server_cookie_, server_cookie_, false));
    return p;
  }

  /* FORMERR without an OPT RR: the server does not understand EDNS, so the
   * query is retried to the same server without it, RFC 6891 section 7 */
  const DNSPacket *NoEdns(const std::string &name)
  {
    return Rcode(name, FORMERR);
  }

  /* BADCOOKIE with a server cookie: resend with that cookie, RFC 7873
   * section 5.3 */
  const DNSPacket *BadCookie(const std::string &name)
  {
    DNSPacket *p = NewPacket(name, T_A);
    p->set_rcode(ARES_RCODE_BADCOOKIE & 0xF)
      .add_additional(new DNSOptRR((ARES_RCODE_BADCOOKIE >> 4) & 0xFF, 0, 0,
                                   1280, {}, server_cookie_, false));
    return p;
  }

  /* An answer carrying the server cookie, as a server that sent one does */
  const DNSPacket *OkWithCookie(const std::string &name)
  {
    DNSPacket *p = NewPacket(name, T_A);
    p->add_answer(new DNSARR(name, 100, { 192, 0, 2, 1 }))
      .add_additional(new DNSOptRR(0, 0, 0, 1280, {}, server_cookie_, false));
    return p;
  }

  void InstallSockLog(SockLog *log)
  {
    struct ares_socket_functions_ex funcs = channel_->sock_funcs;

    log->defaults   = channel_->sock_funcs;
    funcs.asocket   = LogSocket;
    funcs.aclose    = LogClose;
    funcs.aconnect  = LogConnect;
    funcs.arecvfrom = LogRecvfrom;
    funcs.asendto   = LogSendto;
    EXPECT_EQ(ARES_SUCCESS,
              ares_set_socket_functions_ex(channel_, &funcs, log));
  }

  ares_status_t Start(const std::string &name, RetryResult *result)
  {
    return ares_query_dnsrec(channel_, name.c_str(), ARES_CLASS_IN,
                             ARES_REC_TYPE_A, RetryCallback, result, NULL);
  }

  /* Set the queue limits and leave the merging switch as it is.  Only works
   * while the channel is idle. */
  void SetQueueLimits(size_t max_active, size_t max_pending)
  {
    size_t      active;
    size_t      pending;
    ares_bool_t merge;

    ASSERT_EQ(ARES_SUCCESS, ares_get_query_queue_options(channel_, &active,
                                                         &pending, &merge));
    ASSERT_EQ(ARES_SUCCESS, ares_set_query_queue_options(channel_, max_active,
                                                         max_pending, merge));
  }

  /* Let the servers answer everything sent to them so far, without letting
   * the library read any answer. */
  void ServeAll()
  {
    for (;;) {
      std::set<ares_socket_t> serverfds = fds();
      fd_set                  readers;
      struct timeval          tv   = { 0, 50000 };
      int                     nfds = 0;

      FD_ZERO(&readers);
      for (ares_socket_t fd : serverfds) {
        FD_SET(fd, &readers);
        nfds = (std::max)(nfds, (int)fd + 1);
      }
      if (select(nfds, &readers, nullptr, nullptr, &tv) <= 0) {
        return;
      }
      for (ares_socket_t fd : serverfds) {
        if (FD_ISSET(fd, &readers)) {
          ProcessFD(fd);
        }
      }
    }
  }

  /* One ares_process() over every socket that is ready, so all the answers
   * that have arrived are handled in the same pass. */
  void ReadOnce()
  {
    fd_set         readers;
    fd_set         writers;
    struct timeval tv = { 0, 50000 };
    int            nfds;

    FD_ZERO(&readers);
    FD_ZERO(&writers);
    nfds = ares_fds(channel_, &readers, &writers);
    ASSERT_GT(nfds, 0);
    ASSERT_GT(select(nfds, &readers, &writers, nullptr, &tv), 0);
    ares_process(channel_, &readers, &writers);
  }

  /* "addr:port" of a mock server for ares_set_servers_ports_csv() */
  std::string ServerAddr(size_t idx) const
  {
    std::string port = std::to_string(servers_[idx]->udpport());
    return (family_ == AF_INET) ? "127.0.0.1:" + port : "[::1]:" + port;
  }

  Script                                  script_;
  std::vector<std::unique_ptr<DNSPacket>> packets_;
  std::vector<byte> server_cookie_ = { 1, 2, 3, 4, 5, 6, 7, 8 };

private:
  struct ares_options opts_;
  int                 family_;
};

/* One server, UDP and TCP */
class RetryTest : public RetryFixture,
                  public ::testing::WithParamInterface<std::pair<int, bool>> {
public:
  RetryTest() : RetryFixture(1, GetParam().first, GetParam().second)
  {
  }
};

/* One server, UDP */
class RetryUDPTest : public RetryFixture,
                     public ::testing::WithParamInterface<int> {
public:
  RetryUDPTest() : RetryFixture(1, GetParam(), false)
  {
  }
};

/* Three servers, UDP and TCP */
class RetryMultiTest
  : public RetryFixture,
    public ::testing::WithParamInterface<std::pair<int, bool>> {
public:
  RetryMultiTest() : RetryFixture(3, GetParam().first, GetParam().second)
  {
  }
};

/* Three servers, UDP */
class RetryMultiUDPTest : public RetryFixture,
                          public ::testing::WithParamInterface<int> {
public:
  RetryMultiUDPTest() : RetryFixture(3, GetParam(), false)
  {
  }
};

/* AC1: connection close.  The connection is closed before its transaction is
 * sent again, so the resend did not run inside the close. */
TEST_P(RetryTest, ConnectionCloseResendsAfterClose)
{
  SockLog     log;
  RetryResult result;

  script_.Add("a.example", T_A, { Ok("a.example") });
  InstallSockLog(&log);
  log.fail_recv_at = 1;

  EXPECT_EQ(ARES_SUCCESS, Start("a.example", &result));
  Process();

  EXPECT_EQ(1, result.calls);
  EXPECT_EQ(ARES_SUCCESS, result.status);
  EXPECT_EQ(size_t{ 0 }, result.timeouts);
  /* The first try and its resend on a new connection */
  EXPECT_EQ(2, script_.Count("a.example"));
  ExpectNothingSentBeforeClose(log);
}

/* AC1: answer processing.  Each query has a socket of its own, and both
 * answers ask for a retry: SERVFAIL, the EDNS fallback, truncation, BADCOOKIE,
 * or an answer whose name or client cookie is not the one sent.  Both answers
 * are read in one pass, and nothing is sent again until both have been
 * processed.  Sending from inside answer processing sent the first retry before
 * the second socket was read. */
class RetryAnswerTest
  : public RetryFixture,
    public ::testing::WithParamInterface<std::tuple<int, std::string>> {
public:
  RetryAnswerTest() : RetryFixture(1, std::get<0>(GetParam()), false, 1)
  {
  }

protected:
  /* CutOff() needs a name without letters, CaseNotKept() one with so many that
   * DNS 0x20 does not leave them all in lower case. */
  std::string Name(int idx)
  {
    const std::string kind  = std::get<1>(GetParam());
    const std::string label = std::to_string(idx);

    if (kind == "cutoff") {
      return label + ".0-0";
    }
    return label + ".averylongnamesothatdns0x20changesitscase.example";
  }

  void Script(const std::string &name)
  {
    const std::string kind = std::get<1>(GetParam());
    const DNSPacket  *first;
    const DNSPacket  *ok = Ok(name);

    if (kind == "servfail") {
      first = Rcode(name, SERVFAIL);
    } else if (kind == "noedns") {
      first = NoEdns(name);
    } else if (kind == "truncated") {
      first = Truncated(name);
    } else if (kind == "cutoff") {
      first = CutOff(name);
    } else if (kind == "casenotkept") {
      first = CaseNotKept(name);
    } else if (kind == "otherclientcookie") {
      first = OtherClientCookie(name);
    } else {
      first = BadCookie(name);
      ok    = OkWithCookie(name);
    }
    script_.Add(name, T_A, { first, ok });
  }
};

TEST_P(RetryAnswerTest, RetriesAreSentAfterTheReadPass)
{
  SockLog     log;
  RetryResult a;
  RetryResult b;

  Script(Name(1));
  Script(Name(2));
  InstallSockLog(&log);

  EXPECT_EQ(ARES_SUCCESS, Start(Name(1), &a));
  EXPECT_EQ(ARES_SUCCESS, Start(Name(2), &b));
  ServeAll();
  size_t mark = log.events.size();
  ReadOnce();
  ExpectNothingSentBetweenReads(log, mark);
  Process();

  for (RetryResult *r : { &a, &b }) {
    EXPECT_EQ(1, r->calls);
    EXPECT_EQ(ARES_SUCCESS, r->status);
    EXPECT_EQ(size_t{ 0 }, r->timeouts);
  }
  EXPECT_EQ(2, script_.Count(Name(1)));
  EXPECT_EQ(2, script_.Count(Name(2)));
}

/* AC2: a lookup whose every try fails before the call returns reports it as
 * main does: ares_send_dnsrec() and ares_query_dnsrec() return ARES_ETIMEOUT
 * and clear the query ID, and the callback gets the failure. */
static void ExpectEveryTryFailsSynchronously(ares_channel_t *channel,
                                             const char     *name)
{
  unsigned short     qid = 0x5a5a;
  ares_dns_record_t *rec = nullptr;
  RetryResult        sent;
  RetryResult        queried;

  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&rec, 0, ARES_FLAG_RD, ARES_OPCODE_QUERY,
                                   ARES_RCODE_NOERROR));
  ASSERT_EQ(ARES_SUCCESS, ares_dns_record_query_add(rec, name, ARES_REC_TYPE_A,
                                                    ARES_CLASS_IN));
  EXPECT_EQ(ARES_ETIMEOUT,
            ares_send_dnsrec(channel, rec, RetryCallback, &sent, &qid));
  ares_dns_record_destroy(rec);
  EXPECT_EQ(0, qid);
  EXPECT_EQ(1, sent.calls);
  EXPECT_EQ(ARES_ECONNREFUSED, sent.status);

  qid = 0x5a5a;
  EXPECT_EQ(ARES_ETIMEOUT,
            ares_query_dnsrec(channel, name, ARES_CLASS_IN, ARES_REC_TYPE_A,
                              RetryCallback, &queried, &qid));
  EXPECT_EQ(0, qid);
  EXPECT_EQ(1, queried.calls);
  EXPECT_EQ(ARES_ECONNREFUSED, queried.status);
  EXPECT_EQ(size_t{ 0 }, ares_queue_active_queries(channel));
}

TEST_P(RetryTest, EveryTryFailsAtOpen)
{
  SockLog log;

  InstallSockLog(&log);
  log.fail_sockets = -1;
  ExpectEveryTryFailsSynchronously(channel_, "a.example");
  /* tries (3) per lookup */
  EXPECT_EQ(std::vector<std::string>(6, "socketfail"), log.events);
}

TEST_P(RetryUDPTest, EveryTryFailsAtWrite)
{
  SockLog log;

  InstallSockLog(&log);
  log.fail_sends = -1;
  ExpectEveryTryFailsSynchronously(channel_, "a.example");
  EXPECT_EQ(0, script_.Count("a.example"));
}

/* AC2: a waiting query that is promoted and whose every try fails at once
 * ends with the failure, takes no slot afterwards, and lets the queue go on. */
TEST_P(RetryUDPTest, PromotedQueryEveryTryFailsAtWrite)
{
  SockLog     log;
  RetryResult a;
  RetryResult b;
  RetryResult c;

  SetQueueLimits(1, 0);
  script_.Add("a.example", T_A, { Ok("a.example") });
  script_.Add("c.example", T_A, { Ok("c.example") });
  InstallSockLog(&log);
  /* b is promoted once a's callback has run: every write fails from then
   * on, until c's first try. */
  a.on_done = [&log]() { log.fail_sends = 3; };

  EXPECT_EQ(ARES_SUCCESS, Start("a.example", &a));
  EXPECT_EQ(ARES_SUCCESS, Start("b.example", &b));
  EXPECT_EQ(ARES_SUCCESS, Start("c.example", &c));
  Process();

  EXPECT_EQ(1, a.calls);
  EXPECT_EQ(ARES_SUCCESS, a.status);
  EXPECT_EQ(1, b.calls);
  EXPECT_EQ(ARES_ECONNREFUSED, b.status);
  EXPECT_EQ(size_t{ 0 }, b.timeouts);
  EXPECT_EQ(0, script_.Count("b.example"));
  EXPECT_EQ(1, c.calls);
  EXPECT_EQ(ARES_SUCCESS, c.status);
  EXPECT_EQ(size_t{ 0 }, ares_queue_active_queries(channel_));
}

/* AC2: when a later try succeeds before the call returns, the lookup is on
 * the wire: ARES_SUCCESS and the query ID it went out with, as on main. */
TEST_P(RetryTest, FirstTryFailsAtOpen)
{
  SockLog        log;
  RetryResult    result;
  unsigned short qid = 0;

  script_.Add("a.example", T_A, { Ok("a.example") });
  InstallSockLog(&log);
  log.fail_sockets = 1;

  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "a.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, RetryCallback, &result, &qid));
  EXPECT_NE(0, qid);
  EXPECT_EQ(0, result.calls);
  Process();

  EXPECT_EQ(1, result.calls);
  EXPECT_EQ(ARES_SUCCESS, result.status);
  EXPECT_EQ(1, script_.Count("a.example"));
}

/* AC2: failover order across three servers matches main.  Each SERVFAIL marks
 * its server failed, so every try goes to the next server: the one with the
 * fewest failures, then the one that failed longest ago. */
TEST_P(RetryMultiTest, FailoverOrderAcrossThreeServers)
{
  RetryResult result;

  script_.Add("fo.example", T_A, { Rcode("fo.example", SERVFAIL) });

  EXPECT_EQ(ARES_SUCCESS, Start("fo.example", &result));
  Process();

  EXPECT_EQ(1, result.calls);
  EXPECT_EQ(ARES_ESERVFAIL, result.status);
  EXPECT_EQ(size_t{ 0 }, result.timeouts);
  /* tries (3) times the number of servers */
  EXPECT_EQ(std::vector<int>({ 0, 1, 2, 0, 1, 2, 0, 1, 2 }),
            script_.Servers("fo.example"));
}

/* AC2: a timeout fails over to the next server and counts as a timeout */
TEST_P(RetryMultiTest, TimeoutFailsOverToNextServer)
{
  RetryResult result;

  /* The first try gets no answer */
  script_.Add("to.example", T_A, { nullptr, Ok("to.example") });

  EXPECT_EQ(ARES_SUCCESS, Start("to.example", &result));
  Process();

  EXPECT_EQ(1, result.calls);
  EXPECT_EQ(ARES_SUCCESS, result.status);
  EXPECT_EQ(size_t{ 1 }, result.timeouts);
  EXPECT_EQ(std::vector<int>({ 0, 1 }), script_.Servers("to.example"));
}

/* AC3: with the active limit reached and the pending limit full, a
 * transaction that is told to retry keeps its slot.  It goes back on the wire
 * at once, ahead of the waiting one, and does not take the waiting one's
 * place in the pending queue. */
TEST_P(RetryTest, RetryKeepsSlotWithQueueFull)
{
  RetryResult a;
  RetryResult b;

  SetQueueLimits(1, 1);
  script_.Add("a.example", T_A,
              { Rcode("a.example", SERVFAIL), Ok("a.example") });
  script_.Add("b.example", T_A, { Ok("b.example") });
  script_.on_request = [&a](const std::string &key) {
    if (key == Key("b.example", T_A)) {
      EXPECT_EQ(1, a.calls);
    }
  };

  EXPECT_EQ(ARES_SUCCESS, Start("a.example", &a));
  EXPECT_EQ(ARES_SUCCESS, Start("b.example", &b));
  Process();

  EXPECT_EQ(1, a.calls);
  EXPECT_EQ(ARES_SUCCESS, a.status);
  EXPECT_EQ(size_t{ 0 }, a.timeouts);
  EXPECT_EQ(1, b.calls);
  EXPECT_EQ(ARES_SUCCESS, b.status);
  std::vector<std::string> order;
  for (const auto &entry : script_.wire) {
    order.push_back(entry.first);
  }
  EXPECT_EQ(
    std::vector<std::string>(
      { Key("a.example", T_A), Key("a.example", T_A), Key("b.example", T_A) }),
    order);
}

/* AC3: the same for a transaction requeued by a connection close */
TEST_P(RetryTest, RequeueKeepsSlotWithQueueFull)
{
  SockLog     log;
  RetryResult a;
  RetryResult b;

  SetQueueLimits(1, 1);
  script_.Add("a.example", T_A, { Ok("a.example") });
  script_.Add("b.example", T_A, { Ok("b.example") });
  InstallSockLog(&log);
  log.fail_recv_at = 1;

  EXPECT_EQ(ARES_SUCCESS, Start("a.example", &a));
  EXPECT_EQ(ARES_SUCCESS, Start("b.example", &b));
  Process();

  EXPECT_EQ(1, a.calls);
  EXPECT_EQ(ARES_SUCCESS, a.status);
  EXPECT_EQ(1, b.calls);
  EXPECT_EQ(ARES_SUCCESS, b.status);
  std::vector<std::string> order;
  for (const auto &entry : script_.wire) {
    order.push_back(entry.first);
  }
  EXPECT_EQ(
    std::vector<std::string>(
      { Key("a.example", T_A), Key("a.example", T_A), Key("b.example", T_A) }),
    order);
}

/* AC4: during a retry storm, a callback cancels every other request.  Each
 * callback runs once, none from inside another. */
TEST_P(RetryMultiTest, StormCancelFromCallback)
{
  std::vector<RetryResult> storm(8);
  RetryResult              trigger;

  for (size_t i = 0; i < storm.size(); i++) {
    std::string name = "s" + std::to_string(i) + ".example";
    script_.Add(name, T_A, { Rcode(name, SERVFAIL) });
  }
  script_.Add("trigger.example", T_A, { Ok("trigger.example") });
  trigger.on_done = [this]() { ares_cancel(channel_); };

  for (size_t i = 0; i < storm.size(); i++) {
    EXPECT_EQ(ARES_SUCCESS,
              Start("s" + std::to_string(i) + ".example", &storm[i]));
  }
  EXPECT_EQ(ARES_SUCCESS, Start("trigger.example", &trigger));
  Process();

  EXPECT_EQ(1, trigger.calls);
  EXPECT_EQ(ARES_SUCCESS, trigger.status);
  for (const RetryResult &r : storm) {
    EXPECT_EQ(1, r.calls);
    EXPECT_EQ(ARES_ECANCELLED, r.status);
  }
  EXPECT_EQ(1, g_cb_max_depth);
  EXPECT_EQ(size_t{ 0 }, ares_queue_active_queries(channel_));
}

/* AC4: callbacks that start a new lookup while other requests are still
 * retrying.  Request i is answered after i failed tries. */
TEST_P(RetryMultiTest, StormResubmitFromCallback)
{
  std::vector<RetryResult> storm(8);
  std::vector<RetryResult> again(8);

  for (size_t i = 0; i < storm.size(); i++) {
    std::string                    name = "s" + std::to_string(i) + ".example";
    std::string                    re   = "re-" + name;
    std::vector<const DNSPacket *> replies;
    for (size_t j = 0; j < i; j++) {
      replies.push_back(Rcode(name, SERVFAIL));
    }
    replies.push_back(Ok(name));
    script_.Add(name, T_A, replies);
    script_.Add(re, T_A, { Ok(re) });
    RetryResult *next = &again[i];
    storm[i].on_done  = [this, re, next]() {
      EXPECT_EQ(ARES_SUCCESS, Start(re, next));
    };
  }

  for (size_t i = 0; i < storm.size(); i++) {
    EXPECT_EQ(ARES_SUCCESS,
              Start("s" + std::to_string(i) + ".example", &storm[i]));
  }
  Process();

  for (size_t i = 0; i < storm.size(); i++) {
    std::string name = "s" + std::to_string(i) + ".example";
    EXPECT_EQ(1, storm[i].calls) << name;
    EXPECT_EQ(ARES_SUCCESS, storm[i].status) << name;
    EXPECT_EQ(size_t{ 0 }, storm[i].timeouts) << name;
    EXPECT_EQ((int)i + 1, script_.Count(name)) << name;
    EXPECT_EQ(1, again[i].calls) << name;
    EXPECT_EQ(ARES_SUCCESS, again[i].status) << name;
  }
  EXPECT_EQ(1, g_cb_max_depth);
}

/* AC4: ares_destroy() while requests are retrying ends each exactly once.  A
 * callback that starts its lookup again is refused with ARES_EDESTRUCTION, and
 * the lookup it starts from that refusal is refused without a callback, see
 * ares_destroy(3). */
TEST_P(RetryMultiTest, StormDestroy)
{
  std::vector<RetryResult> storm(8);
  int                      seen = 0;

  for (size_t i = 0; i < storm.size(); i++) {
    std::string name = "s" + std::to_string(i) + ".example";
    script_.Add(name, T_A, { Rcode(name, SERVFAIL) });
    RetryResult *r   = &storm[i];
    storm[i].on_done = [this, name, r]() {
      EXPECT_EQ(ARES_EDESTRUCTION, Start(name, r));
    };
  }
  script_.on_request = [&seen](const std::string &) { seen++; };

  for (size_t i = 0; i < storm.size(); i++) {
    EXPECT_EQ(ARES_SUCCESS,
              Start("s" + std::to_string(i) + ".example", &storm[i]));
  }

  /* Run until every request has been sent again at least once, then destroy
   * the channel with retries on the wire and answers unread. */
  while (seen < 2 * (int)storm.size()) {
    fd_set         readers;
    fd_set         writers;
    struct timeval tv;
    int            nfds;

    FD_ZERO(&readers);
    FD_ZERO(&writers);
    nfds = ares_fds(channel_, &readers, &writers);
    for (ares_socket_t fd : fds()) {
      FD_SET(fd, &readers);
      nfds = (std::max)(nfds, (int)fd + 1);
    }
    ASSERT_NE(nullptr, ares_timeout(channel_, nullptr, &tv));
    if (select(nfds, &readers, &writers, nullptr, &tv) < 0) {
      continue;
    }
    for (ares_socket_t fd : fds()) {
      if (FD_ISSET(fd, &readers)) {
        ProcessFD(fd);
        FD_CLR(fd, &readers);
      }
    }
    ares_process(channel_, &readers, &writers);
  }

  ares_destroy(channel_);
  channel_ = nullptr;

  for (const RetryResult &r : storm) {
    /* The request, then the refusal of the one started again */
    EXPECT_EQ(2, r.calls);
    EXPECT_EQ(ARES_EDESTRUCTION, r.status);
  }
  EXPECT_EQ(1, g_cb_max_depth);
}

/* AC4, getaddrinfo: a lookup with A and AAAA both retrying is cancelled from
 * another lookup's callback, and its callback runs once. */
TEST_P(RetryMultiTest, AddrInfoStormCancelFromCallback)
{
  RetryAddrInfoResult        gai;
  RetryResult                trigger;
  struct ares_addrinfo_hints hints;

  script_.Add("gai.example", T_A, { Rcode("gai.example", SERVFAIL) });
  script_.Add("gai.example", T_AAAA,
              { Rcode("gai.example", SERVFAIL, T_AAAA) });
  script_.Add("trigger.example", T_A, { Ok("trigger.example") });
  trigger.on_done = [this]() { ares_cancel(channel_); };

  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_flags  = ARES_AI_NOSORT;
  ares_getaddrinfo(channel_, "gai.example", NULL, &hints, RetryAddrInfoCallback,
                   &gai);
  EXPECT_EQ(ARES_SUCCESS, Start("trigger.example", &trigger));
  Process();

  EXPECT_EQ(1, trigger.calls);
  EXPECT_EQ(1, gai.calls);
  EXPECT_EQ(ARES_ECANCELLED, gai.status);
  EXPECT_EQ(1, g_cb_max_depth);
}

/* AC4: a failed send closes the connection and so ends another lookup, on its
 * last try.  Its callback cancels while the query whose send failed is live
 * again on a new connection. */
TEST_P(RetryUDPTest, CancelFromCallbackAfterFailedSendOfSibling)
{
  SockLog     log;
  RetryResult last_try;
  RetryResult sibling;
  size_t      active = 0;
  std::string last_event;

  script_.Add(
    "a.example", T_A,
    { Rcode("a.example", SERVFAIL), Rcode("a.example", SERVFAIL), nullptr });
  InstallSockLog(&log);

  EXPECT_EQ(ARES_SUCCESS, Start("a.example", &last_try));
  for (int i = 0; i < 2; i++) {
    ServeAll();
    ReadOnce();
  }
  ServeAll();
  EXPECT_EQ(3, script_.Count("a.example"));
  EXPECT_EQ(0, last_try.calls);

  last_try.on_done = [this, &log, &active, &last_event]() {
    active     = ares_queue_active_queries(channel_);
    last_event = log.events.back();
    ares_cancel(channel_);
  };
  log.fail_sends = 1;
  EXPECT_EQ(ARES_SUCCESS, Start("b.example", &sibling));

  EXPECT_EQ(size_t{ 1 }, active);
  EXPECT_TRUE(StartsWith(last_event, "send:")) << log.Joined();
  EXPECT_EQ(1, last_try.calls);
  EXPECT_EQ(ARES_ECONNREFUSED, last_try.status);
  EXPECT_EQ(1, sibling.calls);
  EXPECT_EQ(ARES_ECANCELLED, sibling.status);
  EXPECT_EQ(1, g_cb_max_depth);
  EXPECT_EQ(size_t{ 0 }, ares_queue_active_queries(channel_));
}

/* AC5: a transaction freed by a reentrant call is never sent again.  Two
 * transactions lose their connection in the same pass.  Opening the
 * connection for the first resend runs the application's connect function,
 * which cancels both: neither goes on the wire again, and each callback runs
 * once. */
TEST_P(RetryUDPTest, CancelDuringResendFreesPendingRetries)
{
  SockLog     log;
  RetryResult a;
  RetryResult b;

  script_.Add("a.example", T_A, { Ok("a.example") });
  script_.Add("b.example", T_A, { Ok("b.example") });
  InstallSockLog(&log);

  EXPECT_EQ(ARES_SUCCESS, Start("a.example", &a));
  EXPECT_EQ(ARES_SUCCESS, Start("b.example", &b));
  ServeAll();
  EXPECT_EQ(1, script_.Count("a.example"));
  EXPECT_EQ(1, script_.Count("b.example"));

  log.fail_recv_at = log.recvs + 1;
  log.on_connect   = [this]() { ares_cancel(channel_); };
  ReadOnce();

  EXPECT_EQ(1, a.calls);
  EXPECT_EQ(ARES_ECANCELLED, a.status);
  EXPECT_EQ(1, b.calls);
  EXPECT_EQ(ARES_ECANCELLED, b.status);
  EXPECT_FALSE(log.on_connect) << log.Joined();
  ServeAll();
  EXPECT_EQ(1, script_.Count("a.example"));
  EXPECT_EQ(1, script_.Count("b.example"));
  EXPECT_EQ(1, g_cb_max_depth);
}

/* AC5: as above, and the connect function also starts a new lookup, which
 * can be handed a query ID the cancelled transactions held.  Only the new
 * lookup goes on the wire. */
TEST_P(RetryUDPTest, ReplacedTransactionIsNotResent)
{
  SockLog     log;
  RetryResult a;
  RetryResult b;
  RetryResult c;

  script_.Add("a.example", T_A, { Ok("a.example") });
  script_.Add("b.example", T_A, { Ok("b.example") });
  script_.Add("c.example", T_A, { Ok("c.example") });
  InstallSockLog(&log);

  EXPECT_EQ(ARES_SUCCESS, Start("a.example", &a));
  EXPECT_EQ(ARES_SUCCESS, Start("b.example", &b));
  ServeAll();

  log.fail_recv_at = log.recvs + 1;
  log.on_connect   = [this, &c]() {
    ares_cancel(channel_);
    EXPECT_EQ(ARES_SUCCESS, Start("c.example", &c));
  };
  ReadOnce();
  Process();

  EXPECT_EQ(1, a.calls);
  EXPECT_EQ(ARES_ECANCELLED, a.status);
  EXPECT_EQ(1, b.calls);
  EXPECT_EQ(ARES_ECANCELLED, b.status);
  EXPECT_EQ(1, c.calls);
  EXPECT_EQ(ARES_SUCCESS, c.status);
  EXPECT_EQ(1, script_.Count("a.example"));
  EXPECT_EQ(1, script_.Count("b.example"));
  EXPECT_EQ(1, script_.Count("c.example"));
}

/* A query that waits to be sent again still counts as active.  Two queries lose
 * their connection in the same pass, and the first resend runs the
 * application's connect function while the second still waits. */
TEST_P(RetryUDPTest, QueriesWaitingForResendCount)
{
  SockLog     log;
  RetryResult a;
  RetryResult b;
  size_t      seen = 0;

  script_.Add("a.example", T_A, { Ok("a.example") });
  script_.Add("b.example", T_A, { Ok("b.example") });
  InstallSockLog(&log);

  EXPECT_EQ(ARES_SUCCESS, Start("a.example", &a));
  EXPECT_EQ(ARES_SUCCESS, Start("b.example", &b));
  ServeAll();

  log.fail_recv_at = log.recvs + 1;
  log.on_connect   = [this, &seen]() {
    seen = ares_queue_active_queries(channel_);
  };
  ReadOnce();
  EXPECT_FALSE(log.on_connect) << log.Joined();
  EXPECT_EQ(size_t{ 2 }, seen);
  EXPECT_EQ(size_t{ 2 }, ares_queue_active_queries(channel_));
  Process();

  EXPECT_EQ(1, a.calls);
  EXPECT_EQ(ARES_SUCCESS, a.status);
  EXPECT_EQ(1, b.calls);
  EXPECT_EQ(ARES_SUCCESS, b.status);
  EXPECT_EQ(size_t{ 0 }, ares_queue_active_queries(channel_));
}

/* AC5: a server list change while retries are pending.  Two transactions are
 * told to retry to the same server (the EDNS fallback) in one pass.  Sending
 * the first runs the application's send function, which removes that server.
 * The second is revalidated and goes to the remaining server instead of the
 * removed one. */
TEST_P(RetryMultiUDPTest, ServerChangeDuringResend)
{
  SockLog     log;
  RetryResult a;
  RetryResult b;

  script_.Add("a.example", T_A, { NoEdns("a.example"), Ok("a.example") });
  script_.Add("b.example", T_A, { NoEdns("b.example"), Ok("b.example") });
  InstallSockLog(&log);

  EXPECT_EQ(ARES_SUCCESS, Start("a.example", &a));
  EXPECT_EQ(ARES_SUCCESS, Start("b.example", &b));
  ServeAll();
  EXPECT_EQ(std::vector<int>({ 0 }), script_.Servers("a.example"));
  EXPECT_EQ(std::vector<int>({ 0 }), script_.Servers("b.example"));

  std::string remaining = ServerAddr(1);
  log.on_send           = [this, remaining]() {
    EXPECT_EQ(ARES_SUCCESS,
              ares_set_servers_ports_csv(channel_, remaining.c_str()));
  };
  ReadOnce();
  Process();

  EXPECT_EQ(1, a.calls);
  EXPECT_EQ(ARES_SUCCESS, a.status);
  EXPECT_EQ(1, b.calls);
  EXPECT_EQ(ARES_SUCCESS, b.status);
  /* The one sent first went out to the removed server once more, from the
   * send that removed it, then to the remaining server.  The other was never
   * sent to the removed server again. */
  std::vector<std::vector<int>> seen = { script_.Servers("a.example"),
                                         script_.Servers("b.example") };
  std::sort(seen.begin(), seen.end());
  EXPECT_EQ(std::vector<int>({ 0, 0, 1 }), seen[0]);
  EXPECT_EQ(std::vector<int>({ 0, 1 }), seen[1]);
}

#ifdef CARES_THREADS
class RetryEventThreadTest
  : public MockEventThreadOptsTest,
    public ::testing::WithParamInterface<std::pair<int, bool>> {
public:
  RetryEventThreadTest()
    : MockEventThreadOptsTest(3, ARES_EVSYS_DEFAULT, GetParam().first,
                              GetParam().second, RetryOptions(&opts_, 3),
                              retry_optmask)
  {
    g_cb_depth     = 0;
    g_cb_max_depth = 0;
  }

private:
  struct ares_options opts_;
};

/* AC4 with the event thread: a callback cancels during a retry storm */
TEST_P(RetryEventThreadTest, StormCancelFromCallback)
{
  std::vector<DNSPacket>   servfail(8);
  std::vector<RetryResult> storm(8);
  DNSPacket                ok;
  RetryResult              trigger;

  for (size_t i = 0; i < storm.size(); i++) {
    servfail[i].set_response().set_aa().set_rcode(SERVFAIL).add_question(
      new DNSQuestion("s" + std::to_string(i) + ".example", T_A));
  }
  ok.set_response()
    .set_aa()
    .add_question(new DNSQuestion("trigger.example", T_A))
    .add_answer(new DNSARR("trigger.example", 100, { 192, 0, 2, 1 }));
  for (auto &server : servers_) {
    MockServer *srv = server.get();
    ON_CALL(*server, OnRequest(testing::_, T_A))
      .WillByDefault([srv, &servfail, &ok](const std::string &name, int) {
        if (name == "trigger.example") {
          srv->SetReply(&ok);
          return;
        }
        srv->SetReply(&servfail[(size_t)(name[1] - '0')]);
      });
  }
  trigger.on_done = [this]() { ares_cancel(channel_); };

  for (size_t i = 0; i < storm.size(); i++) {
    std::string name = "s" + std::to_string(i) + ".example";
    EXPECT_EQ(ARES_SUCCESS, ares_query_dnsrec(channel_, name.c_str(),
                                              ARES_CLASS_IN, ARES_REC_TYPE_A,
                                              RetryCallback, &storm[i], NULL));
  }
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "trigger.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, RetryCallback, &trigger, NULL));
  Process();

  EXPECT_EQ(1, trigger.calls);
  EXPECT_EQ(ARES_SUCCESS, trigger.status);
  for (const RetryResult &r : storm) {
    EXPECT_EQ(1, r.calls);
    EXPECT_EQ(ARES_ECANCELLED, r.status);
  }
  EXPECT_EQ(1, g_cb_max_depth);
}

INSTANTIATE_TEST_SUITE_P(AddressFamilies, RetryEventThreadTest,
                         ::testing::ValuesIn(ares::test::families_modes),
                         PrintFamilyMode);
#endif

INSTANTIATE_TEST_SUITE_P(AddressFamilies, RetryTest,
                         ::testing::ValuesIn(ares::test::families_modes),
                         PrintFamilyMode);
INSTANTIATE_TEST_SUITE_P(AddressFamilies, RetryUDPTest,
                         ::testing::ValuesIn(ares::test::families),
                         PrintFamily);
INSTANTIATE_TEST_SUITE_P(AddressFamilies, RetryMultiTest,
                         ::testing::ValuesIn(ares::test::families_modes),
                         PrintFamilyMode);
INSTANTIATE_TEST_SUITE_P(AddressFamilies, RetryMultiUDPTest,
                         ::testing::ValuesIn(ares::test::families),
                         PrintFamily);
INSTANTIATE_TEST_SUITE_P(
  AddressFamilies, RetryAnswerTest,
  ::testing::Combine(::testing::ValuesIn(ares::test::families),
                     ::testing::Values("servfail", "noedns", "truncated",
                                       "badcookie", "cutoff", "casenotkept",
                                       "otherclientcookie")),
  [](const testing::TestParamInfo<std::tuple<int, std::string>> &info) {
    return std::string(std::get<0>(info.param) == AF_INET ? "ipv4" : "ipv6") +
           "_" + std::get<1>(info.param);
  });

} /* namespace test */
} /* namespace ares */
