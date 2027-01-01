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

/* Outstanding work: ares_queue_active_queries() counts queries, and
 * ares_queue_wait_empty() waits for whole lookups, across the steps of
 * composite ones.  Also the priority of the next transaction of a lookup in
 * progress under the active limit. */

#include "ares-test.h"
#include "dns-proto.h"

#include <atomic>
#include <chrono>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <vector>

extern "C" {
#include "ares_private.h"
}

namespace ares {
namespace test {

namespace {

/* Outcome of one lookup, whatever its callback type */
struct Outcome {
  int                   calls  = 0;
  int                   status = -1;
  /* Run from the callback, after the fields above are filled in */
  std::function<void()> on_done;
};

void Finish(void *arg, int status)
{
  Outcome              *outcome = static_cast<Outcome *>(arg);
  std::function<void()> on_done = outcome->on_done;

  outcome->calls++;
  outcome->status = status;
  if (on_done) {
    on_done();
  }
}

void DnsrecCallback(void *arg, ares_status_t status, size_t timeouts,
                    const ares_dns_record_t *dnsrec)
{
  (void)timeouts;
  (void)dnsrec;
  Finish(arg, (int)status);
}

void SearchCb(void *arg, int status, int timeouts, unsigned char *abuf,
              int alen)
{
  (void)timeouts;
  (void)abuf;
  (void)alen;
  Finish(arg, status);
}

void AddrInfoCb(void *arg, int status, int timeouts, struct ares_addrinfo *res)
{
  (void)timeouts;
  if (res != nullptr) {
    ares_freeaddrinfo(res);
  }
  Finish(arg, status);
}

void HostCb(void *arg, int status, int timeouts, struct hostent *hostent)
{
  (void)timeouts;
  (void)hostent;
  Finish(arg, status);
}

void ExpectOutcome(const Outcome &outcome, int status)
{
  EXPECT_EQ(1, outcome.calls);
  EXPECT_EQ(status, outcome.status);
}

/* Set the queue limits and leave the merging switch as it is.  Only works while
 * the channel is idle. */
void SetQueueLimits(ares_channel_t *channel, size_t max_active,
                    size_t max_pending)
{
  size_t      active;
  size_t      pending;
  ares_bool_t merge;

  ASSERT_EQ(ARES_SUCCESS,
            ares_get_query_queue_options(channel, &active, &pending, &merge));
  ASSERT_EQ(ARES_SUCCESS, ares_set_query_queue_options(channel, max_active,
                                                       max_pending, merge));
}

/* Between calls, the count is 0 exactly when ares_queue_wait_empty() has
 * nothing to wait for, as no test here has a recovery probe.  With no time to
 * wait it only reports that. */
void ExpectIdle(ares_channel_t *channel, bool idle)
{
  EXPECT_EQ(idle, ares_queue_active_queries(channel) == 0);
  if (ares_threadsafety()) {
    EXPECT_EQ(idle ? ARES_SUCCESS : ARES_ETIMEOUT,
              ares_queue_wait_empty(channel, 0));
  }
}

/* What a callback sees of the outstanding work */
struct Seen {
  std::vector<size_t> queries;
  /* Lookups that ares_queue_wait_empty() would wait for */
  std::vector<size_t> lookups;

  void Record(ares_channel_t *channel)
  {
    queries.push_back(ares_queue_active_queries(channel));
#ifndef CARES_SYMBOL_HIDING
    lookups.push_back(ares_request_num_app(channel));
#endif
  }

  void Expect(const std::vector<size_t> &want_queries,
              const std::vector<size_t> &want_lookups) const
  {
    EXPECT_EQ(want_queries, queries);
#ifndef CARES_SYMBOL_HIDING
    EXPECT_EQ(want_lookups, lookups);
#else
    (void)want_lookups;
#endif
  }
};

/* Answers each query by script and records the order in which queries reach
 * the server, as "name/TYPE".  A query without a script gets an answer. */
class Wire {
public:
  enum Kind {
    ANSWER,
    NAME_ERROR,
    SILENT
  };

  explicit Wire(MockServer *server) : server_(server)
  {
  }

  /* Replies to the next queries for name/type, in order */
  void Script(const std::string &key, const std::vector<Kind> &kinds)
  {
    script_[key] = std::deque<Kind>(kinds.begin(), kinds.end());
  }

  void OnRequest(const std::string &name, int rrtype)
  {
    std::string key  = name + "/" + RRTypeToString(rrtype);
    Kind        kind = ANSWER;

    log.push_back(key);
    if (hook) {
      hook(key);
    }

    if (!script_[key].empty()) {
      kind = script_[key].front();
      script_[key].pop_front();
    }
    if (kind == SILENT) {
      server_->SetReplyData(std::vector<byte>());
      return;
    }

    std::unique_ptr<DNSPacket> reply(new DNSPacket());
    reply->set_response().set_aa().add_question(new DNSQuestion(name, rrtype));
    if (kind == NAME_ERROR) {
      reply->set_rcode(NXDOMAIN);
    } else if (rrtype == T_AAAA) {
      reply->add_answer(new DNSAaaaRR(
        name, 60,
        { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }));
    } else if (rrtype == T_PTR) {
      reply->add_answer(new DNSPtrRR(name, 60, "host.example"));
    } else {
      reply->add_answer(new DNSARR(name, 60, { 192, 0, 2, 1 }));
    }
    server_->SetReply(reply.get());
    replies_.push_back(std::move(reply));
  }

  std::vector<std::string>                 log;
  /* Run for each query that reaches the server, before it is answered */
  std::function<void(const std::string &)> hook;

private:
  MockServer                             *server_;
  std::map<std::string, std::deque<Kind>> script_;
  std::vector<std::unique_ptr<DNSPacket>> replies_;
};

char  first_domain[]  = "first.com";
char  second_domain[] = "second.org";
char *domains[]       = { first_domain, second_domain };

/* Search domains first.com and second.org.  No query cache, so each lookup
 * reaches the server, and a long timeout, so a query without an answer stays
 * on the wire until the test cancels it. */
struct ares_options *CountsOptions(struct ares_options *opts, char *lookups)
{
  memset(opts, 0, sizeof(*opts));
  opts->timeout        = 5000;
  opts->tries          = 1;
  opts->domains        = domains;
  opts->ndomains       = 2;
  opts->qcache_max_ttl = 0;
  opts->lookups        = lookups;
  return opts;
}

const int counts_optmask = ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES |
                           ARES_OPT_DOMAINS | ARES_OPT_QUERY_CACHE |
                           ARES_OPT_LOOKUPS;

char      dns_only[]  = "b";
char      dns_twice[] = "bb";

/* Waits for the channel to be empty on a thread of its own, and records
 * whether the lookups were all delivered when it woke */
class Waiter {
public:
  Waiter(ares_channel_t *channel, const std::atomic<bool> *delivered)
    : channel_(channel), delivered_(delivered)
  {
  }

  ~Waiter()
  {
    Join();
  }

  void Start()
  {
    thread_ = std::thread([this]() {
      status_              = ares_queue_wait_empty(channel_, 10000);
      delivered_at_return_ = delivered_->load();
      returned_            = true;
    });
    /* Let it block before the lookup makes progress */
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }

  void Join()
  {
    if (thread_.joinable()) {
      thread_.join();
    }
  }

  bool returned() const
  {
    return returned_.load();
  }

  ares_status_t status() const
  {
    return status_.load();
  }

  bool delivered_at_return() const
  {
    return delivered_at_return_.load();
  }

private:
  ares_channel_t            *channel_;
  const std::atomic<bool>   *delivered_;
  std::thread                thread_;
  std::atomic<ares_status_t> status_{ ARES_ENOTIMP };
  std::atomic<bool>          returned_{ false };
  std::atomic<bool>          delivered_at_return_{ false };
};

} /* namespace */

class CountsOptsTest
  : public MockChannelOptsTest,
    public ::testing::WithParamInterface<std::pair<int, bool>> {
public:
  explicit CountsOptsTest(char *lookups)
    : MockChannelOptsTest(1, GetParam().first, GetParam().second, false,
                          CountsOptions(&opts_, lookups), counts_optmask),
      wire_(&server_)
  {
    EXPECT_CALL(server_, OnRequest(testing::_, testing::_))
      .WillRepeatedly([this](const std::string &name, int rrtype) {
        wire_.OnRequest(name, rrtype);
      });
  }

protected:
  /* Run the channel and the server until done() holds, at most 5 seconds */
  void ServeUntil(const std::function<bool()> &done)
  {
    auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(5000);

    while (!done() && std::chrono::steady_clock::now() < deadline) {
      fd_set                  readers;
      fd_set                  writers;
      struct timeval          tv = { 0, 20000 };
      std::set<ares_socket_t> serverfds;
      int                     nfds;

      FD_ZERO(&readers);
      FD_ZERO(&writers);
      nfds      = ares_fds(channel_, &readers, &writers);
      serverfds = fds();
      for (ares_socket_t fd : serverfds) {
        FD_SET(fd, &readers);
        if ((int)fd >= nfds) {
          nfds = (int)fd + 1;
        }
      }
      select(nfds, &readers, &writers, nullptr, &tv);
      for (ares_socket_t fd : serverfds) {
        if (FD_ISSET(fd, &readers)) {
          ProcessFD(fd);
        }
      }
      ares_process(channel_, &readers, &writers);
    }
  }

  /* Let the server answer everything sent to it so far, without letting the
   * library read any answer.  Returns once nothing has arrived for a while, so
   * the answers have reached the library's socket. */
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
        if ((int)fd >= nfds) {
          nfds = (int)fd + 1;
        }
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

  /* Send what still waits for its connection to be ready, and read nothing */
  void WriteOnly()
  {
    fd_set readers;
    fd_set writers;

    FD_ZERO(&readers);
    FD_ZERO(&writers);
    ares_fds(channel_, &readers, &writers);
    ares_process(channel_, NULL, &writers);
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

  Wire wire_;

private:
  struct ares_options opts_;
};

class CountsTest : public CountsOptsTest {
public:
  CountsTest() : CountsOptsTest(dns_only)
  {
  }
};

/* gethostbyaddr() tries DNS twice, so its second source is a transaction */
class CountsTwoSourcesTest : public CountsOptsTest {
public:
  CountsTwoSourcesTest() : CountsOptsTest(dns_twice)
  {
  }
};

/* AC1: a getaddrinfo() with its A and AAAA queries on the wire counts both. */
TEST_P(CountsTest, GetAddrInfoWithBothQueriesInFlightCountsBoth)
{
  Outcome                    outcome;
  struct ares_addrinfo_hints hints = {};

  wire_.Script("host.example/A", { Wire::SILENT });
  wire_.Script("host.example/AAAA", { Wire::SILENT });

  hints.ai_family = AF_UNSPEC;
  ares_getaddrinfo(channel_, "host.example", NULL, &hints, AddrInfoCb,
                   &outcome);
  EXPECT_EQ(size_t{ 2 }, ares_queue_active_queries(channel_));

  ServeUntil([this]() { return wire_.log.size() >= 2; });
  ASSERT_EQ(size_t{ 2 }, wire_.log.size());
  EXPECT_EQ(0, outcome.calls);
  ExpectIdle(channel_, false);
  EXPECT_EQ(size_t{ 2 }, ares_queue_active_queries(channel_));

  ares_cancel(channel_);
  ExpectOutcome(outcome, ARES_ECANCELLED);
  ExpectIdle(channel_, true);
}

/* AC2: queries that wait for a slot count.  ares_cancel() ends every query
 * before it delivers any callback, so no callback sees one.  The lookups still
 * to be delivered are outstanding for ares_queue_wait_empty(). */
TEST_P(CountsTest, WaitingAndUndeliveredRequestsCount)
{
  Outcome                    hold;
  Outcome                    addrinfo;
  Outcome                    search;
  Seen                       seen;
  struct ares_addrinfo_hints hints = {};
  auto record                      = [this, &seen]() { seen.Record(channel_); };

  SetQueueLimits(channel_, 1, 0);
  wire_.Script("hold.example/A", { Wire::SILENT });
  hold.on_done     = record;
  addrinfo.on_done = record;
  search.on_done   = record;

  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "hold.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, DnsrecCallback, &hold, NULL));
  EXPECT_EQ(size_t{ 1 }, ares_queue_active_queries(channel_));

  /* Both of its transactions wait for the slot hold.example has */
  hints.ai_family = AF_UNSPEC;
  ares_getaddrinfo(channel_, "waiting.example", NULL, &hints, AddrInfoCb,
                   &addrinfo);
  EXPECT_EQ(size_t{ 3 }, ares_queue_active_queries(channel_));

  ares_search(channel_, "www", C_IN, T_A, SearchCb, &search);
  EXPECT_EQ(size_t{ 4 }, ares_queue_active_queries(channel_));

  ServeUntil([this]() { return !wire_.log.empty(); });
  EXPECT_EQ(std::vector<std::string>({ "hold.example/A" }), wire_.log);
  ExpectIdle(channel_, false);

  ares_cancel(channel_);
  ExpectOutcome(hold, ARES_ECANCELLED);
  ExpectOutcome(addrinfo, ARES_ECANCELLED);
  ExpectOutcome(search, ARES_ECANCELLED);
  seen.Expect({ 0, 0, 0 }, { 2, 1, 0 });
  ExpectIdle(channel_, true);
}

/* Queries answered in the same pass count until their callbacks run, so each
 * callback sees the ones still to be delivered.  Its own query does not
 * count. */
TEST_P(CountsTest, AnsweredQueriesCountUntilDelivered)
{
  static const char *names[] = { "a.example", "b.example", "c.example" };
  Outcome            outcomes[3];
  Seen               seen;

  for (size_t i = 0; i < 3; i++) {
    outcomes[i].on_done = [this, &seen]() { seen.Record(channel_); };
    EXPECT_EQ(ARES_SUCCESS, ares_query_dnsrec(channel_, names[i], ARES_CLASS_IN,
                                              ARES_REC_TYPE_A, DnsrecCallback,
                                              &outcomes[i], NULL));
    /* One at a time: the server handles one TCP request for each read */
    WriteOnly();
    ServeAll();
  }
  ASSERT_EQ(size_t{ 3 }, wire_.log.size());
  ReadOnce();

  for (const Outcome &outcome : outcomes) {
    ExpectOutcome(outcome, ARES_SUCCESS);
  }
  seen.Expect({ 2, 1, 0 }, { 2, 1, 0 });
  ExpectIdle(channel_, true);
}

/* ares_destroy() ends lookups one at a time, so each callback sees the queries
 * of the lookups after it: both of the getaddrinfo(), and those that wait for
 * a slot. */
TEST_P(CountsTest, DestroyCallbacksSeeQueriesOfLaterLookups)
{
  Outcome                    hold;
  Outcome                    addrinfo;
  Outcome                    query;
  Seen                       seen;
  ares_channel_t            *channel = channel_;
  struct ares_addrinfo_hints hints   = {};
  auto record = [channel, &seen]() { seen.Record(channel); };

  SetQueueLimits(channel_, 2, 0);
  hold.on_done     = record;
  addrinfo.on_done = record;
  query.on_done    = record;

  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "hold.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, DnsrecCallback, &hold, NULL));
  hints.ai_family = AF_UNSPEC;
  ares_getaddrinfo(channel_, "host.example", NULL, &hints, AddrInfoCb,
                   &addrinfo);
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "waiting.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, DnsrecCallback, &query, NULL));
  EXPECT_EQ(size_t{ 4 }, ares_queue_active_queries(channel_));

  ares_destroy(channel_);
  channel_ = nullptr; /* destroyed here, don't let the fixture repeat it */

  ExpectOutcome(hold, ARES_EDESTRUCTION);
  ExpectOutcome(addrinfo, ARES_EDESTRUCTION);
  ExpectOutcome(query, ARES_EDESTRUCTION);
  seen.Expect({ 3, 1, 0 }, { 2, 1, 0 });
}

/* AC2: lookups that a callback starts and that end without a query, such as
 * numeric ones, never count as queries.  They are outstanding for
 * ares_queue_wait_empty() until their own callbacks run, in the same delivery
 * loop. */
TEST_P(CountsTest, CompletionsStartedFromCallbackAreOutstanding)
{
  Outcome                    outer;
  Outcome                    inner[2];
  Seen                       seen;
  struct ares_addrinfo_hints hints = {};

  hints.ai_family = AF_INET;
  outer.on_done   = [&]() {
    seen.Record(channel_);
    for (Outcome &outcome : inner) {
      ares_getaddrinfo(channel_, "192.0.2.1", NULL, &hints, AddrInfoCb,
                       &outcome);
    }
    seen.Record(channel_);
  };
  for (Outcome &outcome : inner) {
    outcome.on_done = [&]() { seen.Record(channel_); };
  }

  ares_getaddrinfo(channel_, "192.0.2.1", NULL, &hints, AddrInfoCb, &outer);

  ExpectOutcome(outer, ARES_SUCCESS);
  ExpectOutcome(inner[0], ARES_SUCCESS);
  ExpectOutcome(inner[1], ARES_SUCCESS);
  seen.Expect({ 0, 0, 0, 0 }, { 0, 2, 1, 0 });
  EXPECT_TRUE(wire_.log.empty());
  ExpectIdle(channel_, true);
}

/* AC5: with the active limit reached, the next search domain of a lookup in
 * progress goes on the wire before the requests that wait. */
TEST_P(CountsTest, NextSearchDomainGoesAheadOfWaitingRequests)
{
  Outcome          search;
  Outcome          queries[2];
  std::vector<int> order;

  SetQueueLimits(channel_, 1, 0);
  wire_.Script("www.first.com/A", { Wire::NAME_ERROR });
  search.on_done     = [&order]() { order.push_back(0); };
  queries[0].on_done = [&order]() { order.push_back(1); };
  queries[1].on_done = [&order]() { order.push_back(2); };

  ares_search(channel_, "www", C_IN, T_A, SearchCb, &search);
  EXPECT_EQ(ARES_SUCCESS, ares_query_dnsrec(channel_, "q1.example",
                                            ARES_CLASS_IN, ARES_REC_TYPE_A,
                                            DnsrecCallback, &queries[0], NULL));
  EXPECT_EQ(ARES_SUCCESS, ares_query_dnsrec(channel_, "q2.example",
                                            ARES_CLASS_IN, ARES_REC_TYPE_A,
                                            DnsrecCallback, &queries[1], NULL));
  Process();

  ExpectOutcome(search, ARES_SUCCESS);
  ExpectOutcome(queries[0], ARES_SUCCESS);
  ExpectOutcome(queries[1], ARES_SUCCESS);
  EXPECT_EQ(std::vector<std::string>({ "www.first.com/A", "www.second.org/A",
                                       "q1.example/A", "q2.example/A" }),
            wire_.log);
  EXPECT_EQ(std::vector<int>({ 0, 1, 2 }), order);
  ExpectIdle(channel_, true);
}

/* AC5: the next name of a getaddrinfo() in progress goes ahead of a request
 * that waits, and its two transactions keep their order.  With one slot, the
 * second transaction of each name waits too, ahead of the other request. */
TEST_P(CountsTest, GetAddrInfoNextNameGoesAheadOfWaitingRequests)
{
  Outcome                    addrinfo;
  Outcome                    query;
  struct ares_addrinfo_hints hints = {};

  SetQueueLimits(channel_, 1, 0);
  wire_.Script("www.first.com/A", { Wire::NAME_ERROR });
  wire_.Script("www.first.com/AAAA", { Wire::NAME_ERROR });

  hints.ai_family = AF_UNSPEC;
  ares_getaddrinfo(channel_, "www", NULL, &hints, AddrInfoCb, &addrinfo);
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "q1.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, DnsrecCallback, &query, NULL));
  EXPECT_EQ(size_t{ 3 }, ares_queue_active_queries(channel_));
  Process();

  ExpectOutcome(addrinfo, ARES_SUCCESS);
  ExpectOutcome(query, ARES_SUCCESS);
  EXPECT_EQ(std::vector<std::string>({ "www.first.com/AAAA", "www.first.com/A",
                                       "www.second.org/AAAA",
                                       "www.second.org/A", "q1.example/A" }),
            wire_.log);
  ExpectIdle(channel_, true);
}

/* AC5: with the active limit reached, the next source of a gethostbyaddr() in
 * progress goes on the wire before the requests that wait. */
TEST_P(CountsTwoSourcesTest, NextGetHostByAddrSourceGoesAheadOfWaitingRequests)
{
  Outcome          addr;
  Outcome          queries[2];
  std::vector<int> order;
  unsigned char    ip[] = { 192, 0, 2, 1 };

  SetQueueLimits(channel_, 1, 0);
  wire_.Script("1.2.0.192.in-addr.arpa/PTR", { Wire::NAME_ERROR });
  addr.on_done       = [&order]() { order.push_back(0); };
  queries[0].on_done = [&order]() { order.push_back(1); };
  queries[1].on_done = [&order]() { order.push_back(2); };

  ares_gethostbyaddr(channel_, ip, sizeof(ip), AF_INET, HostCb, &addr);
  EXPECT_EQ(ARES_SUCCESS, ares_query_dnsrec(channel_, "q1.example",
                                            ARES_CLASS_IN, ARES_REC_TYPE_A,
                                            DnsrecCallback, &queries[0], NULL));
  EXPECT_EQ(ARES_SUCCESS, ares_query_dnsrec(channel_, "q2.example",
                                            ARES_CLASS_IN, ARES_REC_TYPE_A,
                                            DnsrecCallback, &queries[1], NULL));
  Process();

  ExpectOutcome(addr, ARES_SUCCESS);
  ExpectOutcome(queries[0], ARES_SUCCESS);
  ExpectOutcome(queries[1], ARES_SUCCESS);
  EXPECT_EQ(std::vector<std::string>({ "1.2.0.192.in-addr.arpa/PTR",
                                       "1.2.0.192.in-addr.arpa/PTR",
                                       "q1.example/A", "q2.example/A" }),
            wire_.log);
  EXPECT_EQ(std::vector<int>({ 0, 1, 2 }), order);
  ExpectIdle(channel_, true);
}

/* The query of each caller counts, although they share one transaction, and
 * when the answer ends them all at once, each callback sees the ones still to
 * come. */
TEST_P(CountsTest, MergedCallersCountEach)
{
  Outcome outcomes[3];
  Seen    seen;

  for (Outcome &outcome : outcomes) {
    outcome.on_done = [this, &seen]() { seen.Record(channel_); };
    EXPECT_EQ(ARES_SUCCESS, ares_query_dnsrec(channel_, "same.example",
                                              ARES_CLASS_IN, ARES_REC_TYPE_A,
                                              DnsrecCallback, &outcome, NULL));
  }
  EXPECT_EQ(size_t{ 3 }, ares_queue_active_queries(channel_));
  Process();

  for (const Outcome &outcome : outcomes) {
    ExpectOutcome(outcome, ARES_SUCCESS);
  }
  EXPECT_EQ(std::vector<std::string>({ "same.example/A" }), wire_.log);
  seen.Expect({ 2, 1, 0 }, { 2, 1, 0 });
  ExpectIdle(channel_, true);
}

/* A search whose first query joins one already on the wire is active, so its
 * next search domain goes ahead of a request that waits. */
TEST_P(CountsTest, JoinOnTheWireMakesRequestActive)
{
  Outcome leader;
  Outcome search;
  Outcome query;

  SetQueueLimits(channel_, 1, 0);
  wire_.Script("www.first.com/A", { Wire::NAME_ERROR });

  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "www.first.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, DnsrecCallback, &leader, NULL));
  ares_search(channel_, "www", C_IN, T_A, SearchCb, &search);
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "q1.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, DnsrecCallback, &query, NULL));
  Process();

  ExpectOutcome(leader, ARES_ENOTFOUND);
  ExpectOutcome(search, ARES_SUCCESS);
  ExpectOutcome(query, ARES_SUCCESS);
  EXPECT_EQ(std::vector<std::string>(
              { "www.first.com/A", "www.second.org/A", "q1.example/A" }),
            wire_.log);
}

/* Requests that join a waiting transaction become active when it goes on the
 * wire, so the next search domain of one of them goes ahead of a request that
 * waits. */
TEST_P(CountsTest, PromotionMakesEveryOwnerActive)
{
  Outcome hold;
  Outcome leader;
  Outcome search;
  Outcome query;

  SetQueueLimits(channel_, 1, 0);
  wire_.Script("www.first.com/A", { Wire::NAME_ERROR });

  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "hold.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, DnsrecCallback, &hold, NULL));
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "www.first.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, DnsrecCallback, &leader, NULL));
  ares_search(channel_, "www", C_IN, T_A, SearchCb, &search);
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "q1.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, DnsrecCallback, &query, NULL));
  Process();

  ExpectOutcome(hold, ARES_SUCCESS);
  ExpectOutcome(leader, ARES_ENOTFOUND);
  ExpectOutcome(search, ARES_SUCCESS);
  ExpectOutcome(query, ARES_SUCCESS);
  EXPECT_EQ(std::vector<std::string>({ "hold.example/A", "www.first.com/A",
                                       "www.second.org/A", "q1.example/A" }),
            wire_.log);
}

/* The next search domain of an active request that joins a transaction
 * waiting behind other requests moves that transaction ahead of them, as it
 * would have gone ahead on its own. */
TEST_P(CountsTest, FollowUpJoinMovesWaitingTransactionAhead)
{
  Outcome search;
  Outcome hold;
  Outcome query;
  Outcome joined;

  SetQueueLimits(channel_, 2, 0);
  wire_.Script("www.first.com/A", { Wire::NAME_ERROR });
  wire_.Script("hold.example/A", { Wire::SILENT });

  ares_search(channel_, "www", C_IN, T_A, SearchCb, &search);
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "hold.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, DnsrecCallback, &hold, NULL));
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "q1.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, DnsrecCallback, &query, NULL));
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "www.second.org", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, DnsrecCallback, &joined, NULL));
  ServeUntil([&query]() { return query.calls != 0; });
  ares_cancel(channel_);

  ExpectOutcome(search, ARES_SUCCESS);
  ExpectOutcome(joined, ARES_SUCCESS);
  ExpectOutcome(query, ARES_SUCCESS);
  ExpectOutcome(hold, ARES_ECANCELLED);
  EXPECT_EQ(std::vector<std::string>({ "www.first.com/A", "hold.example/A",
                                       "www.second.org/A", "q1.example/A" }),
            wire_.log);
  ExpectIdle(channel_, true);
}

#ifdef CARES_THREADS
/* Starts a search over both domains and the name as given, which only the
 * last answers.  Between two of its queries, the waiter must still be
 * waiting and only the new query must count.  It must wake only once the
 * callback has returned. */
static void ExpectWaitAcrossSearchDomains(ares_channel_t *channel, Wire *wire,
                                          const std::function<void()> &process)
{
  Outcome           search;
  std::atomic<bool> delivered{ false };
  Waiter            waiter(channel, &delivered);
  int               between = 0;

  wire->Script("www.first.com/A", { Wire::NAME_ERROR });
  wire->Script("www.second.org/A", { Wire::NAME_ERROR });
  wire->hook = [&](const std::string &key) {
    if (key == "www.first.com/A") {
      return;
    }
    /* The previous query has ended and this one is on its way.  Give a
     * wrongly woken waiter the time to return. */
    between++;
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    EXPECT_FALSE(waiter.returned()) << key;
    EXPECT_EQ(size_t{ 1 }, ares_queue_active_queries(channel)) << key;
  };
  search.on_done = [&delivered]() {
    /* The waiter cannot wake while the callback runs */
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    delivered = true;
  };

  ares_search(channel, "www", C_IN, T_A, SearchCb, &search);
  waiter.Start();
  EXPECT_FALSE(waiter.returned());
  process();
  waiter.Join();

  ExpectOutcome(search, ARES_SUCCESS);
  EXPECT_EQ(std::vector<std::string>(
              { "www.first.com/A", "www.second.org/A", "www/A" }),
            wire->log);
  EXPECT_EQ(2, between);
  EXPECT_TRUE(waiter.returned());
  EXPECT_EQ(ARES_SUCCESS, waiter.status());
  EXPECT_TRUE(waiter.delivered_at_return());
  wire->hook = nullptr;
}

/* AC3: ares_queue_wait_empty() does not return between the queries of a
 * search, and returns once its callback has run.  The channel is processed
 * with ares_process() on this thread. */
TEST_P(CountsTest, WaitEmptyWaitsAcrossSearchDomains)
{
  ExpectWaitAcrossSearchDomains(channel_, &wire_, [this]() { Process(); });
  ExpectIdle(channel_, true);
}

/* AC4: the cancel path wakes ares_queue_wait_empty() once the last callback
 * has run, including the callback of a request that only waited. */
TEST_P(CountsTest, CancelWakesWaitEmpty)
{
  Outcome           hold;
  Outcome           waiting;
  std::atomic<bool> delivered{ false };
  Waiter            waiter(channel_, &delivered);

  SetQueueLimits(channel_, 1, 0);
  wire_.Script("hold.example/A", { Wire::SILENT });
  waiting.on_done = [&delivered]() { delivered = true; };

  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "hold.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, DnsrecCallback, &hold, NULL));
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "waiting.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, DnsrecCallback, &waiting, NULL));
  waiter.Start();
  ServeUntil([this]() { return !wire_.log.empty(); });
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  EXPECT_FALSE(waiter.returned());

  ares_cancel(channel_);
  waiter.Join();
  ExpectOutcome(hold, ARES_ECANCELLED);
  ExpectOutcome(waiting, ARES_ECANCELLED);
  EXPECT_EQ(ARES_SUCCESS, waiter.status());
  EXPECT_TRUE(waiter.delivered_at_return());
}

class CountsEventThreadTest
  : public MockEventThreadOptsTest,
    public ::testing::WithParamInterface<std::pair<int, bool>> {
public:
  CountsEventThreadTest()
    : MockEventThreadOptsTest(1, ARES_EVSYS_DEFAULT, GetParam().first,
                              GetParam().second,
                              CountsOptions(&opts_, dns_only), counts_optmask),
      wire_(&server_)
  {
    EXPECT_CALL(server_, OnRequest(testing::_, testing::_))
      .WillRepeatedly([this](const std::string &name, int rrtype) {
        wire_.OnRequest(name, rrtype);
      });
  }

protected:
  Wire wire_;

private:
  struct ares_options opts_;
};

/* AC3 with the event thread processing the channel */
TEST_P(CountsEventThreadTest, WaitEmptyWaitsAcrossSearchDomains)
{
  ExpectWaitAcrossSearchDomains(channel_, &wire_, [this]() { Process(); });
  ExpectIdle(channel_, true);
}

INSTANTIATE_TEST_SUITE_P(AddressFamilies, CountsEventThreadTest,
                         ::testing::ValuesIn(ares::test::families_modes),
                         PrintFamilyMode);
#endif

INSTANTIATE_TEST_SUITE_P(AddressFamilies, CountsTest,
                         ::testing::ValuesIn(ares::test::families_modes),
                         PrintFamilyMode);
INSTANTIATE_TEST_SUITE_P(AddressFamilies, CountsTwoSourcesTest,
                         ::testing::ValuesIn(ares::test::families_modes),
                         PrintFamilyMode);

} /* namespace test */
} /* namespace ares */
