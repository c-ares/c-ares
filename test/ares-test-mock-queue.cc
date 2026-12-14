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

/* Request queue: the active limit, the pending limit and FIFO promotion.
 *
 * Several scenarios are ported from the query queue tests that Cameron Crippen
 * wrote for c-ares pull request #1308 (test/ares-test-mock-queue.cc there):
 * FIFO promotion, the full queue, cancel and destroy of waiting requests,
 * admission out of memory and the recovery probe under load. */

#include "ares-test-ai.h"
#include "dns-proto.h"

#include <chrono>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace ares {
namespace test {

namespace {

typedef std::chrono::steady_clock QueueClock;

struct QueueResult {
  int                    calls      = 0;
  ares_status_t          status     = ARES_SUCCESS;
  size_t                 timeouts   = 0;
  bool                   has_record = false;
  /* ID of the response, which is the query ID the query had on the wire */
  unsigned short         qid = 0;
  QueueClock::time_point when;
  /* Run from the callback, after the fields above are filled in */
  std::function<void()>  on_done;
};

void QueueCallback(void *arg, ares_status_t status, size_t timeouts,
                   const ares_dns_record_t *dnsrec)
{
  QueueResult          *result  = static_cast<QueueResult *>(arg);
  std::function<void()> on_done = result->on_done;

  result->calls++;
  result->status     = status;
  result->timeouts   = timeouts;
  result->has_record = dnsrec != nullptr;
  if (dnsrec != nullptr) {
    result->qid = ares_dns_record_get_id(dnsrec);
  }
  result->when = QueueClock::now();
  if (on_done) {
    on_done();
  }
}

void ExpectResult(const QueueResult &result, ares_status_t status)
{
  EXPECT_EQ(1, result.calls);
  EXPECT_EQ(status, result.status);
  EXPECT_EQ(status == ARES_SUCCESS, result.has_record);
}

void SetAnswer(DNSPacket *reply, const std::string &name)
{
  reply->set_response()
    .set_aa()
    .add_question(new DNSQuestion(name, T_A))
    .add_answer(new DNSARR(name, 60, { 192, 0, 2, 1 }));
}

long long MsBetween(QueueClock::time_point from, QueueClock::time_point to)
{
  return (long long)std::chrono::duration_cast<std::chrono::milliseconds>(to -
                                                                          from)
    .count();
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

/* The queue options are what the test expects */
void ExpectQueueOptions(const ares_channel_t *channel, size_t max_active,
                        size_t max_pending, ares_bool_t merge)
{
  size_t      active  = 99;
  size_t      pending = 99;
  ares_bool_t merging = ARES_FALSE;

  ASSERT_EQ(ARES_SUCCESS,
            ares_get_query_queue_options(channel, &active, &pending, &merging));
  EXPECT_EQ(max_active, active);
  EXPECT_EQ(max_pending, pending);
  EXPECT_EQ(merge, merging);
}

/* Arm every allocation the library makes next to fail */
void FailEveryAllocation()
{
  for (int nth = 1; nth <= 64; nth++) {
    LibraryTest::SetAllocFail(nth);
  }
}

/* Answers A queries in the order they reach a server and records that order.
 * A name without a reply gets no answer.  Also checks that no more than
 * max_active queries are on the wire: a query reaches the server only after it
 * was sent, and leaves the wire before its callback runs.  Each tracked name
 * is one query, whatever the number of tries. */
struct WireLog {
  WireLog(MockServer *server, size_t max_active)
    : server_(server), max_active_(max_active)
  {
  }

  void Reply(const std::string &name, const DNSPacket *reply)
  {
    replies_[name] = reply;
  }

  void Track(const std::string &name, const QueueResult *result)
  {
    results_[name] = result;
  }

  void OnRequest(const std::string &name)
  {
    size_t on_wire = 0;

    names.push_back(name);
    seen_.insert(name);
    for (const std::string &seen : seen_) {
      if (results_.count(seen) != 0 && results_[seen]->calls == 0) {
        on_wire++;
      }
    }
    if (max_active_ != 0) {
      EXPECT_LE(on_wire, max_active_) << name;
    }

    if (replies_.count(name) != 0) {
      server_->SetReply(replies_[name]);
    } else {
      server_->SetReplyData(std::vector<byte>());
    }
  }

  std::vector<std::string> names;

private:
  MockServer                                *server_;
  size_t                                     max_active_;
  std::map<std::string, const DNSPacket *>   replies_;
  std::map<std::string, const QueueResult *> results_;
  std::set<std::string>                      seen_;
};

struct ares_options *QueueOptions(struct ares_options *opts, int timeout_ms,
                                  int tries)
{
  memset(opts, 0, sizeof(*opts));
  opts->timeout = timeout_ms;
  opts->tries   = tries;
  return opts;
}

} /* namespace */

class QueueTest : public MockChannelOptsTest,
                  public ::testing::WithParamInterface<std::pair<int, bool>> {
public:
  QueueTest()
    : MockChannelOptsTest(1, GetParam().first, GetParam().second, false,
                          QueueOptions(&opts_, 100, 2),
                          ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES)
  {
  }

protected:
  ares_status_t Start(const std::string &name, QueueResult *result,
                      unsigned short *qid = nullptr)
  {
    return ares_query_dnsrec(channel_, name.c_str(), ARES_CLASS_IN,
                             ARES_REC_TYPE_A, QueueCallback, result, qid);
  }

  /* Let the server read whatever the channel sent it and did not wait for,
   * such as a query cancelled after it was sent. */
  void DrainServer()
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

  /* Every A query reaches the server through the log */
  void Route(WireLog *log)
  {
    EXPECT_CALL(server_, OnRequest(testing::_, T_A))
      .WillRepeatedly(
        [log](const std::string &name, int) { log->OnRequest(name); });
  }

private:
  struct ares_options opts_;
};

/* AC6: without a limit every transaction goes on the wire at once, which the
 * query ID reported by ares_query_dnsrec() shows. */
TEST_P(QueueTest, NoLimitPutsEveryTransactionOnTheWireAtOnce)
{
  WireLog        log(&server_, 0);
  DNSPacket      replies[3];
  QueueResult    results[3];
  unsigned short qids[3] = { 0, 0, 0 };
  const char    *names[] = { "q0.example", "q1.example", "q2.example" };

  for (size_t i = 0; i < 3; i++) {
    SetAnswer(&replies[i], names[i]);
    log.Reply(names[i], &replies[i]);
  }
  Route(&log);

  for (size_t i = 0; i < 3; i++) {
    EXPECT_EQ(ARES_SUCCESS, Start(names[i], &results[i], &qids[i]));
  }
  Process();

  for (size_t i = 0; i < 3; i++) {
    ExpectResult(results[i], ARES_SUCCESS);
    EXPECT_EQ(qids[i], results[i].qid);
  }
  EXPECT_EQ(size_t{ 3 }, log.names.size());
}

/* AC1: with a limit of N, at most N transactions are on the wire, and the rest
 * go on the wire in submission order. */
TEST_P(QueueTest, ActiveLimitPromotesInSubmissionOrder)
{
  WireLog                  log(&server_, 2);
  DNSPacket                replies[5];
  QueueResult              results[5];
  std::vector<std::string> names;
  std::vector<int>         completed;

  SetQueueLimits(channel_, 2, 0);
  for (size_t i = 0; i < 5; i++) {
    names.push_back("q" + std::to_string(i) + ".example");
    SetAnswer(&replies[i], names[i]);
    log.Reply(names[i], &replies[i]);
    log.Track(names[i], &results[i]);
    results[i].on_done = [&completed, i]() { completed.push_back((int)i); };
  }
  Route(&log);

  for (size_t i = 0; i < 5; i++) {
    EXPECT_EQ(ARES_SUCCESS, Start(names[i], &results[i]));
  }
  EXPECT_EQ(size_t{ 5 }, ares_queue_active_queries(channel_));
  Process();

  for (size_t i = 0; i < 5; i++) {
    ExpectResult(results[i], ARES_SUCCESS);
    EXPECT_EQ(size_t{ 0 }, results[i].timeouts);
  }
  EXPECT_EQ(names, log.names);
  EXPECT_EQ(std::vector<int>({ 0, 1, 2, 3, 4 }), completed);
  EXPECT_EQ(size_t{ 0 }, ares_queue_active_queries(channel_));
}

/* AC2: a waiting transaction has no query ID.  ares_query_dnsrec() reports one
 * only for a query that went on the wire and clears the output for any other,
 * and the waiting query gets its own when it is promoted. */
TEST_P(QueueTest, WaitingTransactionHasNoQueryId)
{
  WireLog        log(&server_, 1);
  DNSPacket      reply_a;
  DNSPacket      reply_b;
  QueueResult    a;
  QueueResult    b;
  unsigned short qid_a = 0;
  unsigned short qid_b = 0x5a5a;

  SetQueueLimits(channel_, 1, 0);
  SetAnswer(&reply_a, "a.example");
  SetAnswer(&reply_b, "b.example");
  log.Reply("a.example", &reply_a);
  log.Reply("b.example", &reply_b);
  log.Track("a.example", &a);
  log.Track("b.example", &b);
  Route(&log);

  EXPECT_EQ(ARES_SUCCESS, Start("a.example", &a, &qid_a));
  EXPECT_EQ(ARES_SUCCESS, Start("b.example", &b, &qid_b));
  Process();

  ExpectResult(a, ARES_SUCCESS);
  ExpectResult(b, ARES_SUCCESS);
  EXPECT_EQ(qid_a, a.qid);
  EXPECT_EQ(0, qid_b);
  EXPECT_EQ(std::vector<std::string>({ "a.example", "b.example" }), log.names);
}

/* AC2: a waiting transaction starts no timeout.  Each query below gets no
 * answer, so it times out after its tries, and the next one only starts its own
 * tries once it is promoted.  A waiting query is never timed out by its wait,
 * however long. */
TEST_P(QueueTest, TimeoutStartsAtPromotion)
{
  WireLog                log(&server_, 1);
  DNSPacket              reply_c;
  QueueResult            a;
  QueueResult            b;
  QueueResult            c;
  QueueClock::time_point start;

  SetQueueLimits(channel_, 1, 0);
  SetAnswer(&reply_c, "c.example");
  log.Reply("c.example", &reply_c);
  log.Track("a.example", &a);
  log.Track("b.example", &b);
  log.Track("c.example", &c);
  Route(&log);

  start = QueueClock::now();
  EXPECT_EQ(ARES_SUCCESS, Start("a.example", &a));
  EXPECT_EQ(ARES_SUCCESS, Start("b.example", &b));
  EXPECT_EQ(ARES_SUCCESS, Start("c.example", &c));
  Process();

  ExpectResult(a, ARES_ETIMEOUT);
  ExpectResult(b, ARES_ETIMEOUT);
  ExpectResult(c, ARES_SUCCESS);
  EXPECT_EQ(size_t{ 2 }, a.timeouts);
  EXPECT_EQ(size_t{ 2 }, b.timeouts);
  EXPECT_EQ(size_t{ 0 }, c.timeouts);

  /* Two tries of at least 100 ms each.  Lower bounds only: a slow machine
   * makes these longer, never shorter. */
  EXPECT_GE(MsBetween(start, a.when), 150);
  EXPECT_GE(MsBetween(a.when, b.when), 150);
  EXPECT_EQ(std::vector<std::string>({ "a.example", "a.example", "b.example",
                                       "b.example", "c.example" }),
            log.names);
}

/* A retrying transaction keeps its active slot: the waiting query goes on the
 * wire only after the retry is answered. */
TEST_P(QueueTest, RetryKeepsActiveSlot)
{
  WireLog     log(&server_, 1);
  DNSPacket   reply_a;
  DNSPacket   reply_b;
  QueueResult a;
  QueueResult b;
  int         a_tries = 0;

  SetQueueLimits(channel_, 1, 0);
  SetAnswer(&reply_a, "a.example");
  SetAnswer(&reply_b, "b.example");
  log.Reply("b.example", &reply_b);
  log.Track("a.example", &a);
  log.Track("b.example", &b);
  EXPECT_CALL(server_, OnRequest(testing::_, T_A))
    .WillRepeatedly([&](const std::string &name, int) {
      log.OnRequest(name);
      /* The first try of a.example gets no answer, the retry does */
      if (name == "a.example" && ++a_tries == 2) {
        server_.SetReply(&reply_a);
      }
      if (name == "b.example") {
        EXPECT_EQ(1, a.calls);
      }
    });

  EXPECT_EQ(ARES_SUCCESS, Start("a.example", &a));
  EXPECT_EQ(ARES_SUCCESS, Start("b.example", &b));
  Process();

  ExpectResult(a, ARES_SUCCESS);
  EXPECT_EQ(size_t{ 1 }, a.timeouts);
  ExpectResult(b, ARES_SUCCESS);
  EXPECT_EQ(std::vector<std::string>({ "a.example", "a.example", "b.example" }),
            log.names);
}

/* AC5: a transaction that would exceed the pending limit fails its request
 * with ARES_ENOMEM, once, before the call returns.  Once a waiting query is
 * promoted there is room again. */
TEST_P(QueueTest, PendingLimitFailsWithENOMEM)
{
  WireLog     log(&server_, 1);
  DNSPacket   reply_a;
  DNSPacket   reply_b;
  DNSPacket   reply_d;
  QueueResult a;
  QueueResult b;
  QueueResult full;
  QueueResult d;

  SetQueueLimits(channel_, 1, 1);
  SetAnswer(&reply_a, "a.example");
  SetAnswer(&reply_b, "b.example");
  SetAnswer(&reply_d, "d.example");
  log.Reply("a.example", &reply_a);
  log.Reply("b.example", &reply_b);
  log.Reply("d.example", &reply_d);
  log.Track("a.example", &a);
  log.Track("b.example", &b);
  log.Track("d.example", &d);
  Route(&log);

  /* Once b.example is on the wire the queue has room for d.example */
  b.on_done = [&]() { EXPECT_EQ(ARES_SUCCESS, Start("d.example", &d)); };

  EXPECT_EQ(ARES_SUCCESS, Start("a.example", &a));
  EXPECT_EQ(ARES_SUCCESS, Start("b.example", &b));
  EXPECT_EQ(ARES_ENOMEM, Start("full.example", &full));
  ExpectResult(full, ARES_ENOMEM);
  EXPECT_EQ(0, a.calls);
  EXPECT_EQ(0, b.calls);
  Process();

  ExpectResult(a, ARES_SUCCESS);
  ExpectResult(b, ARES_SUCCESS);
  ExpectResult(d, ARES_SUCCESS);
  ExpectResult(full, ARES_ENOMEM);
  EXPECT_EQ(std::vector<std::string>({ "a.example", "b.example", "d.example" }),
            log.names);
}

/* AC5: admission out of memory fails only the new request, with ARES_ENOMEM
 * and exactly one callback, and leaves the queue as it was. */
TEST_P(QueueTest, AdmissionOutOfMemoryFailsOnlyTheNewRequest)
{
  WireLog       log(&server_, 1);
  DNSPacket     reply_a;
  DNSPacket     reply_b;
  QueueResult   a;
  QueueResult   b;
  AresDnsRecord req;
  bool          admitted = false;
  int           failures = 0;

  SetQueueLimits(channel_, 1, 0);
  SetAnswer(&reply_a, "a.example");
  SetAnswer(&reply_b, "b.example");
  log.Reply("a.example", &reply_a);
  log.Reply("b.example", &reply_b);
  log.Track("a.example", &a);
  log.Track("b.example", &b);
  Route(&log);

  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&req.dnsrec_, 0, ARES_FLAG_RD,
                                   ARES_OPCODE_QUERY, ARES_RCODE_NOERROR));
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(req.dnsrec_, "b.example", ARES_REC_TYPE_A,
                                      ARES_CLASS_IN));
  EXPECT_EQ(ARES_SUCCESS, Start("a.example", &a));

  for (int nth = 1; nth <= 64 && !admitted; nth++) {
    QueueResult   attempt;
    ares_status_t status;

    SetAllocFail(nth);
    status =
      ares_send_dnsrec(channel_, req.dnsrec_, QueueCallback, &attempt, nullptr);
    ClearFails();
    if (status == ARES_SUCCESS) {
      admitted = true;
      EXPECT_EQ(0, attempt.calls);
      ares_cancel(channel_);
      ExpectResult(attempt, ARES_ECANCELLED);
      ExpectResult(a, ARES_ECANCELLED);
      break;
    }
    failures++;
    EXPECT_EQ(ARES_ENOMEM, status);
    ExpectResult(attempt, ARES_ENOMEM);
    EXPECT_EQ(0, a.calls);
    EXPECT_EQ(size_t{ 1 }, ares_queue_active_queries(channel_));
  }
  EXPECT_TRUE(admitted);
  EXPECT_GT(failures, 0);

  /* The queue still works: a request goes on the wire and is answered */
  EXPECT_EQ(ARES_SUCCESS, Start("b.example", &b));
  Process();
  ExpectResult(b, ARES_SUCCESS);
}

/* AC4: ares_cancel() completes waiting requests exactly once, without
 * allocating, and none of them reaches the wire. */
TEST_P(QueueTest, CancelEndsWaitingRequestsWithoutAllocating)
{
  WireLog     log(&server_, 1);
  DNSPacket   reply_d;
  QueueResult a;
  QueueResult b;
  QueueResult c;
  QueueResult d;

  SetQueueLimits(channel_, 1, 0);
  SetAnswer(&reply_d, "d.example");
  log.Reply("d.example", &reply_d);
  log.Track("a.example", &a);
  log.Track("b.example", &b);
  log.Track("c.example", &c);
  log.Track("d.example", &d);
  Route(&log);

  EXPECT_EQ(ARES_SUCCESS, Start("a.example", &a));
  EXPECT_EQ(ARES_SUCCESS, Start("b.example", &b));
  EXPECT_EQ(ARES_SUCCESS, Start("c.example", &c));

  FailEveryAllocation();
  ares_cancel(channel_);
  ClearFails();

  ExpectResult(a, ARES_ECANCELLED);
  ExpectResult(b, ARES_ECANCELLED);
  ExpectResult(c, ARES_ECANCELLED);
  EXPECT_EQ(size_t{ 0 }, ares_queue_active_queries(channel_));

  /* The cancelled queries left no slot taken */
  EXPECT_EQ(ARES_SUCCESS, Start("d.example", &d));
  Process();
  ExpectResult(d, ARES_SUCCESS);
  ExpectResult(b, ARES_ECANCELLED);
  ExpectResult(c, ARES_ECANCELLED);
  for (const std::string &name : log.names) {
    EXPECT_NE("b.example", name);
    EXPECT_NE("c.example", name);
  }
}

/* AC4: a cancel from the callback of the active query ends the waiting ones
 * before they reach the wire: promotion waits until the callbacks have run. */
TEST_P(QueueTest, CancelFromCallbackEndsWaitingRequests)
{
  WireLog     log(&server_, 1);
  DNSPacket   reply_a;
  QueueResult a;
  QueueResult b;
  QueueResult c;

  SetQueueLimits(channel_, 1, 0);
  SetAnswer(&reply_a, "a.example");
  log.Reply("a.example", &reply_a);
  log.Track("a.example", &a);
  log.Track("b.example", &b);
  log.Track("c.example", &c);
  Route(&log);
  a.on_done = [&]() { ares_cancel(channel_); };

  EXPECT_EQ(ARES_SUCCESS, Start("a.example", &a));
  EXPECT_EQ(ARES_SUCCESS, Start("b.example", &b));
  EXPECT_EQ(ARES_SUCCESS, Start("c.example", &c));
  Process();
  DrainServer();

  ExpectResult(a, ARES_SUCCESS);
  ExpectResult(b, ARES_ECANCELLED);
  ExpectResult(c, ARES_ECANCELLED);
  EXPECT_EQ(std::vector<std::string>({ "a.example" }), log.names);
}

/* AC4: as on main, a request started from a cancelled request's callback
 * survives the cancel, and one started before a nested cancel does not. */
TEST_P(QueueTest, CancelCallbackWorkFollowsNestingRules)
{
  WireLog     log(&server_, 1);
  DNSPacket   reply_fresh;
  QueueResult a;
  QueueResult b;
  QueueResult fresh;
  QueueResult c;
  QueueResult d;
  QueueResult nested;

  SetQueueLimits(channel_, 1, 0);
  SetAnswer(&reply_fresh, "fresh.example");
  log.Reply("fresh.example", &reply_fresh);
  log.Track("a.example", &a);
  log.Track("b.example", &b);
  log.Track("fresh.example", &fresh);
  log.Track("c.example", &c);
  log.Track("d.example", &d);
  log.Track("nested.example", &nested);
  Route(&log);

  a.on_done = [&]() {
    EXPECT_EQ(ARES_ECANCELLED, a.status);
    EXPECT_EQ(ARES_SUCCESS, Start("fresh.example", &fresh));
  };
  EXPECT_EQ(ARES_SUCCESS, Start("a.example", &a));
  EXPECT_EQ(ARES_SUCCESS, Start("b.example", &b));
  ares_cancel(channel_);
  ExpectResult(a, ARES_ECANCELLED);
  ExpectResult(b, ARES_ECANCELLED);
  EXPECT_EQ(0, fresh.calls);
  Process();
  ExpectResult(fresh, ARES_SUCCESS);

  c.on_done = [&]() {
    EXPECT_EQ(ARES_SUCCESS, Start("nested.example", &nested));
    ares_cancel(channel_);
  };
  EXPECT_EQ(ARES_SUCCESS, Start("c.example", &c));
  EXPECT_EQ(ARES_SUCCESS, Start("d.example", &d));
  ares_cancel(channel_);
  ExpectResult(c, ARES_ECANCELLED);
  ExpectResult(d, ARES_ECANCELLED);
  ExpectResult(nested, ARES_ECANCELLED);
  EXPECT_EQ(size_t{ 0 }, ares_queue_active_queries(channel_));
}

/* ares_destroy(3): called from a callback of the channel, it is ignored.  That
 * holds for a refused request, whose callback runs before the call returns,
 * and for one that ends while another waits: the waiting one still goes on the
 * wire. */
TEST_P(QueueTest, DestroyFromCallbackIgnoredWhileRequestsWait)
{
  WireLog     log(&server_, 1);
  DNSPacket   reply_a;
  DNSPacket   reply_b;
  QueueResult a;
  QueueResult b;
  QueueResult refused;

  SetQueueLimits(channel_, 1, 1);
  SetAnswer(&reply_a, "a.example");
  SetAnswer(&reply_b, "b.example");
  log.Reply("a.example", &reply_a);
  log.Reply("b.example", &reply_b);
  log.Track("a.example", &a);
  log.Track("b.example", &b);
  Route(&log);
  a.on_done       = [this]() { ares_destroy(channel_); };
  b.on_done       = [this]() { ares_destroy(channel_); };
  refused.on_done = [this]() { ares_destroy(channel_); };

  EXPECT_EQ(ARES_SUCCESS, Start("a.example", &a));
  EXPECT_EQ(ARES_SUCCESS, Start("b.example", &b));
  EXPECT_EQ(ARES_ENOMEM, Start("refused.example", &refused));
  ExpectResult(refused, ARES_ENOMEM);
  EXPECT_EQ(size_t{ 2 }, ares_queue_active_queries(channel_));
  Process();

  ExpectResult(a, ARES_SUCCESS);
  ExpectResult(b, ARES_SUCCESS);
  EXPECT_EQ(std::vector<std::string>({ "a.example", "b.example" }), log.names);
}

/* AC4: ares_destroy() completes waiting requests exactly once, without
 * allocating. */
TEST_P(QueueTest, DestroyEndsWaitingRequestsWithoutAllocating)
{
  QueueResult a;
  QueueResult b;
  QueueResult c;

  SetQueueLimits(channel_, 1, 0);
  EXPECT_CALL(server_, OnRequest(testing::_, T_A))
    .WillRepeatedly(SetReplyData(&server_, std::vector<byte>()));

  EXPECT_EQ(ARES_SUCCESS, Start("a.example", &a));
  EXPECT_EQ(ARES_SUCCESS, Start("b.example", &b));
  EXPECT_EQ(ARES_SUCCESS, Start("c.example", &c));

  FailEveryAllocation();
  ares_destroy(channel_);
  ClearFails();
  channel_ = nullptr;

  ExpectResult(a, ARES_EDESTRUCTION);
  ExpectResult(b, ARES_EDESTRUCTION);
  ExpectResult(c, ARES_EDESTRUCTION);
}

/* AC4: as on main, a lookup started from the ARES_EDESTRUCTION callback of a
 * waiting request is refused once with ARES_EDESTRUCTION, and the lookup
 * started from that refusal is refused without a callback. */
TEST_P(QueueTest, DestroyRefusesLookupFromWaitingRequestCallback)
{
  QueueResult a;
  QueueResult b;
  QueueResult retry;
  int         retries = 0;

  SetQueueLimits(channel_, 1, 0);
  EXPECT_CALL(server_, OnRequest(testing::_, T_A))
    .WillRepeatedly(SetReplyData(&server_, std::vector<byte>()));

  retry.on_done = [&]() {
    retries++;
    EXPECT_EQ(ARES_EDESTRUCTION, Start("again.example", &retry));
  };
  b.on_done = [&]() {
    EXPECT_EQ(ARES_EDESTRUCTION, Start("retry.example", &retry));
  };
  EXPECT_EQ(ARES_SUCCESS, Start("a.example", &a));
  EXPECT_EQ(ARES_SUCCESS, Start("b.example", &b));

  ares_destroy(channel_);
  channel_ = nullptr;

  ExpectResult(a, ARES_EDESTRUCTION);
  ExpectResult(b, ARES_EDESTRUCTION);
  ExpectResult(retry, ARES_EDESTRUCTION);
  EXPECT_EQ(1, retries);
}

/* AC2: the options only change while the channel is idle.  A request that is
 * on the wire or waiting, and a completion that is undelivered, each make it
 * busy, and a refused change leaves the options as they were. */
TEST_P(QueueTest, OptionsRejectedWhileRequestsAreOutstanding)
{
  WireLog     log(&server_, 1);
  DNSPacket   reply_a;
  DNSPacket   reply_b;
  QueueResult a;
  QueueResult b;

  SetQueueLimits(channel_, 1, 0);
  SetAnswer(&reply_a, "a.example");
  SetAnswer(&reply_b, "b.example");
  log.Reply("a.example", &reply_a);
  log.Reply("b.example", &reply_b);
  log.Track("a.example", &a);
  log.Track("b.example", &b);
  Route(&log);

  /* b.example still waits when a.example's completion is delivered, and its own
   * completion is the last one: it is being delivered, not yet delivered. */
  a.on_done = [&]() {
    EXPECT_EQ(ARES_EFORMERR,
              ares_set_query_queue_options(channel_, 2, 3, ARES_FALSE));
  };
  b.on_done = [&]() {
    EXPECT_EQ(ARES_EFORMERR,
              ares_set_query_queue_options(channel_, 2, 3, ARES_FALSE));
  };

  EXPECT_EQ(ARES_SUCCESS, Start("a.example", &a));
  EXPECT_EQ(ARES_EFORMERR,
            ares_set_query_queue_options(channel_, 2, 3, ARES_FALSE));
  EXPECT_EQ(ARES_SUCCESS, Start("b.example", &b));
  EXPECT_EQ(ARES_EFORMERR,
            ares_set_query_queue_options(channel_, 2, 3, ARES_FALSE));
  ExpectQueueOptions(channel_, 1, 0, ARES_TRUE);
  Process();

  ExpectResult(a, ARES_SUCCESS);
  ExpectResult(b, ARES_SUCCESS);
  ExpectQueueOptions(channel_, 1, 0, ARES_TRUE);

  /* Idle again */
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_query_queue_options(channel_, 2, 3, ARES_FALSE));
  ExpectQueueOptions(channel_, 2, 3, ARES_FALSE);
}

/* AC2: completions that wait for their callbacks keep the channel busy, even
 * when no request is left outstanding. */
TEST_P(QueueTest, OptionsRejectedWhileCompletionsAreUndelivered)
{
  WireLog     log(&server_, 1);
  QueueResult a;
  QueueResult b;
  QueueResult c;

  SetQueueLimits(channel_, 1, 0);
  log.Track("a.example", &a);
  log.Track("b.example", &b);
  log.Track("c.example", &c);
  Route(&log);

  /* ares_cancel() completes all three before it delivers the first */
  a.on_done = [&]() {
    EXPECT_EQ(ARES_EFORMERR,
              ares_set_query_queue_options(channel_, 0, 0, ARES_TRUE));
  };
  c.on_done = [&]() {
    EXPECT_EQ(ARES_EFORMERR,
              ares_set_query_queue_options(channel_, 0, 0, ARES_TRUE));
  };

  EXPECT_EQ(ARES_SUCCESS, Start("a.example", &a));
  EXPECT_EQ(ARES_SUCCESS, Start("b.example", &b));
  EXPECT_EQ(ARES_SUCCESS, Start("c.example", &c));
  ares_cancel(channel_);
  DrainServer();

  ExpectResult(a, ARES_ECANCELLED);
  ExpectResult(b, ARES_ECANCELLED);
  ExpectResult(c, ARES_ECANCELLED);
  ExpectQueueOptions(channel_, 1, 0, ARES_TRUE);
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_query_queue_options(channel_, 0, 0, ARES_TRUE));
  ExpectQueueOptions(channel_, 0, 0, ARES_TRUE);
}

/* AC2: the options of a duplicate are those of the original, and its work is
 * not: it is idle, so its options can change while the original's cannot. */
TEST_P(QueueTest, DuplicateCopiesOptionsButNotWork)
{
  WireLog         log(&server_, 1);
  QueueResult     a;
  QueueResult     b;
  ares_channel_t *dup = nullptr;

  ASSERT_EQ(ARES_SUCCESS,
            ares_set_query_queue_options(channel_, 1, 2, ARES_FALSE));
  log.Track("a.example", &a);
  log.Track("b.example", &b);
  Route(&log);

  EXPECT_EQ(ARES_SUCCESS, Start("a.example", &a));
  EXPECT_EQ(ARES_SUCCESS, Start("b.example", &b));
  EXPECT_EQ(size_t{ 2 }, ares_queue_active_queries(channel_));

  ASSERT_EQ(ARES_SUCCESS, ares_dup(&dup, channel_));
  ExpectQueueOptions(dup, 1, 2, ARES_FALSE);
  EXPECT_EQ(size_t{ 0 }, ares_queue_active_queries(dup));
  EXPECT_EQ(ARES_SUCCESS, ares_set_query_queue_options(dup, 4, 0, ARES_TRUE));
  ExpectQueueOptions(dup, 4, 0, ARES_TRUE);
  ExpectQueueOptions(channel_, 1, 2, ARES_FALSE);
  ares_destroy(dup);

  ares_cancel(channel_);
  DrainServer();
  ExpectResult(a, ARES_ECANCELLED);
  ExpectResult(b, ARES_ECANCELLED);
}

class QueueCacheTest
  : public MockChannelOptsTest,
    public ::testing::WithParamInterface<std::pair<int, bool>> {
public:
  QueueCacheTest()
    : MockChannelOptsTest(
        1, GetParam().first, GetParam().second, false, CacheOptions(&opts_),
        ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES | ARES_OPT_QUERY_CACHE)
  {
  }

protected:
  ares_status_t Start(const std::string &name, QueueResult *result,
                      unsigned short *qid = nullptr)
  {
    return ares_query_dnsrec(channel_, name.c_str(), ARES_CLASS_IN,
                             ARES_REC_TYPE_A, QueueCallback, result, qid);
  }

private:
  static struct ares_options *CacheOptions(struct ares_options *opts)
  {
    QueueOptions(opts, 100, 2);
    opts->qcache_max_ttl = 600;
    return opts;
  }

  struct ares_options opts_;
};

/* AC8: a cache hit completes its request without a transaction: it takes no
 * active slot, no waiting slot and no query ID, even with the queue full. */
TEST_P(QueueCacheTest, CacheHitTakesNoSlotWithFullQueue)
{
  DNSPacket      reply;
  QueueResult    seed;
  QueueResult    active;
  QueueResult    waiting;
  QueueResult    full;
  QueueResult    hit;
  QueueResult    still_full;
  unsigned short qid = 0;

  SetAnswer(&reply, "cached.example");
  EXPECT_CALL(server_, OnRequest("cached.example", T_A))
    .WillOnce(SetReply(&server_, &reply));
  EXPECT_EQ(ARES_SUCCESS, Start("cached.example", &seed));
  Process();
  ExpectResult(seed, ARES_SUCCESS);

  SetQueueLimits(channel_, 1, 1);
  EXPECT_CALL(server_, OnRequest("active.example", T_A))
    .WillRepeatedly(SetReplyData(&server_, std::vector<byte>()));
  EXPECT_CALL(server_, OnRequest("waiting.example", T_A)).Times(0);
  EXPECT_EQ(ARES_SUCCESS, Start("active.example", &active));
  EXPECT_EQ(ARES_SUCCESS, Start("waiting.example", &waiting));
  EXPECT_EQ(ARES_ENOMEM, Start("full.example", &full));
  ExpectResult(full, ARES_ENOMEM);

  /* Answered before the call returns, with a fresh query ID */
  EXPECT_EQ(ARES_SUCCESS, Start("cached.example", &hit, &qid));
  ExpectResult(hit, ARES_SUCCESS);
  EXPECT_EQ(qid, hit.qid);

  /* The hit left the queue as full as it was */
  EXPECT_EQ(ARES_ENOMEM, Start("full.example", &still_full));
  ExpectResult(still_full, ARES_ENOMEM);

  ares_cancel(channel_);
  ExpectResult(active, ARES_ECANCELLED);
  ExpectResult(waiting, ARES_ECANCELLED);
}

class QueueProbeTest
  : public MockChannelOptsTest,
    public ::testing::WithParamInterface<std::pair<int, bool>> {
public:
  QueueProbeTest()
    : MockChannelOptsTest(2, GetParam().first, GetParam().second, false,
                          ProbeOptions(&opts_),
                          ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES |
                            ARES_OPT_SERVER_FAILOVER | ARES_OPT_NOROTATE)
  {
  }

protected:
  ares_status_t Start(const std::string &name, QueueResult *result)
  {
    return ares_query_dnsrec(channel_, name.c_str(), ARES_CLASS_IN,
                             ARES_REC_TYPE_A, QueueCallback, result, nullptr);
  }

private:
  static struct ares_options *ProbeOptions(struct ares_options *opts)
  {
    /* Long enough that limited.example below cannot time out before the
     * test cancels it */
    QueueOptions(opts, 5000, 1);
    /* Probe a failed server on every query, 1 ms after it failed */
    opts->server_failover_opts.retry_chance = 1;
    opts->server_failover_opts.retry_delay  = 1;
    return opts;
  }

  struct ares_options opts_;
};

struct ServerStates {
  int successes = 0;
  int failures  = 0;
};

static void ServerStateCallback(const char *server_string, ares_bool_t success,
                                int flags, void *data)
{
  ServerStates *states = static_cast<ServerStates *>(data);
  (void)server_string;
  (void)flags;
  if (success) {
    states->successes++;
  } else {
    states->failures++;
  }
}

/* AC3: a recovery probe runs outside the active limit.  The only active slot
 * is held by a query the healthy server does not answer, and another query
 * waits behind it.  The probe still reaches the failed server, which answers
 * and returns to rotation. */
TEST_P(QueueProbeTest, FailedServerRecoversWhileRequestsWait)
{
  DNSPacket    servfail;
  DNSPacket    seed_reply;
  DNSPacket    probe_reply;
  DNSPacket    after_reply;
  QueueResult  seed;
  QueueResult  limited;
  QueueResult  pending;
  QueueResult  after;
  ServerStates states;

  ares_set_server_state_callback(channel_, ServerStateCallback, &states);

  /* Make the first server fail once, so it sorts behind the second */
  servfail.set_response().set_aa().set_rcode(SERVFAIL).add_question(
    new DNSQuestion("seed.example", T_A));
  SetAnswer(&seed_reply, "seed.example");
  EXPECT_CALL(*servers_[0], OnRequest("seed.example", T_A))
    .WillOnce(SetReply(servers_[0].get(), &servfail));
  EXPECT_CALL(*servers_[1], OnRequest("seed.example", T_A))
    .WillOnce(SetReply(servers_[1].get(), &seed_reply));
  EXPECT_EQ(ARES_SUCCESS, Start("seed.example", &seed));
  Process();
  ExpectResult(seed, ARES_SUCCESS);
  EXPECT_EQ(1, states.failures);
  ares_sleep_time(10);

  /* limited.example takes the only slot on the healthy server and gets no
   * answer.  The probe repeats it to the failed server, which answers. */
  SetQueueLimits(channel_, 1, 0);
  states = ServerStates();
  SetAnswer(&probe_reply, "limited.example");
  EXPECT_CALL(*servers_[1], OnRequest("limited.example", T_A))
    .WillOnce(SetReplyData(servers_[1].get(), std::vector<byte>()));
  EXPECT_CALL(*servers_[0], OnRequest("limited.example", T_A))
    .WillOnce(SetReply(servers_[0].get(), &probe_reply));
  EXPECT_CALL(*servers_[0], OnRequest("pending.example", T_A)).Times(0);
  EXPECT_CALL(*servers_[1], OnRequest("pending.example", T_A)).Times(0);
  EXPECT_EQ(ARES_SUCCESS, Start("limited.example", &limited));
  EXPECT_EQ(ARES_SUCCESS, Start("pending.example", &pending));
  Process(500);

  EXPECT_EQ(1, states.successes);
  EXPECT_EQ(0, states.failures);
  ExpectResult(limited, ARES_ECANCELLED);
  ExpectResult(pending, ARES_ECANCELLED);
  /* The answered probe was never counted, so the count is back to 0 */
  EXPECT_EQ(size_t{ 0 }, ares_queue_active_queries(channel_));

  /* Recovered: the first server is the first choice again */
  SetQueueLimits(channel_, 0, 0);
  SetAnswer(&after_reply, "after.example");
  EXPECT_CALL(*servers_[0], OnRequest("after.example", T_A))
    .WillOnce(SetReply(servers_[0].get(), &after_reply));
  EXPECT_EQ(ARES_SUCCESS, Start("after.example", &after));
  Process();
  ExpectResult(after, ARES_SUCCESS);
}

/* AC2: a recovery probe is c-ares' own request, not one the application
 * started.  With the probe still on the wire and every lookup done, the channel
 * is idle and the options can change. */
TEST_P(QueueProbeTest, RecoveryProbeDoesNotMakeTheChannelBusy)
{
  DNSPacket   servfail;
  DNSPacket   seed_reply;
  DNSPacket   after_reply;
  QueueResult seed;
  QueueResult after;
  bool        probe_seen = false;
  int         extra      = 3;

  /* Make the first server fail once, so it sorts behind the second */
  servfail.set_response().set_aa().set_rcode(SERVFAIL).add_question(
    new DNSQuestion("seed.example", T_A));
  SetAnswer(&seed_reply, "seed.example");
  EXPECT_CALL(*servers_[0], OnRequest("seed.example", T_A))
    .WillOnce(SetReply(servers_[0].get(), &servfail));
  EXPECT_CALL(*servers_[1], OnRequest("seed.example", T_A))
    .WillOnce(SetReply(servers_[1].get(), &seed_reply));
  EXPECT_EQ(ARES_SUCCESS, Start("seed.example", &seed));
  Process();
  ExpectResult(seed, ARES_SUCCESS);
  ares_sleep_time(10);

  /* The healthy server answers after.example.  The probe repeats it to the
   * failed server, which never answers, so it stays on the wire. */
  SetAnswer(&after_reply, "after.example");
  EXPECT_CALL(*servers_[1], OnRequest("after.example", T_A))
    .WillOnce(SetReply(servers_[1].get(), &after_reply));
  EXPECT_CALL(*servers_[0], OnRequest("after.example", T_A))
    .WillOnce([this, &probe_seen](const std::string &, int) {
      probe_seen = true;
      servers_[0]->SetReplyData(std::vector<byte>());
    });
  EXPECT_EQ(ARES_SUCCESS, Start("after.example", &after));

  /* Process() would run until the probe times out.  Stop a few rounds after
   * the lookup is done, so the server has seen the probe. */
  for (int i = 0; i < 500 && extra > 0; i++) {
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
    if (after.calls != 0) {
      extra--;
    }
  }

  ExpectResult(after, ARES_SUCCESS);
  EXPECT_TRUE(probe_seen);
  /* Nor does it count as outstanding, or keep ares_queue_wait_empty() from
   * returning */
  EXPECT_EQ(size_t{ 0 }, ares_queue_active_queries(channel_));
  if (ares_threadsafety()) {
    EXPECT_EQ(ARES_SUCCESS, ares_queue_wait_empty(channel_, 0));
  }
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_query_queue_options(channel_, 2, 3, ARES_FALSE));
  ExpectQueueOptions(channel_, 2, 3, ARES_FALSE);
}

/* AC1, AC5 for a composite lookup: getaddrinfo() with AF_UNSPEC sends two
 * transactions, and each takes a slot of its own. */
class QueueAddrInfoTest
  : public MockChannelOptsTest,
    public ::testing::WithParamInterface<std::pair<int, bool>> {
public:
  /* Long enough that an unanswered query stays on the wire until the test
   * cancels it */
  QueueAddrInfoTest()
    : MockChannelOptsTest(1, GetParam().first, GetParam().second, false,
                          QueueOptions(&opts_, 5000, 1),
                          ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES)
  {
  }

private:
  struct ares_options opts_;
};

/* With one slot, the AAAA query holds it while it gets no answer, so the A
 * query of the same lookup never reaches the wire.  Counting slots per request
 * would send both. */
TEST_P(QueueAddrInfoTest, EachTransactionTakesASlot)
{
  AddrInfoResult             result;
  std::vector<std::string>   wire;
  struct ares_addrinfo_hints hints = {};

  SetQueueLimits(channel_, 1, 0);
  EXPECT_CALL(server_, OnRequest("host.example", testing::_))
    .WillRepeatedly([&](const std::string &name, int rrtype) {
      wire.push_back(name + (rrtype == T_AAAA ? "/AAAA" : "/A"));
      server_.SetReplyData(std::vector<byte>());
    });

  hints.ai_family = AF_UNSPEC;
  ares_getaddrinfo(channel_, "host.example", NULL, &hints, AddrInfoCallback,
                   &result);
  Process(300);

  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ECANCELLED, result.status_);
  EXPECT_EQ(std::vector<std::string>({ "host.example/AAAA" }), wire);
}

/* The two transactions of a getaddrinfo() lookup go out one at a time, ahead
 * of a request submitted after the lookup. */
TEST_P(QueueAddrInfoTest, TransactionsGoOutInSubmissionOrder)
{
  DNSPacket                  reply_a;
  DNSPacket                  reply_aaaa;
  DNSPacket                  reply_other;
  AddrInfoResult             result;
  QueueResult                other;
  std::vector<std::string>   wire;
  struct ares_addrinfo_hints hints = {};

  SetQueueLimits(channel_, 1, 0);
  SetAnswer(&reply_a, "host.example");
  reply_aaaa.set_response()
    .set_aa()
    .add_question(new DNSQuestion("host.example", T_AAAA))
    .add_answer(new DNSAaaaRR(
      "host.example", 60,
      { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01 }));
  SetAnswer(&reply_other, "other.example");
  EXPECT_CALL(server_, OnRequest(testing::_, testing::_))
    .WillRepeatedly([&](const std::string &name, int rrtype) {
      wire.push_back(name + (rrtype == T_AAAA ? "/AAAA" : "/A"));
      if (name == "other.example") {
        EXPECT_TRUE(result.done_);
        server_.SetReply(&reply_other);
      } else {
        server_.SetReply(rrtype == T_AAAA ? &reply_aaaa : &reply_a);
      }
    });

  hints.ai_family = AF_UNSPEC;
  hints.ai_flags  = ARES_AI_NOSORT;
  ares_getaddrinfo(channel_, "host.example", NULL, &hints, AddrInfoCallback,
                   &result);
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "other.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, QueueCallback, &other, NULL));
  Process();

  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  ExpectResult(other, ARES_SUCCESS);
  EXPECT_EQ(std::vector<std::string>(
              { "host.example/AAAA", "host.example/A", "other.example/A" }),
            wire);
}

/* AC5: the second transaction of a composite lookup that overflows the
 * pending limit fails the whole lookup with ARES_ENOMEM, once. */
TEST_P(QueueAddrInfoTest, PendingLimitFailsCompositeLookup)
{
  AddrInfoResult             result;
  QueueResult                active;
  struct ares_addrinfo_hints hints = {};

  SetQueueLimits(channel_, 1, 1);
  EXPECT_CALL(server_, OnRequest("active.example", T_A))
    .WillRepeatedly(SetReplyData(&server_, std::vector<byte>()));
  EXPECT_CALL(server_, OnRequest("host.example", testing::_)).Times(0);

  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "active.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, QueueCallback, &active, NULL));
  hints.ai_family = AF_UNSPEC;
  ares_getaddrinfo(channel_, "host.example", NULL, &hints, AddrInfoCallback,
                   &result);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ENOMEM, result.status_);
  EXPECT_EQ(0, active.calls);

  ares_cancel(channel_);
  ExpectResult(active, ARES_ECANCELLED);
}

class QueueLoadTest : public MockChannelOptsTest,
                      public ::testing::WithParamInterface<int> {
public:
  /* TCP: a query sent on a connection that is still connecting is only
   * buffered, so admitting many queries costs no socket I/O per query. */
  QueueLoadTest() : MockChannelOptsTest(1, GetParam(), true, false, nullptr, 0)
  {
  }

protected:
  /* Admit count distinct names, then cancel them all. */
  void AdmitAndCancel(size_t count, std::vector<QueueResult> *results)
  {
    size_t admitted = 0;

    results->assign(count, QueueResult());
    for (size_t i = 0; i < count; i++) {
      std::string name = "n" + std::to_string(i) + ".example";
      if (ares_query_dnsrec(channel_, name.c_str(), ARES_CLASS_IN,
                            ARES_REC_TYPE_A, QueueCallback, &(*results)[i],
                            NULL) == ARES_SUCCESS) {
        admitted++;
      }
    }
    ares_cancel(channel_);
    EXPECT_EQ(count, admitted);
  }
};

/* AC2: waiting transactions do not use the 16-bit query ID space.  With one
 * active slot, more transactions than there are query IDs can wait.
 *
 * A regression does not fail this test, it hangs it: once every query ID is
 * taken, generate_unique_qid() never finds a free one. */
TEST_P(QueueLoadTest, MoreWaitingTransactionsThanQueryIds)
{
  std::vector<QueueResult> results;

  SetQueueLimits(channel_, 1, 0);
  AdmitAndCancel(65536 + 1000, &results);
  for (const QueueResult &result : results) {
    ExpectResult(result, ARES_ECANCELLED);
  }
}

#  ifdef CARES_THREADS
class QueueEventThreadTest
  : public MockEventThreadOptsTest,
    public ::testing::WithParamInterface<std::pair<int, bool>> {
public:
  QueueEventThreadTest()
    : MockEventThreadOptsTest(1, ARES_EVSYS_DEFAULT, GetParam().first,
                              GetParam().second, QueueOptions(&opts_, 100, 2),
                              ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES)
  {
  }

private:
  struct ares_options opts_;
};

/* AC1 and AC4 with the event thread: FIFO promotion under the active limit,
 * then a cancel of waiting requests. */
TEST_P(QueueEventThreadTest, PromotesInOrderAndCancelsWaiting)
{
  WireLog                  log(&server_, 1);
  DNSPacket                replies[3];
  QueueResult              results[3];
  QueueResult              hold;
  QueueResult              waiting;
  std::vector<std::string> names;

  SetQueueLimits(channel_, 1, 0);
  for (size_t i = 0; i < 3; i++) {
    names.push_back("q" + std::to_string(i) + ".example");
    SetAnswer(&replies[i], names[i]);
    log.Reply(names[i], &replies[i]);
    log.Track(names[i], &results[i]);
  }
  log.Track("hold.example", &hold);
  log.Track("waiting.example", &waiting);
  EXPECT_CALL(server_, OnRequest(testing::_, T_A))
    .WillRepeatedly(
      [&log](const std::string &name, int) { log.OnRequest(name); });

  for (size_t i = 0; i < 3; i++) {
    EXPECT_EQ(ARES_SUCCESS,
              ares_query_dnsrec(channel_, names[i].c_str(), ARES_CLASS_IN,
                                ARES_REC_TYPE_A, QueueCallback, &results[i],
                                NULL));
  }
  Process();
  for (size_t i = 0; i < 3; i++) {
    ExpectResult(results[i], ARES_SUCCESS);
  }
  EXPECT_EQ(names, log.names);

  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "hold.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, QueueCallback, &hold, NULL));
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "waiting.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, QueueCallback, &waiting, NULL));
  ares_cancel(channel_);
  ExpectResult(hold, ARES_ECANCELLED);
  ExpectResult(waiting, ARES_ECANCELLED);
  for (const std::string &name : log.names) {
    EXPECT_NE("waiting.example", name);
  }
}

/* AC2 with the event thread: a waiting request keeps the channel busy, and the
 * options change once the cancel has completed it. */
TEST_P(QueueEventThreadTest, OptionsRejectedWhileRequestsAreOutstanding)
{
  QueueResult hold;
  QueueResult waiting;

  EXPECT_EQ(ARES_SUCCESS,
            ares_set_query_queue_options(channel_, 1, 0, ARES_TRUE));
  EXPECT_CALL(server_, OnRequest(testing::_, T_A))
    .WillRepeatedly([this](const std::string &, int) {
      server_.SetReplyData(std::vector<byte>());
    });

  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "hold.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, QueueCallback, &hold, NULL));
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "waiting.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, QueueCallback, &waiting, NULL));
  EXPECT_EQ(ARES_EFORMERR,
            ares_set_query_queue_options(channel_, 2, 3, ARES_FALSE));
  ExpectQueueOptions(channel_, 1, 0, ARES_TRUE);

  ares_cancel(channel_);
  ExpectResult(hold, ARES_ECANCELLED);
  ExpectResult(waiting, ARES_ECANCELLED);
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_query_queue_options(channel_, 2, 3, ARES_FALSE));
  ExpectQueueOptions(channel_, 2, 3, ARES_FALSE);
}

INSTANTIATE_TEST_SUITE_P(AddressFamilies, QueueEventThreadTest,
                         ::testing::ValuesIn(ares::test::families_modes),
                         PrintFamilyMode);
#  endif

INSTANTIATE_TEST_SUITE_P(AddressFamilies, QueueTest,
                         ::testing::ValuesIn(ares::test::families_modes),
                         PrintFamilyMode);
INSTANTIATE_TEST_SUITE_P(AddressFamilies, QueueCacheTest,
                         ::testing::ValuesIn(ares::test::families_modes),
                         PrintFamilyMode);
INSTANTIATE_TEST_SUITE_P(AddressFamilies, QueueProbeTest,
                         ::testing::ValuesIn(ares::test::families_modes),
                         PrintFamilyMode);
INSTANTIATE_TEST_SUITE_P(AddressFamilies, QueueAddrInfoTest,
                         ::testing::ValuesIn(ares::test::families_modes),
                         PrintFamilyMode);
INSTANTIATE_TEST_SUITE_P(AddressFamilies, QueueLoadTest,
                         ::testing::ValuesIn(ares::test::families),
                         PrintFamily);

} /* namespace test */
} /* namespace ares */
