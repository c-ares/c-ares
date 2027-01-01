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

/* Request queue: the request objects that the channel owns, and the delivery of
 * callbacks once the call that caused them has unwound. */

#include "ares-test.h"
#include "dns-proto.h"

#include <string>
#include <vector>

extern "C" {
#include "ares_private.h"
}

namespace ares {
namespace test {

namespace {

int CountSocketCreate(ares_socket_t, int, void *data)
{
  (*static_cast<int *>(data))++;
  return ARES_SUCCESS;
}

#ifndef CARES_SYMBOL_HIDING
// Request objects: each public send/query call creates a request that the
// channel owns, keyed by a 64-bit ID that is never reused.  A request leaves
// the channel's table before its callback runs, so a stale ID is a lookup
// miss.

struct RequestIdArg {
  ares_channel_t *channel;
  ares_uint64_t   id;
  int             calls;
  ares_status_t   status;
  bool            found_in_callback;
  // channel->next_request_id as the callback saw it: equal to id when the
  // request had not been created yet, id + 1 when it had.
  ares_uint64_t   next_id_in_callback;
  // Set to start another query from inside the callback.
  bool            resubmit;
  ares_uint64_t   resubmit_id;
};

static void IgnoreCallback(void *data, ares_status_t status, size_t timeouts,
                           const ares_dns_record_t *dnsrec)
{
  (void)data;
  (void)status;
  (void)timeouts;
  (void)dnsrec;
}

static void RequestIdCallback(void *data, ares_status_t status, size_t timeouts,
                              const ares_dns_record_t *dnsrec)
{
  RequestIdArg *arg = (RequestIdArg *)data;
  (void)timeouts;
  (void)dnsrec;
  arg->calls++;
  arg->status              = status;
  arg->found_in_callback   = (ares_request_find(arg->channel, arg->id) != NULL);
  arg->next_id_in_callback = arg->channel->next_request_id;
  if (arg->resubmit) {
    arg->resubmit    = false;
    arg->resubmit_id = arg->channel->next_request_id;
    ares_query_dnsrec(arg->channel, "www.google.com", ARES_CLASS_IN,
                      ARES_REC_TYPE_A, IgnoreCallback, NULL, NULL);
  }
}

static RequestIdArg MakeRequestIdArg(ares_channel_t *channel)
{
  RequestIdArg arg;
  memset(&arg, 0, sizeof(arg));
  arg.channel = channel;
  return arg;
}

class MockRequestTest : public MockChannelTest {
public:
  void SetGoogleReply()
  {
    reply_.set_response()
      .set_aa()
      .add_question(new DNSQuestion("www.google.com", T_A))
      .add_answer(new DNSARR("www.google.com", 100, { 1, 2, 3, 4 }));
    ON_CALL(server_, OnRequest("www.google.com", T_A))
      .WillByDefault(SetReply(&server_, &reply_));
  }

  DNSPacket reply_;
};

TEST_P(MockRequestTest, QueryCreatesRequestRemovedBeforeCallback)
{
  SetGoogleReply();

  RequestIdArg arg = MakeRequestIdArg(channel_);
  arg.id           = channel_->next_request_id;
  EXPECT_EQ((size_t)0, ares_htable_u64vp_num_keys(channel_->requests_by_id));
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, RequestIdCallback, &arg, NULL));
  /* Outstanding: the channel owns it and finds it by ID. */
  EXPECT_NE((void *)NULL, ares_request_find(channel_, arg.id));
  EXPECT_EQ((size_t)1, ares_htable_u64vp_num_keys(channel_->requests_by_id));
  EXPECT_EQ(arg.id + 1, channel_->next_request_id);

  Process();
  EXPECT_EQ(1, arg.calls);
  EXPECT_EQ(ARES_SUCCESS, arg.status);
  EXPECT_FALSE(arg.found_in_callback);
  EXPECT_EQ((void *)NULL, ares_request_find(channel_, arg.id));
  EXPECT_EQ((size_t)0, ares_htable_u64vp_num_keys(channel_->requests_by_id));
}

TEST_P(MockRequestTest, SendCreatesRequestRemovedBeforeCallback)
{
  SetGoogleReply();

  ares_dns_record_t *req = nullptr;
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&req, 0, ARES_FLAG_RD, ARES_OPCODE_QUERY,
                                   ARES_RCODE_NOERROR));
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(req, "www.google.com", ARES_REC_TYPE_A,
                                      ARES_CLASS_IN));

  RequestIdArg arg = MakeRequestIdArg(channel_);
  arg.id           = channel_->next_request_id;
  EXPECT_EQ(ARES_SUCCESS,
            ares_send_dnsrec(channel_, req, RequestIdCallback, &arg, NULL));
  ares_dns_record_destroy(req);
  EXPECT_NE((void *)NULL, ares_request_find(channel_, arg.id));

  Process();
  EXPECT_EQ(1, arg.calls);
  EXPECT_FALSE(arg.found_in_callback);
  EXPECT_EQ((void *)NULL, ares_request_find(channel_, arg.id));
}

TEST_P(MockRequestTest, LegacyQueryCreatesRequest)
{
  SetGoogleReply();

  SearchResult  result;
  ares_uint64_t id = channel_->next_request_id;
  ares_query(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
             SearchCallback, &result);
  EXPECT_EQ(id + 1, channel_->next_request_id);
  EXPECT_NE((void *)NULL, ares_request_find(channel_, id));
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_EQ((void *)NULL, ares_request_find(channel_, id));
}

TEST_P(MockRequestTest, IdsAreNeverReused)
{
  SetGoogleReply();

  std::set<ares_uint64_t> seen;
  ares_uint64_t           prev = 0;
  for (int i = 0; i < 20; i++) {
    RequestIdArg arg = MakeRequestIdArg(channel_);
    arg.id           = channel_->next_request_id;
    EXPECT_EQ(ARES_SUCCESS, ares_query_dnsrec(channel_, "www.google.com",
                                              ARES_CLASS_IN, ARES_REC_TYPE_A,
                                              RequestIdCallback, &arg, NULL));
    EXPECT_TRUE(seen.insert(arg.id).second) << "id " << arg.id << " reused";
    EXPECT_GT(arg.id, prev);
    prev = arg.id;
    /* While outstanding, the channel owns a request with exactly this ID */
    ares_request_t *request = ares_request_find(channel_, arg.id);
    ASSERT_NE((void *)NULL, request);
    EXPECT_EQ(arg.id, request->id);
    Process();
    EXPECT_EQ(1, arg.calls);
    /* Completion does not free the ID for reuse */
    EXPECT_EQ((void *)NULL, ares_request_find(channel_, arg.id));
    EXPECT_GT(channel_->next_request_id, arg.id);
  }

  /* IDs of completed requests stay misses once later requests exist. */
  for (std::set<ares_uint64_t>::iterator it = seen.begin(); it != seen.end();
       ++it) {
    EXPECT_EQ((void *)NULL, ares_request_find(channel_, *it));
  }
}

TEST_P(MockRequestTest, ConcurrentRequestsGetDistinctIds)
{
  SetGoogleReply();

  RequestIdArg args[5];
  for (size_t i = 0; i < 5; i++) {
    args[i]    = MakeRequestIdArg(channel_);
    args[i].id = channel_->next_request_id;
    EXPECT_EQ(ARES_SUCCESS,
              ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN,
                                ARES_REC_TYPE_A, RequestIdCallback, &args[i],
                                NULL));
  }
  EXPECT_EQ((size_t)5, ares_htable_u64vp_num_keys(channel_->requests_by_id));
  for (size_t i = 0; i < 5; i++) {
    EXPECT_NE((void *)NULL, ares_request_find(channel_, args[i].id));
    if (i > 0) {
      EXPECT_GT(args[i].id, args[i - 1].id);
    }
  }
  Process();
  for (size_t i = 0; i < 5; i++) {
    EXPECT_EQ(1, args[i].calls);
    EXPECT_EQ((void *)NULL, ares_request_find(channel_, args[i].id));
  }
}

TEST_P(MockRequestTest, RequestStartedFromCallbackGetsNewId)
{
  SetGoogleReply();

  RequestIdArg arg = MakeRequestIdArg(channel_);
  arg.id           = channel_->next_request_id;
  arg.resubmit     = true;
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, RequestIdCallback, &arg, NULL));
  Process();
  EXPECT_EQ(1, arg.calls);
  EXPECT_FALSE(arg.found_in_callback);
  EXPECT_GT(arg.resubmit_id, arg.id);
  EXPECT_EQ((void *)NULL, ares_request_find(channel_, arg.id));
  EXPECT_EQ((size_t)0, ares_htable_u64vp_num_keys(channel_->requests_by_id));
}

TEST_P(MockRequestTest, CancelRemovesRequestBeforeCallback)
{
  SetGoogleReply();

  RequestIdArg arg = MakeRequestIdArg(channel_);
  arg.id           = channel_->next_request_id;
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, RequestIdCallback, &arg, NULL));
  EXPECT_NE((void *)NULL, ares_request_find(channel_, arg.id));

  ares_cancel(channel_);
  EXPECT_EQ(1, arg.calls);
  EXPECT_EQ(ARES_ECANCELLED, arg.status);
  EXPECT_FALSE(arg.found_in_callback);
  EXPECT_EQ((void *)NULL, ares_request_find(channel_, arg.id));
  EXPECT_EQ((size_t)0, ares_htable_u64vp_num_keys(channel_->requests_by_id));
}

TEST_P(MockRequestTest, DestroyRemovesRequestBeforeCallback)
{
  SetGoogleReply();

  RequestIdArg arg = MakeRequestIdArg(channel_);
  arg.id           = channel_->next_request_id;
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, RequestIdCallback, &arg, NULL));
  EXPECT_NE((void *)NULL, ares_request_find(channel_, arg.id));

  ares_destroy(channel_);
  channel_ = nullptr;
  EXPECT_EQ(1, arg.calls);
  EXPECT_EQ(ARES_EDESTRUCTION, arg.status);
  EXPECT_FALSE(arg.found_in_callback);
}

static void NoopRequestCallback(void *data, ares_status_t status,
                                size_t                   timeouts,
                                const ares_dns_record_t *dnsrec)
{
  (void)data;
  (void)status;
  (void)timeouts;
  (void)dnsrec;
}

// Fail each allocation made by ares_request_create() in turn.  The first one
// is the request itself, the rest belong to registering it in the table.  A
// failed create returns NULL, consumes no ID and leaves nothing in the table.
TEST_P(MockRequestTest, RequestCreateAllocFailures)
{
  const int kMax = 16;
  int       ii;

  for (ii = 1; ii <= kMax; ii++) {
    ares_uint64_t   id = channel_->next_request_id;
    ares_request_t *request;

    ClearFails();
    SetAllocFail(ii);
    request = ares_request_create(channel_, NoopRequestCallback, NULL);
    ClearFails();

    if (request != NULL) {
      EXPECT_EQ(id, request->id);
      EXPECT_EQ(id + 1, channel_->next_request_id);
      EXPECT_EQ(request, ares_request_find(channel_, id));
      /* End it the way the library does, which also runs its callback */
      ares_deferred_cb_enter(channel_);
      ares_request_complete(request, ARES_ECANCELLED, 0, NULL);
      ares_deferred_cb_leave(channel_);
      EXPECT_EQ((void *)NULL, ares_request_find(channel_, id));
      break;
    }
    EXPECT_EQ(id, channel_->next_request_id) << "alloc #" << ii;
    EXPECT_EQ((void *)NULL, ares_request_find(channel_, id)) << "alloc #" << ii;
    EXPECT_EQ((size_t)0, ares_htable_u64vp_num_keys(channel_->requests_by_id))
      << "alloc #" << ii;
  }

  /* Alloc #1 is the request and the table insert allocates at least once
   * more, so creation failed at least twice before it succeeded.  Reaching a
   * success below kMax shows every allocation of the create was failed. */
  EXPECT_GE(ii, 3);
  EXPECT_LE(ii, kMax);
}

// Fail each of the first allocations of the synchronous send path in turn.
// Every failure must be reported once, as ARES_ENOMEM, and leave no request
// behind.  The sweep covers the allocation of the request, its insert into the
// table, the insert into all_queries and the insert by qid.
//
// The sweep runs twice.  Within a pass, a failed list-node allocation in the
// request table leaves an empty list in that table slot.  The next iteration
// reuses the same request ID, hence the same slot, and so needs one allocation
// fewer: every later allocation moves one place earlier, and the pass steps
// over the all_queries insert.  Whether a slot already holds a list depends on
// the table's random seed, so the second pass reaching the all_queries insert
// is likely rather than guaranteed.  (The window is capped at 64 allocations by
// SetAllocFail(), which is short of the connection setup that follows;
// RequestCreateAllocFailures above covers creation exactly.)
TEST_P(MockRequestTest, SendOutOfMemory)
{
  SetGoogleReply();

  const int kCount        = 64;
  int       before_create = 0;
  int       after_create  = 0;
  for (int pass = 0; pass < 2; pass++) {
    for (int ii = 1; ii <= kCount; ii++) {
      RequestIdArg arg = MakeRequestIdArg(channel_);
      arg.id           = channel_->next_request_id;

      ClearFails();
      SetAllocFail(ii);
      ares_status_t status =
        ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN,
                          ARES_REC_TYPE_A, RequestIdCallback, &arg, NULL);
      ClearFails();

      if (status == ARES_ENOMEM) {
        /* Reported synchronously, exactly once */
        EXPECT_EQ(1, arg.calls) << "pass " << pass << " alloc #" << ii;
        EXPECT_EQ(ARES_ENOMEM, arg.status)
          << "pass " << pass << " alloc #" << ii;
        if (arg.next_id_in_callback == arg.id) {
          before_create++;
        } else {
          EXPECT_EQ(arg.id + 1, arg.next_id_in_callback)
            << "pass " << pass << " alloc #" << ii;
          after_create++;
        }
      } else {
        EXPECT_EQ(ARES_SUCCESS, status) << "pass " << pass << " alloc #" << ii;
      }
      Process();
      EXPECT_EQ(1, arg.calls) << "pass " << pass << " alloc #" << ii;
      EXPECT_FALSE(arg.found_in_callback)
        << "pass " << pass << " alloc #" << ii;
      EXPECT_EQ((void *)NULL, ares_request_find(channel_, arg.id))
        << "pass " << pass << " alloc #" << ii;
      EXPECT_EQ((size_t)0, ares_htable_u64vp_num_keys(channel_->requests_by_id))
        << "pass " << pass << " alloc #" << ii;
      EXPECT_EQ((size_t)0, ares_queue_active_queries(channel_))
        << "pass " << pass << " alloc #" << ii;
    }
  }
  /* The request is not yet created for some failures and exists for others. */
  EXPECT_GE(before_create, 4);
  EXPECT_GE(after_create, 4);
}

INSTANTIATE_TEST_SUITE_P(AddressFamilies, MockRequestTest,
                         ::testing::ValuesIn(ares::test::families_modes),
                         PrintFamilyMode);
#endif /* !CARES_SYMBOL_HIDING */

// Deferred callbacks.  A callback never runs inline from inside a c-ares state
// change: every result, including a failure to start the lookup, goes onto the
// channel's completion list, and the outermost c-ares call delivers that list
// in one loop just before it returns.  The one exception is a failure to
// allocate the request itself, reported inline with ARES_ENOMEM before any
// channel state changes.
//
// "Depth" below is how many of the test's callbacks are on the stack at once.
// Delivery from one loop keeps it at 1: a callback caused by another callback
// runs after that one returns, never inside it.

struct DeferredLog {
  ares_channel_t          *channel;
  std::vector<std::string> events;
  int                      depth;
  int                      max_depth;
  int                      calls;
  // Remaining resubmissions for the chain test.
  int                      resubmit;
  // Set by the inner callback when it runs, read by the submitting callback.
  bool                     inner_done;

  explicit DeferredLog(ares_channel_t *chan)
    : channel(chan), depth(0), max_depth(0), calls(0), resubmit(0),
      inner_done(false)
  {
  }

  void Enter()
  {
    calls++;
    depth++;
    if (depth > max_depth) {
      max_depth = depth;
    }
  }

  void Leave()
  {
    depth--;
  }
};

static std::string DeferredStatus(ares_status_t status)
{
  return ares_strerror((int)status);
}

static void DeferredInnerCallback(void *arg, ares_status_t status,
                                  size_t                   timeouts,
                                  const ares_dns_record_t *dnsrec)
{
  DeferredLog *log = static_cast<DeferredLog *>(arg);
  (void)timeouts;
  (void)dnsrec;
  log->Enter();
  log->inner_done = true;
  log->events.push_back(std::string("inner:") + DeferredStatus(status));
  log->Leave();
}

static void DeferredInnerLegacyCallback(void *arg, int status, int timeouts,
                                        unsigned char *abuf, int alen)
{
  (void)abuf;
  (void)alen;
  DeferredInnerCallback(arg, (ares_status_t)status, (size_t)timeouts, NULL);
}

// One way of starting a lookup that ends without going on the wire.
struct DeferredFailureKind {
  const char   *name;
  ares_status_t expected;
  // Starts the lookup with DeferredInnerCallback and the log as its argument.
  void (*submit)(DeferredLog *log, const char *cached_name);
};

static void SubmitOnion(DeferredLog *log, const char *cached_name)
{
  (void)cached_name;
  ares_query_dnsrec(log->channel, "example.onion", ARES_CLASS_IN,
                    ARES_REC_TYPE_A, DeferredInnerCallback, log, NULL);
}

static void SubmitNullName(DeferredLog *log, const char *cached_name)
{
  (void)cached_name;
  ares_query_dnsrec(log->channel, NULL, ARES_CLASS_IN, ARES_REC_TYPE_A,
                    DeferredInnerCallback, log, NULL);
}

static void SubmitShortLegacySend(DeferredLog *log, const char *cached_name)
{
  const unsigned char qbuf[4] = { 0, 0, 0, 0 };
  (void)cached_name;
  ares_send(log->channel, qbuf, (int)sizeof(qbuf), DeferredInnerLegacyCallback,
            log);
}

static void SubmitCacheHit(DeferredLog *log, const char *cached_name)
{
  ares_query_dnsrec(log->channel, cached_name, ARES_CLASS_IN, ARES_REC_TYPE_A,
                    DeferredInnerCallback, log, NULL);
}

static void SubmitNoServers(DeferredLog *log, const char *cached_name)
{
  char *servers = ares_get_servers_csv(log->channel);
  (void)cached_name;
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(log->channel, ""));
  ares_query_dnsrec(log->channel, "www.example.com", ARES_CLASS_IN,
                    ARES_REC_TYPE_A, DeferredInnerCallback, log, NULL);
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(log->channel, servers));
  ares_free_string(servers);
}

static const DeferredFailureKind deferred_failure_kinds[] = {
  { "onion",     ARES_ENOTFOUND, SubmitOnion           },
  { "null-name", ARES_EFORMERR,  SubmitNullName        },
  { "short-buf", ARES_EBADQUERY, SubmitShortLegacySend },
  { "cache-hit", ARES_SUCCESS,   SubmitCacheHit        },
  { "no-server", ARES_ENOSERVER, SubmitNoServers       },
};

struct DeferredOuterArg {
  DeferredLog               *log;
  const DeferredFailureKind *kind;
  const char                *name;
};

// Runs from answer processing and starts a lookup that ends at once.
static void DeferredOuterCallback(void *arg, ares_status_t status,
                                  size_t                   timeouts,
                                  const ares_dns_record_t *dnsrec)
{
  DeferredOuterArg *outer = static_cast<DeferredOuterArg *>(arg);
  (void)timeouts;
  (void)dnsrec;
  outer->log->Enter();
  EXPECT_EQ(ARES_SUCCESS, status);
  outer->log->events.push_back("outer-begin");
  outer->kind->submit(outer->log, outer->name);
  outer->log->events.push_back(outer->log->inner_done ? "returned-after-inner"
                                                      : "returned");
  outer->log->events.push_back("outer-end");
  outer->log->Leave();
}

class MockDeferredCallbackTest
  : public MockChannelOptsTest,
    public ::testing::WithParamInterface<std::pair<int, bool>> {
public:
  // The query cache is on, for lookups answered without going on the wire.
  MockDeferredCallbackTest()
    : MockChannelOptsTest(1, GetParam().first, GetParam().second, false,
                          FillOptions(&opts_), ARES_OPT_QUERY_CACHE)
  {
  }

  static struct ares_options *FillOptions(struct ares_options *opts)
  {
    memset(opts, 0, sizeof(*opts));
    opts->qcache_max_ttl = 3600;
    return opts;
  }

  // Answer an A query for name with a cacheable record.
  void Answer(const std::string &name)
  {
    DNSPacket *reply = new DNSPacket();
    reply->set_response()
      .set_aa()
      .add_question(new DNSQuestion(name, T_A))
      .add_answer(new DNSARR(name, 100, { 1, 2, 3, 4 }));
    replies_.push_back(std::unique_ptr<DNSPacket>(reply));
    ON_CALL(server_, OnRequest(name, T_A))
      .WillByDefault(SetReply(&server_, reply));
  }

  std::vector<std::unique_ptr<DNSPacket>> replies_;

private:
  struct ares_options opts_;
};

// A lookup that ends without going on the wire, started from inside a
// callback, has its callback run once that callback returns -- not inline,
// from inside the call that started it.
TEST_P(MockDeferredCallbackTest, SyncFailureFromCallbackRunsAfterIt)
{
  for (size_t i = 0;
       i < sizeof(deferred_failure_kinds) / sizeof(*deferred_failure_kinds);
       i++) {
    const DeferredFailureKind *kind = &deferred_failure_kinds[i];
    std::string                name = std::string(kind->name) + ".example.com";
    SCOPED_TRACE(kind->name);
    Answer(name);
    // Only the outer lookup goes on the wire: the cache hit is answered
    // without it.
    EXPECT_CALL(server_, OnRequest(name, T_A)).Times(1);

    DeferredLog      log(channel_);
    DeferredOuterArg outer = { &log, kind, name.c_str() };
    EXPECT_EQ(ARES_SUCCESS,
              ares_query_dnsrec(channel_, name.c_str(), ARES_CLASS_IN,
                                ARES_REC_TYPE_A, DeferredOuterCallback, &outer,
                                NULL));
    Process();

    std::vector<std::string> expected;
    expected.push_back("outer-begin");
    expected.push_back("returned");
    expected.push_back("outer-end");
    expected.push_back(std::string("inner:") + DeferredStatus(kind->expected));
    EXPECT_EQ(expected, log.events);
    EXPECT_EQ(1, log.max_depth);
    EXPECT_EQ(2, log.calls);
  }
}

// The same failures started at the top level still have their callback run
// exactly once, before the public call returns.
TEST_P(MockDeferredCallbackTest, SyncFailureRunsBeforeCallReturns)
{
  Answer("www.google.com");
  QueryResult primed;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &primed, NULL);
  Process();
  EXPECT_TRUE(primed.done_);

  for (size_t i = 0;
       i < sizeof(deferred_failure_kinds) / sizeof(*deferred_failure_kinds);
       i++) {
    const DeferredFailureKind *kind = &deferred_failure_kinds[i];
    SCOPED_TRACE(kind->name);

    DeferredLog log(channel_);
    kind->submit(&log, "www.google.com");
    std::vector<std::string> expected;
    expected.push_back(std::string("inner:") + DeferredStatus(kind->expected));
    EXPECT_EQ(expected, log.events);
    EXPECT_EQ(0u, ares_queue_active_queries(channel_));
  }
}

struct DeferredNoMemArg {
  DeferredLog *log;
  int          inline_nomem;
  int          deferred_nomem;
  int          inner_expected;
};

// Fails each allocation of a lookup started from inside a callback in turn.
static void DeferredNoMemOuterCallback(void *arg, ares_status_t status,
                                       size_t                   timeouts,
                                       const ares_dns_record_t *dnsrec)
{
  DeferredNoMemArg *nomem = static_cast<DeferredNoMemArg *>(arg);
  DeferredLog      *log   = nomem->log;
  (void)status;
  (void)timeouts;
  (void)dnsrec;
  log->Enter();

  for (int ii = 1; ii <= 32; ii++) {
    size_t        active = ares_queue_active_queries(log->channel);
    ares_status_t rc;

    log->inner_done = false;
    LibraryTest::ClearFails();
    LibraryTest::SetAllocFail(ii);
    rc = ares_query_dnsrec(log->channel, "nomem.example.com", ARES_CLASS_IN,
                           ARES_REC_TYPE_A, DeferredInnerCallback, log, NULL);
    LibraryTest::ClearFails();
    nomem->inner_expected++;

    if (log->inner_done) {
      // Only allocating the request itself may fail inline, and then nothing
      // in the channel has changed.
      EXPECT_EQ(ARES_ENOMEM, rc) << ii;
      EXPECT_EQ(active, ares_queue_active_queries(log->channel)) << ii;
      nomem->inline_nomem++;
    } else if (rc == ARES_ENOMEM) {
      nomem->deferred_nomem++;
    }
  }

  log->Leave();
}

// Out of memory while starting a lookup is delivered through the completion
// list like any other failure, except when the request itself cannot be
// allocated.  Either way the callback runs exactly once.
TEST_P(MockDeferredCallbackTest, OutOfMemoryFromCallback)
{
  Answer("www.google.com");
  Answer("nomem.example.com");

  DeferredLog      log(channel_);
  DeferredNoMemArg nomem = { &log, 0, 0, 0 };
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    DeferredNoMemOuterCallback, &nomem, NULL);
  Process();

  EXPECT_GE(nomem.inline_nomem, 1);
  EXPECT_GE(nomem.deferred_nomem, 3);
  // Every lookup started in the sweep got exactly one callback, and the outer
  // one got its own.  Only the inline failures ran inside the outer callback.
  EXPECT_EQ(nomem.inner_expected + 1, log.calls);
  EXPECT_EQ(2, log.max_depth);
  EXPECT_EQ(0u, ares_queue_active_queries(channel_));
}

// The first allocation of ares_send_dnsrec() is the request.  Failing it
// reports ARES_ENOMEM inline, before the call returns, with no lookup left
// behind.
TEST_P(MockDeferredCallbackTest, RequestAllocFailureIsInline)
{
  ares_dns_record_t *req = nullptr;
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&req, 0, ARES_FLAG_RD, ARES_OPCODE_QUERY,
                                   ARES_RCODE_NOERROR));
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(req, "www.google.com", ARES_REC_TYPE_A,
                                      ARES_CLASS_IN));

  DeferredLog log(channel_);
  SetAllocFail(1);
  EXPECT_EQ(ARES_ENOMEM,
            ares_send_dnsrec(channel_, req, DeferredInnerCallback, &log, NULL));
  ClearFails();
  ares_dns_record_destroy(req);

  std::vector<std::string> expected;
  expected.push_back("inner:" + DeferredStatus(ARES_ENOMEM));
  EXPECT_EQ(expected, log.events);
  EXPECT_EQ(0u, ares_queue_active_queries(channel_));
}

static void DeferredResubmitCallback(void *arg, ares_status_t status,
                                     size_t                   timeouts,
                                     const ares_dns_record_t *dnsrec)
{
  DeferredLog *log = static_cast<DeferredLog *>(arg);
  (void)timeouts;
  (void)dnsrec;
  log->Enter();
  log->events.push_back(DeferredStatus(status));
  if (log->resubmit > 0) {
    log->resubmit--;
    ares_query_dnsrec(log->channel, "www.google.com", ARES_CLASS_IN,
                      ARES_REC_TYPE_A, DeferredResubmitCallback, log, NULL);
  }
  log->Leave();
}

// A callback that starts another lookup which is answered from the cache, many
// times over.  Delivered recursively this would need one stack frame set per
// lookup; delivered from one loop the stack never grows.
TEST_P(MockDeferredCallbackTest, ResubmitChainDoesNotRecurse)
{
  Answer("www.google.com");
  QueryResult primed;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &primed, NULL);
  Process();
  EXPECT_TRUE(primed.done_);

  const int   kChain = 20000;
  DeferredLog log(channel_);
  log.resubmit = kChain;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    DeferredResubmitCallback, &log, NULL);

  // Every one ran before the first call returned.
  EXPECT_EQ(kChain + 1, log.calls);
  EXPECT_EQ(1, log.max_depth);
  EXPECT_EQ(0, log.resubmit);
  EXPECT_EQ(0u, ares_queue_active_queries(channel_));
}

struct DeferredCancelArg {
  DeferredLog *log;
  QueryResult  late;
  int          cancelled;
};

static void DeferredCancelledCallback(void *arg, ares_status_t status,
                                      size_t                   timeouts,
                                      const ares_dns_record_t *dnsrec)
{
  DeferredCancelArg *cancel = static_cast<DeferredCancelArg *>(arg);
  (void)timeouts;
  (void)dnsrec;
  cancel->log->Enter();
  EXPECT_EQ(ARES_ECANCELLED, status);
  cancel->cancelled++;
  // Started after the cancel, so it is not cancelled.
  if (cancel->cancelled == 1) {
    ares_query_dnsrec(cancel->log->channel, "late.example.com", ARES_CLASS_IN,
                      ARES_REC_TYPE_A, QueryCallback, &cancel->late, NULL);
  }
  cancel->log->Leave();
}

static void DeferredCancellingCallback(void *arg, ares_status_t status,
                                       size_t                   timeouts,
                                       const ares_dns_record_t *dnsrec)
{
  DeferredCancelArg *cancel = static_cast<DeferredCancelArg *>(arg);
  (void)timeouts;
  (void)dnsrec;
  cancel->log->Enter();
  EXPECT_EQ(ARES_SUCCESS, status);
  // Outstanding now, so this one is cancelled with the other.
  ares_query_dnsrec(cancel->log->channel, "never.example.com", ARES_CLASS_IN,
                    ARES_REC_TYPE_AAAA, DeferredCancelledCallback, cancel,
                    NULL);
  ares_cancel(cancel->log->channel);
  // The cancelled callbacks have not run yet: they run after this one.
  EXPECT_EQ(0, cancel->cancelled);
  cancel->log->Leave();
}

// ares_cancel() and new lookups from inside a callback delivered by answer
// processing.  Each callback runs exactly once, and none inside another.
TEST_P(MockDeferredCallbackTest, CancelAndResubmitFromCallback)
{
  Answer("www.google.com");
  Answer("late.example.com");

  DeferredLog       log(channel_);
  DeferredCancelArg cancel;
  cancel.log       = &log;
  cancel.cancelled = 0;

  // Never answered, so it is still outstanding when the other completes.
  ares_query_dnsrec(channel_, "never.example.com", ARES_CLASS_IN,
                    ARES_REC_TYPE_A, DeferredCancelledCallback, &cancel, NULL);
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    DeferredCancellingCallback, &cancel, NULL);
  Process();

  EXPECT_EQ(2, cancel.cancelled);
  EXPECT_EQ(3, log.calls);
  EXPECT_EQ(1, log.max_depth);
  EXPECT_TRUE(cancel.late.done_);
  EXPECT_EQ(ARES_SUCCESS, cancel.late.status_);
  EXPECT_EQ(0u, ares_queue_active_queries(channel_));
}

static void DeferredDestroyRetryCallback(void *arg, ares_status_t status,
                                         size_t                   timeouts,
                                         const ares_dns_record_t *dnsrec)
{
  DeferredLog *log = static_cast<DeferredLog *>(arg);
  (void)timeouts;
  (void)dnsrec;
  log->Enter();
  log->events.push_back(DeferredStatus(status));
  // Retry on any failure, the pattern ares_destroy(3) bounds.  Also cancel,
  // which has nothing left to do while the channel is being destroyed.
  ares_cancel(log->channel);
  ares_query_dnsrec(log->channel, "www.google.com", ARES_CLASS_IN,
                    ARES_REC_TYPE_A, DeferredDestroyRetryCallback, log, NULL);
  log->Leave();
}

// A callback that retries on ARES_EDESTRUCTION while ares_destroy() runs.  The
// retry is refused and notified once, after the callback returns.  The retry
// made from that notification is refused without another.
TEST_P(MockDeferredCallbackTest, RetryOnDestructionDoesNotRecurse)
{
  const int   kQueries = 3;
  DeferredLog log(channel_);

  // Never answered, so all are outstanding when the channel goes down.
  for (int i = 0; i < kQueries; i++) {
    EXPECT_EQ(ARES_SUCCESS,
              ares_query_dnsrec(channel_, "never.example.com", ARES_CLASS_IN,
                                ARES_REC_TYPE_A, DeferredDestroyRetryCallback,
                                &log, NULL));
  }

  ares_destroy(channel_);
  channel_ = nullptr; /* destroyed here, don't let the fixture repeat it */

  // Each outstanding query, then each refused retry, exactly once.
  EXPECT_EQ(2 * kQueries, log.calls);
  EXPECT_EQ(1, log.max_depth);
  std::vector<std::string> expected(2 * kQueries,
                                    DeferredStatus(ARES_EDESTRUCTION));
  EXPECT_EQ(expected, log.events);
}

struct DeferredFollowUpArg {
  ares_channel_t *channel;
  QueryResult     follow_up;
  ares_status_t   status;
};

static void DeferredFollowUpCallback(void *arg, ares_status_t status,
                                     size_t                   timeouts,
                                     const ares_dns_record_t *dnsrec)
{
  DeferredFollowUpArg *follow = static_cast<DeferredFollowUpArg *>(arg);
  (void)timeouts;
  (void)dnsrec;
  follow->status = status;
  ares_query_dnsrec(follow->channel, "late.example.com", ARES_CLASS_IN,
                    ARES_REC_TYPE_A, QueryCallback, &follow->follow_up, NULL);
}

// The connection is only closed as idle once the callbacks have run, so a
// lookup started from a callback still reuses it rather than opening another,
// as it did when the callback ran inline.  Covers callbacks delivered by answer
// processing and by ares_cancel().
TEST_P(MockDeferredCallbackTest, FollowUpFromCallbackReusesConnection)
{
  Answer("www.google.com");
  Answer("late.example.com");

  int created = 0;
  ares_set_socket_callback(channel_, CountSocketCreate, &created);

  DeferredFollowUpArg answered;
  answered.channel = channel_;
  answered.status  = ARES_SUCCESS;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    DeferredFollowUpCallback, &answered, NULL);
  Process();
  EXPECT_EQ(ARES_SUCCESS, answered.status);
  EXPECT_TRUE(answered.follow_up.done_);
  EXPECT_EQ(1, created);

  // Never answered, so it is still outstanding when it is cancelled.
  DeferredFollowUpArg cancelled;
  cancelled.channel = channel_;
  cancelled.status  = ARES_SUCCESS;
  created           = 0;
  ares_query_dnsrec(channel_, "never.example.com", ARES_CLASS_IN,
                    ARES_REC_TYPE_A, DeferredFollowUpCallback, &cancelled,
                    NULL);
  ares_cancel(channel_);
  EXPECT_EQ(ARES_ECANCELLED, cancelled.status);
  Process();
  EXPECT_TRUE(cancelled.follow_up.done_);
  EXPECT_EQ(ARES_SUCCESS, cancelled.follow_up.status_);
  EXPECT_EQ(1, created);
}

static void DeferredCancelChannelCallback(void *arg, ares_status_t status,
                                          size_t                   timeouts,
                                          const ares_dns_record_t *dnsrec)
{
  (void)timeouts;
  (void)dnsrec;
  EXPECT_EQ(ARES_SUCCESS, status);
  ares_cancel(static_cast<ares_channel_t *>(arg));
}

// The same with ares_cancel() called from a callback.  The cancelled lookup's
// callback runs only after that callback returns, and the connection must
// still be open for the lookup it starts.
TEST_P(MockDeferredCallbackTest, FollowUpFromNestedCancelReusesConnection)
{
  Answer("www.google.com");
  Answer("late.example.com");

  int created = 0;
  ares_set_socket_callback(channel_, CountSocketCreate, &created);

  // Never answered, so it is still outstanding when it is cancelled.
  DeferredFollowUpArg cancelled;
  cancelled.channel = channel_;
  cancelled.status  = ARES_SUCCESS;
  ares_query_dnsrec(channel_, "never.example.com", ARES_CLASS_IN,
                    ARES_REC_TYPE_A, DeferredFollowUpCallback, &cancelled,
                    NULL);
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    DeferredCancelChannelCallback, channel_, NULL);
  Process();

  EXPECT_EQ(ARES_ECANCELLED, cancelled.status);
  EXPECT_TRUE(cancelled.follow_up.done_);
  EXPECT_EQ(ARES_SUCCESS, cancelled.follow_up.status_);
  EXPECT_EQ(1, created);
}

INSTANTIATE_TEST_SUITE_P(AddressFamilies, MockDeferredCallbackTest,
                         ::testing::ValuesIn(ares::test::families_modes),
                         PrintFamilyMode);

} /* namespace */

} /* namespace test */
} /* namespace ares */
