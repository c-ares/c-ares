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

/* Request queue: in-flight merging of identical queries.
 *
 * Several scenarios are ported from the query queue tests that Cameron Crippen
 * wrote for c-ares pull request #1308 (test/ares-test-mock-queue.cc there):
 * one wire request for identical callers, opcodes and near-identical requests
 * that never merge, joining active and waiting transactions, merging with and
 * without the cache, cancellation of merged callers, the join stop after a
 * routing change, merged getaddrinfo callers with different retry needs, and
 * allocation failures on a join. */

#include "ares-test-ai.h"
#include "dns-proto.h"

#include <functional>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace ares {
namespace test {

namespace {

struct MergeResult {
  int                      calls    = 0;
  ares_status_t            status   = ARES_SUCCESS;
  size_t                   timeouts = 0;
  /* The response the callback got.  Only valid during the callback; kept to
   * compare which callers got the same one. */
  const ares_dns_record_t *dnsrec = nullptr;
  /* ID of the response, which is the query ID the query had on the wire */
  unsigned short           id      = 0;
  size_t                   answers = 0;
  /* Name in the question of the response, in the case the callback got */
  std::string              question;
  /* Run from the callback, after the fields above are filled in */
  std::function<void()>    on_done;
};

void MergeCallback(void *arg, ares_status_t status, size_t timeouts,
                   const ares_dns_record_t *dnsrec)
{
  MergeResult          *result  = static_cast<MergeResult *>(arg);
  std::function<void()> on_done = result->on_done;

  result->calls++;
  result->status   = status;
  result->timeouts = timeouts;
  result->dnsrec   = dnsrec;
  /* Reading the response in every callback shows, under ASAN, that a shared
   * response lives until the last of them has returned. */
  if (dnsrec != nullptr) {
    result->id      = ares_dns_record_get_id(dnsrec);
    result->answers = ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_ANSWER);

    const char *name = nullptr;
    if (ares_dns_record_query_get(dnsrec, 0, &name, nullptr, nullptr) ==
        ARES_SUCCESS) {
      result->question = name;
    }
  }
  if (on_done) {
    on_done();
  }
}

void SetAnswer(DNSPacket *reply, const std::string &name)
{
  reply->set_response()
    .set_aa()
    .add_question(new DNSQuestion(name, T_A))
    .add_answer(new DNSARR(name, 60, { 192, 0, 2, 1 }));
}

void SetAnswerAAAA(DNSPacket *reply, const std::string &name)
{
  reply->set_response()
    .set_aa()
    .add_question(new DNSQuestion(name, T_AAAA))
    .add_answer(new DNSAaaaRR(
      name, 60,
      { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01 }));
}

/* Set the queue limits and the merging switch.  Only works while the channel
 * is idle. */
void SetQueue(ares_channel_t *channel, size_t max_active, size_t max_pending,
              bool merge)
{
  ASSERT_EQ(ARES_SUCCESS,
            ares_set_query_queue_options(channel, max_active, max_pending,
                                         merge ? ARES_TRUE : ARES_FALSE));
}

/* Set the server list to the one the channel has.  This is a server list
 * change all the same. */
void ResetServers(ares_channel_t *channel)
{
  char *csv = ares_get_servers_csv(channel);
  ASSERT_NE(nullptr, csv);
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_ports_csv(channel, csv));
  ares_free_string(csv);
}

/* Counts the requests that reach the server, by name and type, and answers
 * each with the reply set for it.  The first `drop` requests for a name and
 * type get no answer, and so do names without a reply. */
struct Wire {
  explicit Wire(MockServer *server) : server_(server)
  {
  }

  void Reply(const std::string &name, int type, const DNSPacket *reply,
             int drop = 0)
  {
    replies_[{ name, type }] = reply;
    drops_[{ name, type }]   = drop;
  }

  int Count(const std::string &name, int type) const
  {
    auto it = counts_.find({ name, type });
    return it == counts_.end() ? 0 : it->second;
  }

  int Total() const
  {
    int total = 0;
    for (const auto &it : counts_) {
      total += it.second;
    }
    return total;
  }

  void OnRequest(const std::string &name, int type)
  {
    std::pair<std::string, int> key(name, type);
    int                         n = ++counts_[key];

    if (on_request) {
      on_request(name, type, n);
    }
    if (replies_.count(key) == 0 || n <= drops_[key]) {
      server_->SetReplyData(std::vector<byte>());
    } else {
      server_->SetReply(replies_[key]);
    }
  }

  /* Run for every request before it is answered.  Test code, not a library
   * callback, so it may call any public function. */
  std::function<void(const std::string &, int, int)> on_request;

private:
  MockServer                                              *server_;
  std::map<std::pair<std::string, int>, const DNSPacket *> replies_;
  std::map<std::pair<std::string, int>, int>               drops_;
  std::map<std::pair<std::string, int>, int>               counts_;
};

/* A query like ares_send_dnsrec() callers build, with every wire-relevant
 * field a test may vary. */
struct QuerySpec {
  unsigned short      id        = 0x1234;
  std::string         name      = "x.example";
  ares_dns_class_t    qclass    = ARES_CLASS_IN;
  ares_dns_rec_type_t type      = ARES_REC_TYPE_A;
  ares_dns_opcode_t   opcode    = ARES_OPCODE_QUERY;
  unsigned short      flags     = ARES_FLAG_RD;
  bool                edns      = true;
  unsigned short      udp_size  = 1232;
  bool                dnssec_ok = false;
  bool                nsid      = false;
};

ares_dns_record_t *BuildQuery(const QuerySpec &spec)
{
  ares_dns_record_t *rec = nullptr;
  ares_dns_rr_t     *opt = nullptr;

  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&rec, spec.id, spec.flags, spec.opcode,
                                   ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_record_query_add(rec, spec.name.c_str(),
                                                    spec.type, spec.qclass));
  if (spec.edns) {
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_record_rr_add(&opt, rec, ARES_SECTION_ADDITIONAL, "",
                                     ARES_REC_TYPE_OPT, ARES_CLASS_IN, 0));
    ares_dns_rr_set_u16(opt, ARES_RR_OPT_UDP_SIZE, spec.udp_size);
    ares_dns_rr_set_u8(opt, ARES_RR_OPT_VERSION, 0);
    ares_dns_rr_set_u16(opt, ARES_RR_OPT_FLAGS, spec.dnssec_ok ? 0x8000 : 0);
    if (spec.nsid) {
      ares_dns_rr_set_opt(opt, ARES_RR_OPT_OPTIONS, ARES_OPT_PARAM_NSID,
                          nullptr, 0);
    }
  }
  return rec;
}

struct ares_options *MergeOptions(struct ares_options *opts, int timeout_ms,
                                  int tries)
{
  memset(opts, 0, sizeof(*opts));
  opts->timeout = timeout_ms;
  opts->tries   = tries;
  return opts;
}

size_t CountFamily(const AddrInfo &ai, int family)
{
  size_t                     count = 0;
  struct ares_addrinfo_node *node;

  for (node = ai ? ai->nodes : nullptr; node != nullptr; node = node->ai_next) {
    if (node->ai_family == family) {
      count++;
    }
  }
  return count;
}

} /* namespace */

/* The test channels have DNS 0x20 on over UDP and the query cache off, so
 * every merge below happens with the case of the name randomized and no
 * cache. */
class MergeTest : public MockChannelOptsTest,
                  public ::testing::WithParamInterface<std::pair<int, bool>> {
public:
  MergeTest()
    : MockChannelOptsTest(1, GetParam().first, GetParam().second, false,
                          MergeOptions(&opts_, 100, 2),
                          ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES)
  {
  }

protected:
  ares_status_t Query(const std::string &name, MergeResult *result,
                      unsigned short     *qid  = nullptr,
                      ares_dns_rec_type_t type = ARES_REC_TYPE_A)
  {
    return ares_query_dnsrec(channel_, name.c_str(), ARES_CLASS_IN, type,
                             MergeCallback, result, qid);
  }

  ares_status_t Send(const QuerySpec &spec, MergeResult *result,
                     unsigned short *qid)
  {
    ares_dns_record_t *rec = BuildQuery(spec);
    ares_status_t      status =
      ares_send_dnsrec(channel_, rec, MergeCallback, result, qid);
    ares_dns_record_destroy(rec);
    return status;
  }

  void Route(Wire *wire)
  {
    EXPECT_CALL(server_, OnRequest(testing::_, testing::_))
      .WillRepeatedly([wire](const std::string &name, int type) {
        wire->OnRequest(name, type);
      });
  }

private:
  struct ares_options opts_;
};

/* AC1 and AC8: identical requests produce one wire request, and every caller
 * gets its own callback with the same status, timeout count and borrowed
 * response, whose ID is the query ID every caller was told. */
TEST_P(MergeTest, IdenticalQueriesShareOneTransaction)
{
  Wire           wire(&server_);
  DNSPacket      reply;
  MergeResult    results[4];
  unsigned short qids[4] = { 0, 0, 0, 0 };

  SetAnswer(&reply, "x.example");
  wire.Reply("x.example", T_A, &reply);
  Route(&wire);

  for (size_t i = 0; i < 4; i++) {
    EXPECT_EQ(ARES_SUCCESS, Query("x.example", &results[i], &qids[i]));
  }
  Process();

  EXPECT_EQ(1, wire.Count("x.example", T_A));
  for (size_t i = 0; i < 4; i++) {
    EXPECT_EQ(1, results[i].calls);
    EXPECT_EQ(ARES_SUCCESS, results[i].status);
    EXPECT_EQ(size_t{ 1 }, results[i].answers);
    EXPECT_EQ(qids[0], qids[i]);
    EXPECT_EQ(qids[0], results[i].id);
    EXPECT_EQ(results[0].timeouts, results[i].timeouts);
    EXPECT_NE(nullptr, results[i].dnsrec);
    EXPECT_EQ(results[0].dnsrec, results[i].dnsrec);
  }
}

/* DNS 0x20 randomizes the case of the name once for the shared transaction, and
 * every caller gets the name back in the case it asked for, also when the
 * transaction is sent again. */
TEST_P(MergeTest, SharedAnswerHasTheCaseThatWasAskedFor)
{
  const std::string asked = "Www.SomeLongDomainnameBecausePRNG.example";
  const std::string lower = "www.somelongdomainnamebecauseprng.example";

  for (int drop : { 0, 1 }) {
    SCOPED_TRACE(drop);
    Wire        wire(&server_);
    DNSPacket   reply;
    MergeResult results[3];

    SetAnswer(&reply, lower);
    wire.Reply(lower, T_A, &reply, drop);
    testing::Mock::VerifyAndClearExpectations(&server_);
    Route(&wire);

    for (MergeResult &result : results) {
      EXPECT_EQ(ARES_SUCCESS, Query(asked, &result));
    }
    Process();

    EXPECT_EQ(1 + drop, wire.Count(lower, T_A));
    for (const MergeResult &result : results) {
      EXPECT_EQ(1, result.calls);
      EXPECT_EQ(ARES_SUCCESS, result.status);
      EXPECT_EQ(asked, result.question);
    }
  }
}

/* Lookups whose names differ only in case do not share a transaction, so each
 * gets the name back in its own case. */
TEST_P(MergeTest, NamesThatDifferInCaseStaySeparate)
{
  const std::string lower    = "www.somelongdomainnamebecauseprng.example";
  const std::string asked[4] = { "Www.SomeLongDomainnameBecausePRNG.example",
                                 lower,
                                 "Www.SomeLongDomainnameBecausePRNG.example",
                                 lower };
  Wire              wire(&server_);
  DNSPacket         reply;
  MergeResult       results[4];
  unsigned short    qids[4] = { 0, 0, 0, 0 };

  SetAnswer(&reply, lower);
  wire.Reply(lower, T_A, &reply);
  Route(&wire);

  for (size_t i = 0; i < 4; i++) {
    EXPECT_EQ(ARES_SUCCESS, Query(asked[i], &results[i], &qids[i]));
  }
  Process();

  EXPECT_EQ(qids[0], qids[2]);
  EXPECT_EQ(qids[1], qids[3]);
  EXPECT_NE(qids[0], qids[1]);
  EXPECT_EQ(2, wire.Count(lower, T_A));
  for (size_t i = 0; i < 4; i++) {
    EXPECT_EQ(1, results[i].calls) << i;
    EXPECT_EQ(ARES_SUCCESS, results[i].status) << i;
    EXPECT_EQ(qids[i], results[i].id) << i;
    EXPECT_EQ(asked[i], results[i].question) << i;
  }
}

/* AC7: with merging off, each request gets its own transaction */
TEST_P(MergeTest, MergingOffSendsEveryRequest)
{
  Wire                     wire(&server_);
  DNSPacket                reply;
  MergeResult              results[3];
  unsigned short           qids[3] = { 0, 0, 0 };
  std::set<unsigned short> distinct;

  SetQueue(channel_, 0, 0, false);
  SetAnswer(&reply, "x.example");
  wire.Reply("x.example", T_A, &reply);
  Route(&wire);

  for (size_t i = 0; i < 3; i++) {
    EXPECT_EQ(ARES_SUCCESS, Query("x.example", &results[i], &qids[i]));
    distinct.insert(qids[i]);
  }
  Process();

  EXPECT_EQ(3, wire.Count("x.example", T_A));
  EXPECT_EQ(size_t{ 3 }, distinct.size());
  for (size_t i = 0; i < 3; i++) {
    EXPECT_EQ(1, results[i].calls);
    EXPECT_EQ(ARES_SUCCESS, results[i].status);
    EXPECT_EQ(qids[i], results[i].id);
  }
}

/* AC2: DNS UPDATE never merges, so each change reaches the server.  The mock
 * server only reads QUERY and UPDATE requests, so it counts UPDATE. */
TEST_P(MergeTest, UpdateNeverMerges)
{
  Wire           wire(&server_);
  QuerySpec      spec;
  MergeResult    results[2];
  unsigned short qids[2] = { 0, 0 };

  Route(&wire);
  spec.opcode = ARES_OPCODE_UPDATE;
  spec.flags  = 0;
  spec.edns   = false;
  spec.type   = ARES_REC_TYPE_SOA;
  spec.name   = "example";

  for (size_t i = 0; i < 2; i++) {
    EXPECT_EQ(ARES_SUCCESS, Send(spec, &results[i], &qids[i]));
  }
  EXPECT_NE(qids[0], qids[1]);
  Process();

  EXPECT_EQ(4, wire.Count("example", T_SOA)); /* Two tries each */
  for (size_t i = 0; i < 2; i++) {
    EXPECT_EQ(1, results[i].calls);
    EXPECT_EQ(ARES_ETIMEOUT, results[i].status);
  }
}

/* AC2: the other opcodes never merge either.  Each request holds a query ID of
 * its own. */
TEST_P(MergeTest, OtherOpcodesNeverMerge)
{
  const ares_dns_opcode_t opcodes[] = { ARES_OPCODE_IQUERY, ARES_OPCODE_STATUS,
                                        ARES_OPCODE_NOTIFY };

  for (ares_dns_opcode_t opcode : opcodes) {
    QuerySpec      spec;
    MergeResult    results[2];
    unsigned short qids[2] = { 0, 0 };

    spec.opcode = opcode;
    for (size_t i = 0; i < 2; i++) {
      EXPECT_EQ(ARES_SUCCESS, Send(spec, &results[i], &qids[i]));
    }
    EXPECT_NE(qids[0], qids[1]) << opcode;

    ares_cancel(channel_);
    for (size_t i = 0; i < 2; i++) {
      EXPECT_EQ(1, results[i].calls);
      EXPECT_EQ(ARES_ECANCELLED, results[i].status);
    }
  }
}

/* AC3: requests that differ in any wire-relevant content stay separate, and
 * only the query ID is ignored.  Every request that goes on the wire holds a
 * query ID no other one holds, so a request that joined reports the ID of
 * the transaction it joined. */
TEST_P(MergeTest, NearIdenticalRequestsStaySeparate)
{
  std::vector<QuerySpec> variants;
  QuerySpec              base;
  QuerySpec              spec;
  MergeResult            base_result;
  MergeResult            same_result;
  unsigned short         base_qid = 0;
  unsigned short         same_qid = 0;

  spec        = base;
  spec.qclass = ARES_CLASS_CHAOS;
  variants.push_back(spec);
  spec      = base;
  spec.type = ARES_REC_TYPE_AAAA;
  variants.push_back(spec);
  spec      = base;
  spec.name = "X.example"; /* Case on the wire, without DNS 0x20 */
  variants.push_back(spec);
  spec       = base;
  spec.flags = 0; /* RD clear */
  variants.push_back(spec);
  spec       = base;
  spec.flags = ARES_FLAG_RD | ARES_FLAG_CD;
  variants.push_back(spec);
  spec           = base;
  spec.dnssec_ok = true;
  variants.push_back(spec);
  spec          = base;
  spec.udp_size = 4096;
  variants.push_back(spec);
  spec      = base;
  spec.nsid = true;
  variants.push_back(spec);
  spec      = base;
  spec.edns = false;
  variants.push_back(spec);

  std::vector<MergeResult>    results(variants.size());
  std::vector<unsigned short> qids(variants.size(), 0);
  std::set<unsigned short>    distinct;

  EXPECT_EQ(ARES_SUCCESS, Send(base, &base_result, &base_qid));
  distinct.insert(base_qid);
  for (size_t i = 0; i < variants.size(); i++) {
    EXPECT_EQ(ARES_SUCCESS, Send(variants[i], &results[i], &qids[i]));
    distinct.insert(qids[i]);
  }
  EXPECT_EQ(variants.size() + 1, distinct.size());

  /* The same request with another query ID joins */
  spec    = base;
  spec.id = 0x4321;
  EXPECT_EQ(ARES_SUCCESS, Send(spec, &same_result, &same_qid));
  EXPECT_EQ(base_qid, same_qid);

  ares_cancel(channel_);
  EXPECT_EQ(1, base_result.calls);
  EXPECT_EQ(1, same_result.calls);
  for (size_t i = 0; i < variants.size(); i++) {
    EXPECT_EQ(1, results[i].calls) << i;
    EXPECT_EQ(ARES_ECANCELLED, results[i].status) << i;
  }
}

/* AC4: a request can join a transaction already on the wire, here between its
 * tries, and gets the tries the transaction has left and its timeout
 * count. */
TEST_P(MergeTest, JoinInFlightTransactionGetsRemainingTries)
{
  Wire           wire(&server_);
  DNSPacket      reply;
  MergeResult    first;
  MergeResult    late;
  unsigned short first_qid = 0;
  unsigned short late_qid  = 0;

  SetAnswer(&reply, "x.example");
  wire.Reply("x.example", T_A, &reply, 1);
  wire.on_request = [&](const std::string &, int, int n) {
    if (n == 1) {
      EXPECT_EQ(ARES_SUCCESS, Query("x.example", &late, &late_qid));
    }
  };
  Route(&wire);

  EXPECT_EQ(ARES_SUCCESS, Query("x.example", &first, &first_qid));
  Process();

  EXPECT_EQ(2, wire.Count("x.example", T_A));
  EXPECT_EQ(first_qid, late_qid);
  for (MergeResult *result : { &first, &late }) {
    EXPECT_EQ(1, result->calls);
    EXPECT_EQ(ARES_SUCCESS, result->status);
    EXPECT_EQ(size_t{ 1 }, result->timeouts);
    EXPECT_EQ(first_qid, result->id);
  }
  EXPECT_EQ(first.dnsrec, late.dnsrec);
}

/* AC4: a late request gets only the tries the transaction has left: with no
 * answer at all, the transaction makes its two tries, not four. */
TEST_P(MergeTest, LateJoinerDoesNotRestartTries)
{
  Wire        wire(&server_);
  MergeResult first;
  MergeResult late;

  wire.on_request = [&](const std::string &, int, int n) {
    if (n == 1) {
      EXPECT_EQ(ARES_SUCCESS, Query("x.example", &late));
    }
  };
  Route(&wire);

  EXPECT_EQ(ARES_SUCCESS, Query("x.example", &first));
  Process();

  EXPECT_EQ(2, wire.Count("x.example", T_A));
  for (MergeResult *result : { &first, &late }) {
    EXPECT_EQ(1, result->calls);
    EXPECT_EQ(ARES_ETIMEOUT, result->status);
    EXPECT_EQ(size_t{ 2 }, result->timeouts);
    EXPECT_EQ(nullptr, result->dnsrec);
  }
}

/* AC4: a request can join a waiting transaction.  It takes no waiting slot,
 * so the full pending limit does not refuse it, and it has no query ID until
 * the transaction is promoted. */
TEST_P(MergeTest, JoinWaitingTransaction)
{
  Wire           wire(&server_);
  DNSPacket      reply_hold;
  DNSPacket      reply_w;
  MergeResult    hold;
  MergeResult    w[2];
  unsigned short qids[2] = { 0x5a5a, 0x5a5a };

  SetQueue(channel_, 1, 1, true);
  SetAnswer(&reply_hold, "hold.example");
  SetAnswer(&reply_w, "w.example");
  wire.Reply("hold.example", T_A, &reply_hold);
  wire.Reply("w.example", T_A, &reply_w);
  Route(&wire);

  EXPECT_EQ(ARES_SUCCESS, Query("hold.example", &hold));
  EXPECT_EQ(ARES_SUCCESS, Query("w.example", &w[0], &qids[0]));
  EXPECT_EQ(ARES_SUCCESS, Query("w.example", &w[1], &qids[1]));
  EXPECT_EQ(0, qids[0]);
  EXPECT_EQ(0, qids[1]);
  Process();

  EXPECT_EQ(1, hold.calls);
  EXPECT_EQ(ARES_SUCCESS, hold.status);
  EXPECT_EQ(1, wire.Count("w.example", T_A));
  for (size_t i = 0; i < 2; i++) {
    EXPECT_EQ(1, w[i].calls);
    EXPECT_EQ(ARES_SUCCESS, w[i].status);
    EXPECT_EQ(w[0].id, w[i].id);
    EXPECT_EQ(w[0].dnsrec, w[i].dnsrec);
  }
}

/* AC4: a merged transaction counts once against the active limit, so with two
 * slots, a third distinct request still goes on the wire at once. */
TEST_P(MergeTest, MergedTransactionCountsOnceAgainstActiveLimit)
{
  Wire           wire(&server_);
  DNSPacket      reply_x;
  DNSPacket      reply_y;
  MergeResult    x[2];
  MergeResult    y;
  unsigned short qids[2] = { 0, 0 };
  unsigned short qid_y   = 0;

  SetQueue(channel_, 2, 0, true);
  SetAnswer(&reply_x, "x.example");
  SetAnswer(&reply_y, "y.example");
  wire.Reply("x.example", T_A, &reply_x);
  wire.Reply("y.example", T_A, &reply_y);
  Route(&wire);

  EXPECT_EQ(ARES_SUCCESS, Query("x.example", &x[0], &qids[0]));
  EXPECT_EQ(ARES_SUCCESS, Query("x.example", &x[1], &qids[1]));
  EXPECT_EQ(ARES_SUCCESS, Query("y.example", &y, &qid_y));
  EXPECT_NE(0, qids[0]);
  EXPECT_EQ(qids[0], qids[1]);
  EXPECT_NE(0, qid_y); /* On the wire, not waiting */
  Process();

  EXPECT_EQ(1, wire.Count("x.example", T_A));
  EXPECT_EQ(1, wire.Count("y.example", T_A));
  EXPECT_EQ(ARES_SUCCESS, x[0].status);
  EXPECT_EQ(ARES_SUCCESS, x[1].status);
  EXPECT_EQ(ARES_SUCCESS, y.status);
}

/* AC5: cancelling the callers of a merged transaction completes each of them
 * once and ends the transaction: nothing more goes on the wire. */
TEST_P(MergeTest, CancelEndsEveryMergedCallerAndTheTransaction)
{
  Wire        wire(&server_);
  MergeResult results[3];

  Route(&wire);
  for (size_t i = 0; i < 3; i++) {
    EXPECT_EQ(ARES_SUCCESS, Query("x.example", &results[i]));
  }
  ares_cancel(channel_);
  for (size_t i = 0; i < 3; i++) {
    EXPECT_EQ(1, results[i].calls);
    EXPECT_EQ(ARES_ECANCELLED, results[i].status);
  }
  EXPECT_EQ(size_t{ 0 }, ares_queue_active_queries(channel_));

  /* Let the server read what was sent, and wait past the timeout a retry
   * would have used */
  Process(300);
  EXPECT_LE(wire.Count("x.example", T_A), 1);
}

/* AC5: a caller that leaves a merged transaction ends alone, and the
 * transaction goes on for the others.  The getaddrinfo below needs both of its
 * transactions, and fails with ARES_ENOMEM when the second finds the queue
 * full, which ends its share of the first. */
TEST_P(MergeTest, FailedRequestLeavesSharedTransaction)
{
  Wire                       wire(&server_);
  DNSPacket                  reply_x;
  DNSPacket                  reply_y;
  MergeResult                x;
  MergeResult                y;
  AddrInfoResult             ai;
  struct ares_addrinfo_hints hints = {};

  SetQueue(channel_, 1, 1, true);
  SetAnswerAAAA(&reply_x, "x.example");
  SetAnswer(&reply_y, "y.example");
  wire.Reply("x.example", T_AAAA, &reply_x);
  wire.Reply("y.example", T_A, &reply_y);
  Route(&wire);

  /* x AAAA is on the wire, y waits and fills the pending limit */
  EXPECT_EQ(ARES_SUCCESS, Query("x.example", &x, nullptr, ARES_REC_TYPE_AAAA));
  EXPECT_EQ(ARES_SUCCESS, Query("y.example", &y));

  /* Joins x AAAA, then its A query finds the queue full */
  hints.ai_family = AF_UNSPEC;
  hints.ai_flags  = ARES_AI_NOSORT;
  ares_getaddrinfo(channel_, "x.example.", NULL, &hints, AddrInfoCallback, &ai);
  Process();

  EXPECT_TRUE(ai.done_);
  EXPECT_EQ(ARES_ENOMEM, ai.status_);
  EXPECT_EQ(1, x.calls);
  EXPECT_EQ(ARES_SUCCESS, x.status);
  EXPECT_EQ(size_t{ 1 }, x.answers);
  EXPECT_EQ(1, y.calls);
  EXPECT_EQ(ARES_SUCCESS, y.status);
  EXPECT_EQ(1, wire.Count("x.example", T_AAAA));
  EXPECT_EQ(0, wire.Count("x.example", T_A));
}

/* Runs the std::function given as data */
static void RunEnqueueHook(void *data)
{
  (*static_cast<std::function<void()> *>(data))();
}

/* AC5: the request that started a shared transaction leaves it, and the
 * transaction goes on for the request that joined.  The getaddrinfo below puts
 * its AAAA query on the wire, which another request joins from the enqueue
 * callback, along with a request that fills the pending limit.  Its A query
 * then finds the queue full, which ends the getaddrinfo with ARES_ENOMEM. */
TEST_P(MergeTest, LeaderRequestFailureHandsTransactionOver)
{
  Wire                       wire(&server_);
  DNSPacket                  reply_x;
  DNSPacket                  reply_filler;
  MergeResult                joiner;
  MergeResult                filler;
  AddrInfoResult             ai;
  struct ares_addrinfo_hints hints = {};
  bool                       armed = true;
  std::function<void()>      hook  = [&]() {
    if (!armed) {
      return;
    }
    armed = false;
    EXPECT_EQ(ARES_SUCCESS,
              Query("x.example", &joiner, nullptr, ARES_REC_TYPE_AAAA));
    EXPECT_EQ(ARES_SUCCESS, Query("filler.example", &filler));
  };

  SetQueue(channel_, 1, 1, true);
  SetAnswerAAAA(&reply_x, "x.example");
  SetAnswer(&reply_filler, "filler.example");
  wire.Reply("x.example", T_AAAA, &reply_x);
  wire.Reply("filler.example", T_A, &reply_filler);
  Route(&wire);

  ares_set_query_enqueue_cb(channel_, RunEnqueueHook, &hook);
  hints.ai_family = AF_UNSPEC;
  hints.ai_flags  = ARES_AI_NOSORT;
  ares_getaddrinfo(channel_, "x.example.", NULL, &hints, AddrInfoCallback, &ai);
  ares_set_query_enqueue_cb(channel_, nullptr, nullptr);
  EXPECT_FALSE(armed);
  Process();

  EXPECT_TRUE(ai.done_);
  EXPECT_EQ(ARES_ENOMEM, ai.status_);
  EXPECT_EQ(1, joiner.calls);
  EXPECT_EQ(ARES_SUCCESS, joiner.status);
  EXPECT_EQ(size_t{ 1 }, joiner.answers);
  EXPECT_EQ(1, filler.calls);
  EXPECT_EQ(ARES_SUCCESS, filler.status);
  EXPECT_EQ(1, wire.Count("x.example", T_AAAA));
  EXPECT_EQ(0, wire.Count("x.example", T_A));
}

/* AC5, ported from "AddrinfoRetryDecisionDoesNotStopAnotherMergedCaller" in
 * #1308: getaddrinfo stops retrying its AAAA query once it has an IPv4
 * address.  Another getaddrinfo that shares that AAAA transaction still needs
 * it.  The first ends at the failed try, as with its own transaction, while
 * the transaction it led goes on for the second. */
TEST_P(MergeTest, OwnerWithoutRetriesLeavesSharedTransaction)
{
  Wire                       wire(&server_);
  DNSPacket                  reply_a;
  DNSPacket                  reply_aaaa;
  AddrInfoResult             both;
  AddrInfoResult             v6;
  struct ares_addrinfo_hints hints      = {};
  int                        order      = 0;
  int                        both_order = 0;
  int                        v6_order   = 0;

  SetAnswer(&reply_a, "x.example");
  SetAnswerAAAA(&reply_aaaa, "x.example");
  wire.Reply("x.example", T_A, &reply_a);
  wire.Reply("x.example", T_AAAA, &reply_aaaa, 1);
  Route(&wire);

  hints.ai_flags  = ARES_AI_NOSORT;
  hints.ai_family = AF_UNSPEC;
  ares_getaddrinfo(channel_, "x.example.", NULL, &hints, AddrInfoCallback,
                   &both);
  hints.ai_family = AF_INET6;
  ares_getaddrinfo(channel_, "x.example.", NULL, &hints, AddrInfoCallback, &v6);

  while (!both.done_ || !v6.done_) {
    Process();
    if (both.done_ && both_order == 0) {
      both_order = ++order;
    }
    if (v6.done_ && v6_order == 0) {
      v6_order = ++order;
    }
  }

  EXPECT_EQ(ARES_SUCCESS, both.status_);
  EXPECT_EQ(size_t{ 1 }, CountFamily(both.ai_, AF_INET));
  EXPECT_EQ(size_t{ 0 }, CountFamily(both.ai_, AF_INET6));
  EXPECT_EQ(ARES_SUCCESS, v6.status_);
  EXPECT_EQ(size_t{ 1 }, CountFamily(v6.ai_, AF_INET6));
  EXPECT_EQ(1, v6.timeouts_);
  /* One A, and one AAAA transaction with two tries.  Separate transactions
   * would have sent a third AAAA. */
  EXPECT_EQ(1, wire.Count("x.example", T_A));
  EXPECT_EQ(2, wire.Count("x.example", T_AAAA));
}

/* AC6: after a server list change a new request does not join a transaction
 * started before.  Callers merged before keep their shared transaction, and a
 * later caller joins the new one. */
TEST_P(MergeTest, ServerChangeStopsJoins)
{
  Wire           wire(&server_);
  DNSPacket      reply;
  MergeResult    results[4];
  unsigned short qids[4] = { 0, 0, 0, 0 };

  SetAnswer(&reply, "x.example");
  wire.Reply("x.example", T_A, &reply);
  Route(&wire);

  EXPECT_EQ(ARES_SUCCESS, Query("x.example", &results[0], &qids[0]));
  EXPECT_EQ(ARES_SUCCESS, Query("x.example", &results[1], &qids[1]));
  ResetServers(channel_);
  EXPECT_EQ(ARES_SUCCESS, Query("x.example", &results[2], &qids[2]));
  EXPECT_EQ(ARES_SUCCESS, Query("x.example", &results[3], &qids[3]));
  Process();

  EXPECT_EQ(qids[0], qids[1]);
  EXPECT_NE(qids[0], qids[2]);
  EXPECT_EQ(qids[2], qids[3]);
  EXPECT_EQ(2, wire.Count("x.example", T_A));
  for (size_t i = 0; i < 4; i++) {
    EXPECT_EQ(1, results[i].calls);
    EXPECT_EQ(ARES_SUCCESS, results[i].status);
    EXPECT_EQ(qids[i], results[i].id);
  }
}

/* AC6: ares_reinit() stops joins the same way */
TEST_P(MergeTest, ReinitStopsJoins)
{
  Wire           wire(&server_);
  DNSPacket      reply;
  MergeResult    results[3];
  unsigned short qids[3] = { 0, 0, 0 };

  SetAnswer(&reply, "x.example");
  wire.Reply("x.example", T_A, &reply);
  Route(&wire);

  EXPECT_EQ(ARES_SUCCESS, Query("x.example", &results[0], &qids[0]));
  EXPECT_EQ(ARES_SUCCESS, Query("x.example", &results[1], &qids[1]));
  EXPECT_EQ(ARES_SUCCESS, ares_reinit(channel_));
  EXPECT_EQ(ARES_SUCCESS, Query("x.example", &results[2], &qids[2]));
  Process();

  EXPECT_EQ(qids[0], qids[1]);
  EXPECT_NE(qids[0], qids[2]);
  EXPECT_EQ(2, wire.Count("x.example", T_A));
  for (size_t i = 0; i < 3; i++) {
    EXPECT_EQ(1, results[i].calls);
    EXPECT_EQ(ARES_SUCCESS, results[i].status);
  }
}

/* ares_set_tls_cadata() stops joins the same way, as a transaction started
 * before can be on a connection verified with the previous certificates.  No
 * test channel here uses TLS, but the rule does not depend on it. */
TEST_P(MergeTest, TlsCertificateChangeStopsJoins)
{
  Wire           wire(&server_);
  DNSPacket      reply;
  MergeResult    results[4];
  unsigned short qids[4] = { 0, 0, 0, 0 };

  if (ares_set_tls_cadata(channel_, NULL, 0, 0) == ARES_ENOTIMP) {
    GTEST_SKIP() << "No DNS over TLS support";
  }

  SetAnswer(&reply, "x.example");
  wire.Reply("x.example", T_A, &reply);
  Route(&wire);

  EXPECT_EQ(ARES_SUCCESS, Query("x.example", &results[0], &qids[0]));
  /* A call that fails changes nothing, so it does not stop joins */
  EXPECT_EQ(ARES_EFORMERR, ares_set_tls_cadata(channel_, NULL, 1, 0));
  EXPECT_EQ(ARES_SUCCESS, Query("x.example", &results[1], &qids[1]));
  EXPECT_EQ(ARES_SUCCESS, ares_set_tls_cadata(channel_, NULL, 0, 0));
  EXPECT_EQ(ARES_SUCCESS, Query("x.example", &results[2], &qids[2]));
  EXPECT_EQ(ARES_SUCCESS, Query("x.example", &results[3], &qids[3]));
  Process();

  EXPECT_EQ(qids[0], qids[1]);
  EXPECT_NE(qids[0], qids[2]);
  EXPECT_EQ(qids[2], qids[3]);
  EXPECT_EQ(2, wire.Count("x.example", T_A));
  for (size_t i = 0; i < 4; i++) {
    EXPECT_EQ(1, results[i].calls);
    EXPECT_EQ(ARES_SUCCESS, results[i].status);
    EXPECT_EQ(qids[i], results[i].id);
  }
}

/* Reentrancy: the first merged caller's callback cancels, resubmits the same
 * question, changes the servers or reinitializes.  The other callers still get
 * exactly one callback each with the shared response, and the resubmitted
 * request does not join the transaction that has ended. */
TEST_P(MergeTest, MergedCallbackReentrancy)
{
  const char *actions[] = { "cancel", "resubmit", "servers", "reinit" };

  for (const char *action : actions) {
    Wire        wire(&server_);
    DNSPacket   reply;
    MergeResult results[3];
    MergeResult again;
    std::string what(action);

    SetAnswer(&reply, "x.example");
    wire.Reply("x.example", T_A, &reply);
    testing::Mock::VerifyAndClearExpectations(&server_);
    Route(&wire);

    results[0].on_done = [&]() {
      if (what == "cancel") {
        ares_cancel(channel_);
      } else if (what == "resubmit") {
        EXPECT_EQ(ARES_SUCCESS, Query("x.example", &again));
      } else if (what == "servers") {
        ResetServers(channel_);
      } else {
        EXPECT_EQ(ARES_SUCCESS, ares_reinit(channel_));
      }
    };
    for (size_t i = 0; i < 3; i++) {
      EXPECT_EQ(ARES_SUCCESS, Query("x.example", &results[i]));
    }
    Process();

    for (size_t i = 0; i < 3; i++) {
      EXPECT_EQ(1, results[i].calls) << what;
      EXPECT_EQ(ARES_SUCCESS, results[i].status) << what;
      EXPECT_EQ(results[0].id, results[i].id) << what;
      EXPECT_EQ(size_t{ 1 }, results[i].answers) << what;
    }
    if (what == "resubmit") {
      EXPECT_EQ(1, again.calls);
      EXPECT_EQ(ARES_SUCCESS, again.status);
      EXPECT_EQ(2, wire.Count("x.example", T_A));
    } else {
      EXPECT_EQ(1, wire.Count("x.example", T_A)) << what;
    }
  }
}

/* ares_destroy(3): called from a callback of the channel, it is ignored.  The
 * callers that share the answer and have not been told yet still get it, and
 * the channel keeps working. */
TEST_P(MergeTest, DestroyFromMergedCallbackIgnored)
{
  Wire        wire(&server_);
  DNSPacket   reply_x;
  DNSPacket   reply_y;
  MergeResult x[3];
  MergeResult y;

  SetAnswer(&reply_x, "x.example");
  SetAnswer(&reply_y, "y.example");
  wire.Reply("x.example", T_A, &reply_x);
  wire.Reply("y.example", T_A, &reply_y);
  Route(&wire);

  for (MergeResult &r : x) {
    r.on_done = [this]() { ares_destroy(channel_); };
    EXPECT_EQ(ARES_SUCCESS, Query("x.example", &r));
  }
  Process();
  EXPECT_EQ(ARES_SUCCESS, Query("y.example", &y));
  Process();

  EXPECT_EQ(1, wire.Count("x.example", T_A));
  for (const MergeResult &r : x) {
    EXPECT_EQ(1, r.calls);
    EXPECT_EQ(ARES_SUCCESS, r.status);
    EXPECT_EQ(size_t{ 1 }, r.answers);
  }
  EXPECT_EQ(1, y.calls);
  EXPECT_EQ(ARES_SUCCESS, y.status);
}

/* A merged caller's callback starts an identical request for every caller
 * that is still to run.  Each gets its own callback once, and the new ones
 * share one new transaction. */
TEST_P(MergeTest, CallbacksResubmittingTheSameQuestionMerge)
{
  Wire        wire(&server_);
  DNSPacket   reply;
  MergeResult results[3];
  MergeResult again[3];

  SetAnswer(&reply, "x.example");
  wire.Reply("x.example", T_A, &reply);
  Route(&wire);

  for (size_t i = 0; i < 3; i++) {
    MergeResult *next  = &again[i];
    results[i].on_done = [this, next]() {
      EXPECT_EQ(ARES_SUCCESS, Query("x.example", next));
    };
    EXPECT_EQ(ARES_SUCCESS, Query("x.example", &results[i]));
  }
  Process();

  EXPECT_EQ(2, wire.Count("x.example", T_A));
  for (size_t i = 0; i < 3; i++) {
    EXPECT_EQ(1, results[i].calls);
    EXPECT_EQ(1, again[i].calls);
    EXPECT_EQ(ARES_SUCCESS, again[i].status);
    EXPECT_EQ(again[0].id, again[i].id);
  }
}

/* The search continuation hands the shared response to the callers of a
 * merged search, each name in the search list going on the wire once. */
TEST_P(MergeTest, SearchCallersShareEachStep)
{
  Wire        wire(&server_);
  DNSPacket   nxdomain;
  DNSPacket   reply;
  MergeResult results[2];

  nxdomain.set_response().set_aa().set_rcode(NXDOMAIN).add_question(
    new DNSQuestion("www.first.com", T_A));
  SetAnswer(&reply, "www.second.org");
  wire.Reply("www.first.com", T_A, &nxdomain);
  wire.Reply("www.second.org", T_A, &reply);
  Route(&wire);

  for (size_t i = 0; i < 2; i++) {
    QuerySpec          spec;
    ares_dns_record_t *rec;

    spec.name = "www";
    spec.edns = false;
    rec       = BuildQuery(spec);
    EXPECT_EQ(ARES_SUCCESS,
              ares_search_dnsrec(channel_, rec, MergeCallback, &results[i]));
    ares_dns_record_destroy(rec);
  }
  Process();

  EXPECT_EQ(1, wire.Count("www.first.com", T_A));
  EXPECT_EQ(1, wire.Count("www.second.org", T_A));
  for (size_t i = 0; i < 2; i++) {
    EXPECT_EQ(1, results[i].calls);
    EXPECT_EQ(ARES_SUCCESS, results[i].status);
    EXPECT_EQ(size_t{ 1 }, results[i].answers);
    EXPECT_EQ(results[0].dnsrec, results[i].dnsrec);
  }
}

/* Out of memory on a join fails only the joining request, with exactly one
 * callback.  The transaction goes on for the request that started it. */
TEST_P(MergeTest, JoinOutOfMemoryFailsOnlyTheJoiner)
{
  Wire      wire(&server_);
  DNSPacket reply;

  SetAnswer(&reply, "x.example");
  wire.Reply("x.example", T_A, &reply);
  Route(&wire);

  for (int nth = 1; nth <= 24; nth++) {
    MergeResult leader;
    MergeResult joiner;
    int         before = wire.Count("x.example", T_A);

    EXPECT_EQ(ARES_SUCCESS, Query("x.example", &leader));
    ClearFails();
    SetAllocFail(nth);
    Query("x.example", &joiner);
    ClearFails();
    Process();

    EXPECT_EQ(1, leader.calls) << nth;
    EXPECT_EQ(ARES_SUCCESS, leader.status) << nth;
    EXPECT_EQ(1, joiner.calls) << nth;
    if (joiner.status == ARES_SUCCESS) {
      EXPECT_EQ(leader.id, joiner.id) << nth;
      EXPECT_EQ(before + 1, wire.Count("x.example", T_A)) << nth;
    } else {
      EXPECT_EQ(ARES_ENOMEM, joiner.status) << nth;
    }
  }
}

/* The query cache does not change merging: identical requests in flight share
 * a transaction, and a later one is answered from the cache. */
class MergeCacheTest
  : public MockChannelOptsTest,
    public ::testing::WithParamInterface<std::pair<int, bool>> {
public:
  MergeCacheTest()
    : MockChannelOptsTest(1, GetParam().first, GetParam().second, false,
                          CacheOptions(&opts_), ARES_OPT_QUERY_CACHE)
  {
  }

  static struct ares_options *CacheOptions(struct ares_options *opts)
  {
    memset(opts, 0, sizeof(*opts));
    opts->qcache_max_ttl = 300;
    return opts;
  }

private:
  struct ares_options opts_;
};

TEST_P(MergeCacheTest, MergesWithCacheOn)
{
  Wire        wire(&server_);
  DNSPacket   reply;
  MergeResult results[2];
  MergeResult cached;

  SetAnswer(&reply, "x.example");
  wire.Reply("x.example", T_A, &reply);
  EXPECT_CALL(server_, OnRequest(testing::_, testing::_))
    .WillRepeatedly([&wire](const std::string &name, int type) {
      wire.OnRequest(name, type);
    });

  for (size_t i = 0; i < 2; i++) {
    EXPECT_EQ(ARES_SUCCESS,
              ares_query_dnsrec(channel_, "x.example", ARES_CLASS_IN,
                                ARES_REC_TYPE_A, MergeCallback, &results[i],
                                NULL));
  }
  Process();
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "x.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, MergeCallback, &cached, NULL));
  Process();

  EXPECT_EQ(1, wire.Count("x.example", T_A));
  for (MergeResult *result : { &results[0], &results[1], &cached }) {
    EXPECT_EQ(1, result->calls);
    EXPECT_EQ(ARES_SUCCESS, result->status);
  }
  EXPECT_EQ(results[0].dnsrec, results[1].dnsrec);
}

/* getaddrinfo callers share their A and AAAA transactions */
TEST_P(MergeTest, AddrInfoCallersShareTransactions)
{
  Wire                       wire(&server_);
  DNSPacket                  reply_a;
  DNSPacket                  reply_aaaa;
  AddrInfoResult             results[3];
  struct ares_addrinfo_hints hints = {};

  SetAnswer(&reply_a, "x.example");
  SetAnswerAAAA(&reply_aaaa, "x.example");
  wire.Reply("x.example", T_A, &reply_a);
  wire.Reply("x.example", T_AAAA, &reply_aaaa);
  Route(&wire);

  hints.ai_family = AF_UNSPEC;
  hints.ai_flags  = ARES_AI_NOSORT;
  for (size_t i = 0; i < 3; i++) {
    ares_getaddrinfo(channel_, "x.example.", NULL, &hints, AddrInfoCallback,
                     &results[i]);
  }
  Process();

  EXPECT_EQ(1, wire.Count("x.example", T_A));
  EXPECT_EQ(1, wire.Count("x.example", T_AAAA));
  for (size_t i = 0; i < 3; i++) {
    EXPECT_TRUE(results[i].done_);
    EXPECT_EQ(ARES_SUCCESS, results[i].status_);
    EXPECT_EQ(size_t{ 1 }, CountFamily(results[i].ai_, AF_INET));
    EXPECT_EQ(size_t{ 1 }, CountFamily(results[i].ai_, AF_INET6));
  }
}

#ifdef CARES_THREADS
class MergeEventThreadTest
  : public MockEventThreadOptsTest,
    public ::testing::WithParamInterface<std::pair<int, bool>> {
public:
  MergeEventThreadTest()
    : MockEventThreadOptsTest(1, ARES_EVSYS_DEFAULT, GetParam().first,
                              GetParam().second, MergeOptions(&opts_, 100, 2),
                              ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES)
  {
  }

private:
  struct ares_options opts_;
};

/* AC1 with the event thread, then a cancel of merged callers */
TEST_P(MergeEventThreadTest, IdenticalQueriesShareOneTransaction)
{
  Wire           wire(&server_);
  DNSPacket      reply;
  MergeResult    results[3];
  MergeResult    held[2];
  unsigned short qids[3] = { 0, 0, 0 };

  SetAnswer(&reply, "x.example");
  wire.Reply("x.example", T_A, &reply);
  EXPECT_CALL(server_, OnRequest(testing::_, testing::_))
    .WillRepeatedly([&wire](const std::string &name, int type) {
      wire.OnRequest(name, type);
    });

  for (size_t i = 0; i < 3; i++) {
    EXPECT_EQ(ARES_SUCCESS,
              ares_query_dnsrec(channel_, "x.example", ARES_CLASS_IN,
                                ARES_REC_TYPE_A, MergeCallback, &results[i],
                                &qids[i]));
  }
  Process();

  EXPECT_EQ(1, wire.Count("x.example", T_A));
  for (size_t i = 0; i < 3; i++) {
    EXPECT_EQ(1, results[i].calls);
    EXPECT_EQ(ARES_SUCCESS, results[i].status);
    EXPECT_EQ(qids[0], results[i].id);
  }

  /* No answer for this one: cancel both callers */
  for (size_t i = 0; i < 2; i++) {
    EXPECT_EQ(ARES_SUCCESS, ares_query_dnsrec(channel_, "held.example",
                                              ARES_CLASS_IN, ARES_REC_TYPE_A,
                                              MergeCallback, &held[i], NULL));
  }
  ares_cancel(channel_);
  for (size_t i = 0; i < 2; i++) {
    EXPECT_EQ(1, held[i].calls);
    EXPECT_EQ(ARES_ECANCELLED, held[i].status);
  }
}

INSTANTIATE_TEST_SUITE_P(AddressFamilies, MergeEventThreadTest,
                         ::testing::ValuesIn(ares::test::families_modes),
                         PrintFamilyMode);
#endif

INSTANTIATE_TEST_SUITE_P(AddressFamilies, MergeTest,
                         ::testing::ValuesIn(ares::test::families_modes),
                         PrintFamilyMode);
INSTANTIATE_TEST_SUITE_P(AddressFamilies, MergeCacheTest,
                         ::testing::ValuesIn(ares::test::families_modes),
                         PrintFamilyMode);

} /* namespace test */
} /* namespace ares */
