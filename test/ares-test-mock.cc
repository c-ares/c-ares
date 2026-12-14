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

#ifndef WIN32
#include <sys/types.h>
#include <sys/stat.h>
#endif

#ifndef _WIN32
#  include <errno.h>
#  include <fcntl.h>
#  include <sys/resource.h>
#  include <unistd.h>
#endif

#include <set>
#include <sstream>
#include <vector>

extern "C" {
#include "ares_private.h"
}

using testing::InvokeWithoutArgs;
using testing::DoAll;

namespace ares {
namespace test {

struct CancelCallbackArg {
  ares_channel_t      *channel_;
  HostResult          *result_;
  HostResult          *enqueued_result_;
  ares_bool_t          reenter_;
  std::vector<size_t> *active_queries_;
};

static void CancelCallback(void *data, int status, int timeouts,
                           struct hostent *hostent)
{
  CancelCallbackArg *arg = reinterpret_cast<CancelCallbackArg *>(data);

  HostCallback(arg->result_, status, timeouts, hostent);
  if (status != ARES_ECANCELLED) {
    return;
  }

  if (arg->active_queries_ != NULL) {
    arg->active_queries_->push_back(ares_queue_active_queries(arg->channel_));
  }

  if (arg->enqueued_result_ != NULL) {
    ares_gethostbyname(arg->channel_, "www.third.gov.", AF_INET, HostCallback,
                       arg->enqueued_result_);
  }

  if (arg->reenter_) {
    ares_cancel(arg->channel_);
  }
}

class NoDNS0x20MockTest
    : public MockChannelOptsTest,
      public ::testing::WithParamInterface<int> {
 public:
  NoDNS0x20MockTest()
    : MockChannelOptsTest(1, GetParam(), false, false,
                          FillOptions(&opts_),
                          ARES_OPT_FLAGS) {}
  static struct ares_options* FillOptions(struct ares_options * opts) {
    memset(opts, 0, sizeof(struct ares_options));
    opts->flags = ARES_FLAG_EDNS;
    return opts;
  }
 private:
  struct ares_options opts_;
};

static std::vector<byte> MakeMaxReadTcpAReply(void) {
  std::vector<byte> reply = {
    0x00, 0x00,  // qid
    0x84, 0x00,  // response + query + AA + noerror
    0x00, 0x01,  // qdcount
    0x00, 0x01,  // ancount
    0x00, 0x00,  // nscount
    0x00, 0x00,  // arcount
    // Question: www.google.com IN A
    0x03, 'w', 'w', 'w',
    0x06, 'g', 'o', 'o', 'g', 'l', 'e',
    0x03, 'c', 'o', 'm',
    0x00,
    0x00, 0x01,
    0x00, 0x01,
    // Answer: name ptr, IN A 1.2.3.4
    0xc0, 0x0c,
    0x00, 0x01,
    0x00, 0x01,
    0x00, 0x00, 0x00, 0x64,
    0x00, 0x04,
    0x01, 0x02, 0x03, 0x04
  };

  /* Keep payload at 65533 bytes so TCP frame length is exactly 65535,
   * forcing the read loop to attempt one more recv() where disconnect can
   * race with already-buffered data. */
  reply.resize(65533, 0x00);
  return reply;
}


TEST_P(NoDNS0x20MockTest, Basic) {
  std::vector<byte> reply = {
    0x00, 0x00,  // qid
    0x84, // response + query + AA + not-TC + not-RD
    0x00, // not-RA + not-Z + not-AD + not-CD + rc=NoError
    0x00, 0x01,  // 1 question
    0x00, 0x01,  // 1 answer RRs
    0x00, 0x00,  // 0 authority RRs
    0x00, 0x00,  // 0 additional RRs
    // Question
    0x03, 'w', 'w', 'w',
    0x06, 'g', 'o', 'o', 'g', 'l', 'e',
    0x03, 'c', 'o', 'm',
    0x00,
    0x00, 0x01,  // type A
    0x00, 0x01,  // class IN
    // Answer
    0x03, 'w', 'w', 'w',
    0x06, 'g', 'o', 'o', 'g', 'l', 'e',
    0x03, 'c', 'o', 'm',
    0x00,
    0x00, 0x01,  // type A
    0x00, 0x01,  // class IN
    0x00, 0x00, 0x01, 0x00,  // TTL
    0x00, 0x04,  // rdata length
    0x01, 0x02, 0x03, 0x04
  };

  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReplyData(&server_, reply));

  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'www.google.com' aliases=[] addrs=[1.2.3.4]}", ss.str());
}

/* Saturate query IDs without filling the mock server's UDP receive queue. */
static ares_ssize_t QueryIdExhaustionSendv(ares_socket_t       sock,
                                           const struct iovec *vec, int len,
                                           void *data)
{
  if (data != nullptr && *static_cast<bool *>(data)) {
    *static_cast<bool *>(data) = false;
    LibraryTest::SetFailSend();
    return LibraryTest::ares_sendv_fail(sock, vec, len, nullptr);
  }
  return static_cast<ares_ssize_t>(vec[0].iov_len);
}

TEST_P(MockUDPChannelTest, QueryIdExhaustion)
{
  /* Every query must hold a query ID of its own: identical queries would
   * otherwise share one. */
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_query_queue_options(channel_, 0, 0, ARES_FALSE));
  const size_t             max_queries = 65536;
  std::vector<QueryResult> pending(max_queries);
  ares_socket_functions    sock_funcs = {};
  sock_funcs.asendv                   = QueryIdExhaustionSendv;
  ares_set_socket_functions(channel_, &sock_funcs, nullptr);

  EXPECT_CALL(server_, OnRequest("pending.example", T_A)).Times(0);

  /* Leave the event loop idle so all queries remain outstanding. */
  for (size_t i = 0; i < max_queries; i++) {
    EXPECT_EQ(ARES_SUCCESS,
              ares_query_dnsrec(channel_, "pending.example", ARES_CLASS_IN,
                                ARES_REC_TYPE_A, QueryCallback, &pending[i],
                                nullptr));
  }
  EXPECT_EQ(max_queries, ares_queue_active_queries(channel_));

  QueryResult exhausted;
  EXPECT_EQ(ARES_ENOMEM, ares_query_dnsrec(channel_, "pending.example",
                                           ARES_CLASS_IN, ARES_REC_TYPE_A,
                                           QueryCallback, &exhausted, nullptr));
  EXPECT_TRUE(exhausted.done_);
  EXPECT_EQ(ARES_ENOMEM, exhausted.status_);
  EXPECT_EQ(0, exhausted.timeouts_);
  EXPECT_EQ(nullptr, exhausted.dnsrec_.dnsrec_);
  EXPECT_EQ(max_queries, ares_queue_active_queries(channel_));

  ares_cancel(channel_);
  ares_set_socket_functions(channel_, nullptr, nullptr);
  EXPECT_EQ(0, ares_queue_active_queries(channel_));
  for (size_t i = 0; i < max_queries; i++) {
    EXPECT_TRUE(pending[i].done_);
    EXPECT_EQ(ARES_ECANCELLED, pending[i].status_);
  }

  DNSPacket reply;
  reply.set_response()
    .set_aa()
    .add_question(new DNSQuestion("recovered.example", T_A))
    .add_answer(new DNSARR("recovered.example", 100, { 1, 2, 3, 4 }));
  EXPECT_CALL(server_, OnRequest("recovered.example", T_A))
    .Times(testing::AtLeast(1))
    .WillRepeatedly(SetReply(&server_, &reply));

  QueryResult recovered;
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "recovered.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, QueryCallback, &recovered,
                              nullptr));
  Process();
  EXPECT_TRUE(recovered.done_);
  EXPECT_EQ(ARES_SUCCESS, recovered.status_);
}

// Define a server state callback for testing. The custom userdata should be
// the expected server string that the callback is invoked with.
static int server_state_cb_success_count = 0;
static int server_state_cb_failure_count = 0;

static void ServerStateCallback(const char *server_string, ares_bool_t success,
                                int flags, void *data)
{
  // Increment overall success/failure counts appropriately.
  if (verbose) {
    std::cerr << "ServerStateCallback(" << server_string << ", " << success
              << ", " << flags << ") invoked" << std::endl;
  }
  if (success == ARES_TRUE) {
    server_state_cb_success_count++;
  } else {
    server_state_cb_failure_count++;
  }

  // Check that the server string is as expected.
  char *exp_server_string = *(char **)(data);
  EXPECT_STREQ(exp_server_string, server_string);

  // The callback should be invoked with either the UDP flag or the TCP flag,
  // but not both.
  ares_bool_t udp = (flags & ARES_SERV_STATE_UDP) ? ARES_TRUE : ARES_FALSE;
  ares_bool_t tcp = (flags & ARES_SERV_STATE_TCP) ? ARES_TRUE : ARES_FALSE;
  EXPECT_NE(udp, tcp);
}

// tries=1, so the first failure ends the query outright instead of retrying it.
class MockUDPSingleTryTest : public MockChannelOptsTest,
                             public ::testing::WithParamInterface<int> {
public:
  MockUDPSingleTryTest()
    : MockChannelOptsTest(1, GetParam(), false, false, FillOptions(&opts_),
                          ARES_OPT_TRIES)
  {
  }

  static struct ares_options *FillOptions(struct ares_options *opts)
  {
    memset(opts, 0, sizeof(struct ares_options));
    opts->tries = 1;
    return opts;
  }

private:
  struct ares_options opts_;
};

// A reply that does not parse: header and question for 0-0.1-1 A IN, then an A
// record cut off two bytes into its four bytes of RDATA.  The name has no
// letters, so DNS 0x20 cannot change its case and the question still matches.
// flags_hi is the first flags byte of the header: QR, opcode, AA, TC and RD.
static std::vector<byte> UnparsableReply(byte flags_hi)
{
  return { 0x00, 0x00, flags_hi, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
           0x00, 0x00, 0x03,     '0',  '-',  '0',  0x03, '1',  '-',  '1',
           0x00, 0x00, 0x01,     0x00, 0x01, 0xC0, 0x0C, 0x00, 0x01, 0x00,
           0x01, 0x00, 0x00,     0x00, 0x3C, 0x00, 0x04, 0x01, 0x02 };
}

// A UDP datagram that does not parse and cannot be matched to any query is
// dropped like a reply to an unknown query id.  It used to tear the connection
// down, which with tries=1 ended every query in flight on it with
// ARES_EBADRESP and counted a failure against the server.
TEST_P(MockUDPSingleTryTest, UnattributableMalformedDatagramDropped)
{
  /* Too short to be a DNS header, so it fails to parse. */
  std::vector<byte> malformed = { 0x00, 0x00, 0x00, 0x00 };
  ON_CALL(server_, OnRequest("www.bad.com", T_A))
    .WillByDefault(SetReplyData(&server_, malformed));
  DNSPacket rsp;
  rsp.set_response()
    .set_aa()
    .add_question(new DNSQuestion("www.example.com", T_A))
    .add_answer(new DNSARR("www.example.com", 100, { 1, 2, 3, 4 }));
  ON_CALL(server_, OnRequest("www.example.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp));
  char *exp_server_string = ares_get_servers_csv(channel_);
  ares_set_server_state_callback(channel_, ServerStateCallback,
                                 &exp_server_string);
  server_state_cb_success_count = 0;
  server_state_cb_failure_count = 0;

  HostResult bad;
  ares_gethostbyname(channel_, "www.bad.com.", AF_INET, HostCallback, &bad);
  HostResult good;
  ares_gethostbyname(channel_, "www.example.com.", AF_INET, HostCallback,
                     &good);
  Process();
  EXPECT_TRUE(good.done_);
  EXPECT_EQ(ARES_SUCCESS, good.status_);
  EXPECT_EQ(0, good.timeouts_);
  std::stringstream ss;
  ss << good.host_;
  EXPECT_EQ("{'www.example.com' aliases=[] addrs=[1.2.3.4]}", ss.str());
  EXPECT_TRUE(bad.done_);
  EXPECT_EQ(ARES_ETIMEOUT, bad.status_);
  /* Only the timeout of the bad query counts against the server */
  EXPECT_EQ(1, server_state_cb_failure_count);
  ares_free_string(exp_server_string);
}

// A UDP reply whose header and question match a query in flight, but whose
// answer does not parse, fails that query with ARES_EBADRESP right away.  The
// other query on the same connection still gets its answer.
TEST_P(MockUDPSingleTryTest, AttributableMalformedReplyFailsOnlyItsQuery)
{
  std::vector<byte> truncated = UnparsableReply(0x81);
  ON_CALL(server_, OnRequest("0-0.1-1", T_A))
    .WillByDefault(SetReplyData(&server_, truncated));
  DNSPacket rsp;
  rsp.set_response()
    .set_aa()
    .add_question(new DNSQuestion("www.example.com", T_A))
    .add_answer(new DNSARR("www.example.com", 100, { 1, 2, 3, 4 }));
  ON_CALL(server_, OnRequest("www.example.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp));
  char *exp_server_string = ares_get_servers_csv(channel_);
  ares_set_server_state_callback(channel_, ServerStateCallback,
                                 &exp_server_string);
  server_state_cb_success_count = 0;
  server_state_cb_failure_count = 0;

  HostResult bad;
  ares_gethostbyname(channel_, "0-0.1-1.", AF_INET, HostCallback, &bad);
  HostResult good;
  ares_gethostbyname(channel_, "www.example.com.", AF_INET, HostCallback,
                     &good);
  Process();
  EXPECT_TRUE(bad.done_);
  EXPECT_EQ(ARES_EBADRESP, bad.status_);
  EXPECT_EQ(0, bad.timeouts_);
  EXPECT_TRUE(good.done_);
  EXPECT_EQ(ARES_SUCCESS, good.status_);
  std::stringstream ss;
  ss << good.host_;
  EXPECT_EQ("{'www.example.com' aliases=[] addrs=[1.2.3.4]}", ss.str());
  EXPECT_EQ(1, server_state_cb_failure_count);
  ares_free_string(exp_server_string);
}

// A truncated UDP reply can be cut off in the middle of a record, so it does
// not parse.  When its header and question match the query, it is treated like
// a truncated reply that parses and the query is retried over TCP.
TEST_P(MockUDPSingleTryTest, AttributableTruncatedReplyRetriesOverTCP)
{
  std::vector<byte> truncated = UnparsableReply(0x83);
  DNSPacket         rspok;
  rspok.set_response()
    .add_question(new DNSQuestion("0-0.1-1", T_A))
    .add_answer(new DNSARR("0-0.1-1", 100, { 1, 2, 3, 4 }));
  EXPECT_CALL(server_, OnRequest("0-0.1-1", T_A))
    .WillOnce(SetReplyData(&server_, truncated))
    .WillOnce(SetReply(&server_, &rspok));

  HostResult result;
  ares_gethostbyname(channel_, "0-0.1-1.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_TRUE(server_.LastRequestTCP());
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'0-0.1-1' aliases=[] addrs=[1.2.3.4]}", ss.str());
}

// A message with QR clear is a query, not a response (RFC 1035 section
// 4.1.1), even when its header and question match a query in flight.  If it
// does not parse, it is dropped like any other unattributable datagram.
TEST_P(MockUDPSingleTryTest, MalformedQueryMessageDropped)
{
  std::vector<byte> truncated = UnparsableReply(0x01);
  ON_CALL(server_, OnRequest("0-0.1-1", T_A))
    .WillByDefault(SetReplyData(&server_, truncated));

  HostResult result;
  ares_gethostbyname(channel_, "0-0.1-1.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ETIMEOUT, result.status_);
}

TEST_P(MockUDPChannelTest, DNS0x20BadReply) {
  std::vector<byte> reply = {
    0x00, 0x00,  // qid
    0x84, // response + query + AA + not-TC + not-RD
    0x00, // not-RA + not-Z + not-AD + not-CD + rc=NoError
    0x00, 0x01,  // 1 question
    0x00, 0x01,  // 1 answer RRs
    0x00, 0x00,  // 0 authority RRs
    0x00, 0x00,  // 0 additional RRs
    // Question
    0x03, 'w', 'w', 'w',
    0x1D, 's', 'o', 'm', 'e', 'l', 'o', 'n', 'g', 'd', 'o', 'm', 'a', 'i', 'n', 'n', 'a', 'm', 'e', 'b', 'e', 'c', 'a', 'u', 's', 'e', 'p', 'r', 'n', 'g',
    0x03, 'c', 'o', 'm',
    0x00,
    0x00, 0x01,  // type A
    0x00, 0x01,  // class IN
    // Answer
    0x03, 'w', 'w', 'w',
    0x1D, 's', 'o', 'm', 'e', 'l', 'o', 'n', 'g', 'd', 'o', 'm', 'a', 'i', 'n', 'n', 'a', 'm', 'e', 'b', 'e', 'c', 'a', 'u', 's', 'e', 'p', 'r', 'n', 'g',
    0x03, 'c', 'o', 'm',
    0x00,
    0x00, 0x01,  // type A
    0x00, 0x01,  // class IN
    0x00, 0x00, 0x01, 0x00,  // TTL
    0x00, 0x04,  // rdata length
    0x01, 0x02, 0x03, 0x04
  };

  /* The UDP reply will be thrown out due to mismatched case for DNS 0x20 in the
   * response, and the query is sent to the server over TCP, where the case
   * doesn't matter.  Its technically possible that there is only one request if
   * somehow the PRNG returns all lowercase domain name so we need to make this
   * domain fairly long to make sure those odds are very very very low */
  EXPECT_CALL(server_, OnRequest("www.somelongdomainnamebecauseprng.com", T_A))
    .Times(2)
    .WillRepeatedly(SetReplyData(&server_, reply));

  HostResult result;
  ares_gethostbyname(channel_, "www.somelongdomainnamebecauseprng.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_EQ(0, result.timeouts_);
  EXPECT_TRUE(server_.LastRequestTCP());
  std::stringstream ss;
  ss << result.host_;
  EXPECT_THAT(ss.str(), testing::HasSubstr("addrs=[1.2.3.4]"));
}

/* A resource record given as the bytes on the wire */
struct DNSRawRR : public DNSRR {
  DNSRawRR(int rrtype, const std::vector<byte> &raw)
    : DNSRR("", rrtype, 0), raw_(raw)
  {
  }

  std::vector<byte> data(const ares_dns_record_t *) const override
  {
    return raw_;
  }

  std::vector<byte> raw_;
};

/* An alias whose names are not compressed and end with the name in the request.
 * The name in the request is stored in sent. */
struct DNSCopyRR : public DNSRR {
  DNSCopyRR(const std::string &owner, const std::string &target,
            std::string *sent)
    : DNSRR("", T_CNAME, 0), owner_(owner), target_(target), sent_(sent)
  {
  }

  std::vector<byte> data(const ares_dns_record_t *dnsrec) const override
  {
    const char *name = NULL;
    ares_dns_record_query_get(dnsrec, 0, &name, NULL, NULL);
    *sent_ = name;
    return DNSCnameRR(owner_ + name, 100, target_ + name).data(dnsrec);
  }

  std::string  owner_;
  std::string  target_;
  std::string *sent_;
};

TEST_P(MockUDPChannelTest, DNS0x20RestoresCase)
{
  /* The question has the case of the request.  Like the usual servers do,
   * compress the names in the answer with pointers to it, except in the last
   * two records. */
  std::string sent;
  DNSPacket   reply;
  reply.set_response()
    .set_aa()
    .add_question(new DNSQuestion("www.somelongdomainnamebecauseprng.com", T_A))
    .add_answer(
      new DNSRawRR(T_CNAME,
                   {
                     0xc0, 0x0c,                          // question name
                     0x00, 0x05, 0x00, 0x01,              // CNAME IN
                     0x00, 0x00, 0x00, 0x64, 0x00, 0x02,  // TTL, rdata length
                     0xc0, 0x10                  // question name without "www"
                   }))
    .add_answer(new DNSRawRR(T_A, { 0xc0, 0x10,  // question name without "www"
                                    0x00, 0x01, 0x00, 0x01,  // A IN
                                    0x00, 0x00, 0x00, 0x64, 0x00,
                                    0x04,  // TTL, rdata length
                                    0x01, 0x02, 0x03, 0x04 }))
    .add_answer(new DNSCopyRR("", "a.", &sent))
    .add_answer(new DNSCopyRR("b.", "c\\.", &sent));
  EXPECT_CALL(server_, OnRequest("www.somelongdomainnamebecauseprng.com", T_A))
    .WillOnce(SetReply(&server_, &reply));

  QueryResult result;
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "www.SomeLongDomainnameBecausePRNG.com",
                              ARES_CLASS_IN, ARES_REC_TYPE_A, QueryCallback,
                              &result, NULL));
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_EQ(0, result.timeouts_);

  const ares_dns_record_t *rec   = result.dnsrec_.dnsrec_;
  const char              *qname = NULL;
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_query_get(rec, 0, &qname, NULL, NULL));
  EXPECT_STREQ("www.SomeLongDomainnameBecausePRNG.com", qname);
  ASSERT_EQ(4U, ares_dns_record_rr_cnt(rec, ARES_SECTION_ANSWER));
  const ares_dns_rr_t *cname =
    ares_dns_record_rr_get_const(rec, ARES_SECTION_ANSWER, 0);
  EXPECT_STREQ("www.SomeLongDomainnameBecausePRNG.com",
               ares_dns_rr_get_name(cname));
  EXPECT_STREQ("SomeLongDomainnameBecausePRNG.com",
               ares_dns_rr_get_str(cname, ARES_RR_CNAME_CNAME));
  const ares_dns_rr_t *addr =
    ares_dns_record_rr_get_const(rec, ARES_SECTION_ANSWER, 1);
  EXPECT_STREQ("SomeLongDomainnameBecausePRNG.com", ares_dns_rr_get_name(addr));
  cname = ares_dns_record_rr_get_const(rec, ARES_SECTION_ANSWER, 2);
  EXPECT_STREQ("www.SomeLongDomainnameBecausePRNG.com",
               ares_dns_rr_get_name(cname));
  EXPECT_STREQ("a.www.SomeLongDomainnameBecausePRNG.com",
               ares_dns_rr_get_str(cname, ARES_RR_CNAME_CNAME));
  cname = ares_dns_record_rr_get_const(rec, ARES_SECTION_ANSWER, 3);
  EXPECT_STREQ("b.www.SomeLongDomainnameBecausePRNG.com",
               ares_dns_rr_get_name(cname));
  /* The first label is "c.www", which isn't in the name that was sent */
  EXPECT_NE("www.SomeLongDomainnameBecausePRNG.com", sent);
  EXPECT_EQ("c\\." + sent.substr(0, 4) + "SomeLongDomainnameBecausePRNG.com",
            ares_dns_rr_get_str(cname, ARES_RR_CNAME_CNAME));
}

// If the case can't be restored because memory runs out, the query must not be
// left behind on a connection that gets closed
TEST_P(MockUDPChannelTest, DNS0x20AllocFail)
{
  DNSPacket reply;
  reply.set_response()
    .set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, { 1, 2, 3, 4 }));
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &reply));

  for (int i = 1; i <= 64; i++) {
    QueryResult result;
    ClearFails();
    EXPECT_EQ(ARES_SUCCESS,
              ares_query_dnsrec(channel_, "www.Google.com", ARES_CLASS_IN,
                                ARES_REC_TYPE_A, QueryCallback, &result, NULL));
    SetAllocFail(i);
    Process();
    ASSERT_TRUE(result.done_) << "allocation " << i;
  }
  ClearFails();
}

TEST_P(MockUDPChannelTest, DNS0x20OtherNameReply) {
  /* A reply for another name is not a reason to use TCP */
  DNSPacket reply;
  reply.set_response().set_aa()
    .add_question(new DNSQuestion("www.anotherlongdomainnamebecauseprng.com", T_A))
    .add_answer(new DNSARR("www.anotherlongdomainnamebecauseprng.com", 100, {1, 2, 3, 4}));
  EXPECT_CALL(server_, OnRequest("www.somelongdomainnamebecauseprng.com", T_A))
    .Times(3)
    .WillRepeatedly(SetReplyData(&server_, reply.data()));

  HostResult result;
  ares_gethostbyname(channel_, "www.somelongdomainnamebecauseprng.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ETIMEOUT, result.status_);
  EXPECT_EQ(3, result.timeouts_);
}

TEST_P(MockUDPChannelTest, DNS0x20EscapedLongName) {
  /* A literal '.' inside a label is presented as "\.", so this 189 octet name
   * (3 labels of 63 '.' octets) has a 380 character presentation form, which
   * did not fit the DNS 0x20 name buffer and failed with ARES_EBADNAME before
   * anything was sent.  It has no alpha characters, so 0x20 leaves the wire
   * form unchanged and the canned reply's question matches. */
  std::string label;
  for (size_t i = 0; i < 63; i++) {
    label += "\\.";
  }
  std::string name = label + "." + label + "." + label;
  EXPECT_EQ(380U, name.size());

  std::vector<byte> reply = {
    0x00, 0x00,  // qid
    0x84, // response + query + AA + not-TC + not-RD
    0x00, // not-RA + not-Z + not-AD + not-CD + rc=NoError
    0x00, 0x01,  // 1 question
    0x00, 0x01,  // 1 answer RRs
    0x00, 0x00,  // 0 authority RRs
    0x00, 0x00,  // 0 additional RRs
  };
  // Question
  for (size_t i = 0; i < 3; i++) {
    reply.push_back(63);
    reply.insert(reply.end(), 63, '.');
  }
  std::vector<byte> rest = {
    0x00,
    0x00, 0x01,  // type A
    0x00, 0x01,  // class IN
    // Answer
    0xC0, 0x0C,  // pointer to question name
    0x00, 0x01,  // type A
    0x00, 0x01,  // class IN
    0x00, 0x00, 0x01, 0x00,  // TTL
    0x00, 0x04,  // rdata length
    0x01, 0x02, 0x03, 0x04
  };
  reply.insert(reply.end(), rest.begin(), rest.end());

  ON_CALL(server_, OnRequest(testing::_, T_A))
    .WillByDefault(SetReplyData(&server_, reply));

  QueryResult result;
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, name.c_str(), ARES_CLASS_IN,
                              ARES_REC_TYPE_A, QueryCallback, &result, NULL));
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
}

// UDP only so mock server doesn't get confused by concatenated requests
TEST_P(MockUDPChannelTest, GetHostByNameParallelLookups) {
  /* Every lookup must send a query of its own: identical queries would
   * otherwise share one. */
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_query_queue_options(channel_, 0, 0, ARES_FALSE));
  DNSPacket rsp1;
  rsp1.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {2, 3, 4, 5}));
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp1));
  DNSPacket rsp2;
  rsp2.set_response().set_aa()
    .add_question(new DNSQuestion("www.example.com", T_A))
    .add_answer(new DNSARR("www.example.com", 100, {1, 2, 3, 4}));
  ON_CALL(server_, OnRequest("www.example.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp2));

  HostResult result1;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result1);
  HostResult result2;
  ares_gethostbyname(channel_, "www.example.com.", AF_INET, HostCallback, &result2);
  HostResult result3;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result3);
  Process();
  EXPECT_TRUE(result1.done_);
  EXPECT_TRUE(result2.done_);
  EXPECT_TRUE(result3.done_);
  std::stringstream ss1;
  ss1 << result1.host_;
  EXPECT_EQ("{'www.google.com' aliases=[] addrs=[2.3.4.5]}", ss1.str());
  std::stringstream ss2;
  ss2 << result2.host_;
  EXPECT_EQ("{'www.example.com' aliases=[] addrs=[1.2.3.4]}", ss2.str());
  std::stringstream ss3;
  ss3 << result3.host_;
  EXPECT_EQ("{'www.google.com' aliases=[] addrs=[2.3.4.5]}", ss3.str());
}

// UDP to TCP specific test
TEST_P(MockUDPChannelTest, TruncationRetry) {
  DNSPacket rsptruncated;
  rsptruncated.set_response().set_aa().set_tc()
    .add_question(new DNSQuestion("www.google.com", T_A));
  DNSPacket rspok;
  rspok.set_response()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {1, 2, 3, 4}));
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(SetReply(&server_, &rsptruncated))
    .WillOnce(SetReply(&server_, &rspok));
  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'www.google.com' aliases=[] addrs=[1.2.3.4]}", ss.str());
}

TEST_P(MockUDPChannelTest, UTF8BadName) {
  DNSPacket reply;
  reply.set_response().set_aa()
    .add_question(new DNSQuestion("españa.icom.museum", T_A))
    .add_answer(new DNSARR("españa.icom.museum", 100, {2, 3, 4, 5}));
  ON_CALL(server_, OnRequest("españa.icom.museum", T_A))
    .WillByDefault(SetReply(&server_, &reply));

  HostResult result;
  ares_gethostbyname(channel_, "españa.icom.museum", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_EBADNAME, result.status_);
}

static int sock_cb_count = 0;
static int SocketConnectCallback(ares_socket_t fd, int type, void *data) {
  int rc = *(int*)data;
  (void)type;
  if (verbose) std::cerr << "SocketConnectCallback(" << fd << ") invoked" << std::endl;
  sock_cb_count++;
  return rc;
}

TEST_P(MockChannelTest, SockCallback) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {2, 3, 4, 5}));
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(SetReply(&server_, &rsp));

  // Get notified of new sockets
  int rc = ARES_SUCCESS;
  ares_set_socket_callback(channel_, SocketConnectCallback, &rc);

  HostResult result;
  sock_cb_count = 0;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_EQ(1, sock_cb_count);
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'www.google.com' aliases=[] addrs=[2.3.4.5]}", ss.str());
}

TEST_P(MockChannelTest, SockFailCallback) {
  // Notification of new sockets gives an error.
  int rc = -1;
  ares_set_socket_callback(channel_, SocketConnectCallback, &rc);

  HostResult result;
  sock_cb_count = 0;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_LT(1, sock_cb_count);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ECONNREFUSED, result.status_);
}

#if defined(__linux__) && defined(IP_RECVERR) && defined(IPV6_RECVERR) && \
  defined(SO_DOMAIN)
static int RecvErrCallback(ares_socket_t fd, int type, void *data)
{
  int      *recverr = (int *)data;
  int       domain  = 0;
  int       on      = 0;
  socklen_t len     = sizeof(domain);
  if (type != SOCK_DGRAM ||
      getsockopt(fd, SOL_SOCKET, SO_DOMAIN, (void *)&domain, &len) != 0) {
    return ARES_SUCCESS;
  }
  len = sizeof(on);
  if (domain == AF_INET6) {
    getsockopt(fd, IPPROTO_IPV6, IPV6_RECVERR, (void *)&on, &len);
  } else {
    getsockopt(fd, IPPROTO_IP, IP_RECVERR, (void *)&on, &len);
  }
  *recverr = on;
  return ARES_SUCCESS;
}

// UDP sockets ask for ICMP errors, so that a server behind an unreachable
// route fails the read at once instead of after the query timeout.
TEST_P(MockUDPChannelTest, UDPSocketsGetRecvErr)
{
  DNSPacket rsp;
  rsp.set_response()
    .set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, { 2, 3, 4, 5 }));
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(SetReply(&server_, &rsp));

  int recverr = -1;
  ares_set_socket_callback(channel_, RecvErrCallback, &recverr);

  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback,
                     &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(1, recverr);
}
#endif

#if defined(USE_WINSOCK) && defined(WSA_FLAG_NO_HANDLE_INHERIT)
static int SocketInheritCallback(ares_socket_t fd, int type, void *data)
{
  std::vector<DWORD> *inherit = (std::vector<DWORD> *)data;
  DWORD               flags   = HANDLE_FLAG_INHERIT;
  (void)type;
  EXPECT_NE(0, GetHandleInformation((HANDLE)fd, &flags));
  inherit->push_back(flags & HANDLE_FLAG_INHERIT);
  return ARES_SUCCESS;
}

// A child process started with handle inheritance does not get the sockets.
TEST_P(MockChannelTest, SocketsNotInherited)
{
  DNSPacket rsp;
  rsp.set_response()
    .set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, { 2, 3, 4, 5 }));
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(SetReply(&server_, &rsp));

  std::vector<DWORD> inherit;
  ares_set_socket_callback(channel_, SocketInheritCallback, &inherit);

  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback,
                     &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_EQ(std::vector<DWORD>({ 0 }), inherit);
}
#endif

static int nobufs_send = 0;

// Fails the n-th send with ENOBUFS, as Linux does for a UDP socket with
// IP_RECVERR when a queue below the socket drops the datagram.
static ares_ssize_t SendvNoBufs(ares_socket_t socket, const struct iovec *vec,
                                int len, void *user_data)
{
  (void)len;
  (void)user_data;
  if (--nobufs_send == 0) {
#ifdef USE_WINSOCK
    WSASetLastError(WSAENOBUFS);
#else
    errno = ENOBUFS;
#endif
    return -1;
  }
  return send(socket, (const char *)vec[0].iov_base, vec[0].iov_len, 0);
}

// A dropped datagram costs only its own query a timeout.  The other query on
// the connection is not sent again.
TEST_P(MockUDPChannelTest, SendNoBufsDropsOnlyThatQuery)
{
  DNSPacket rsp1;
  rsp1.set_response()
    .set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, { 2, 3, 4, 5 }));
  DNSPacket rsp2;
  rsp2.set_response()
    .set_aa()
    .add_question(new DNSQuestion("www.example.com", T_A))
    .add_answer(new DNSARR("www.example.com", 100, { 6, 7, 8, 9 }));
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(SetReply(&server_, &rsp1));
  EXPECT_CALL(server_, OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(&server_, &rsp2));

  ares_socket_functions sock_funcs;
  memset(&sock_funcs, 0, sizeof(sock_funcs));
  sock_funcs.asendv = SendvNoBufs;
  ares_set_socket_functions(channel_, &sock_funcs, NULL);
  nobufs_send = 2;

  HostResult result1;
  HostResult result2;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback,
                     &result1);
  ares_gethostbyname(channel_, "www.example.com.", AF_INET, HostCallback,
                     &result2);
  Process();
  EXPECT_TRUE(result1.done_);
  EXPECT_EQ(0, result1.timeouts_);
  std::stringstream ss1;
  ss1 << result1.host_;
  EXPECT_EQ("{'www.google.com' aliases=[] addrs=[2.3.4.5]}", ss1.str());
  EXPECT_TRUE(result2.done_);
  EXPECT_EQ(1, result2.timeouts_);
  std::stringstream ss2;
  ss2 << result2.host_;
  EXPECT_EQ("{'www.example.com' aliases=[] addrs=[6.7.8.9]}", ss2.str());
}

#ifndef _WIN32
// Create sockets at a descriptor at or above FD_SETSIZE.  select()-style
// fd_set handling in ares_fds() must not touch such descriptors.
static ares_socket_t high_fd_asocket(int af, int type, int protocol,
                                     void *user_data)
{
  ares_socket_t fd = socket(af, type, protocol);
  if (fd == ARES_SOCKET_BAD) {
    return ARES_SOCKET_BAD;
  }
  int           target = (int)FD_SETSIZE + 3;
  /* F_DUPFD returns the lowest free descriptor at or above target, so,
   * unlike dup2(), it never closes a descriptor c-ares already opened
   * there. */
  int           moved  = fcntl((int)fd, F_DUPFD, target);
  if (moved == -1) {
    close((int)fd);
    return ARES_SOCKET_BAD;
  }
  close((int)fd);
  return (ares_socket_t)moved;
}

// ares_fds() must skip connections whose descriptor is at or above
// FD_SETSIZE rather than FD_SET() past the end of the caller's fd_set.
TEST_P(MockUDPChannelTest, FdsSkipsFdAboveFdSetsize)
{
  /* Raise RLIMIT_NOFILE if needed so dup2() to the target descriptor can
   * succeed; skip the test if the process is not allowed to have that many
   * descriptors. */
  int                 target = (int)FD_SETSIZE + 3;
  struct rlimit       rlim;
  if (getrlimit(RLIMIT_NOFILE, &rlim) == 0 &&
      rlim.rlim_cur < (rlim_t)target + 8) {
    rlim_t want = (rlim_t)target + 8;
    if (rlim.rlim_max != RLIM_INFINITY && rlim.rlim_max < want) {
      want = rlim.rlim_max;
    }
    rlim.rlim_cur = want;
    if (setrlimit(RLIMIT_NOFILE, &rlim) != 0 ||
        rlim.rlim_cur < (rlim_t)target) {
      GTEST_SKIP() << "cannot raise RLIMIT_NOFILE above " << target;
    }
  }

  ares_socket_functions sock_funcs;
  memset(&sock_funcs, 0, sizeof(sock_funcs));
  sock_funcs.asocket = high_fd_asocket;
  ares_set_socket_functions(channel_, &sock_funcs, NULL);

  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback,
                     &result);

  fd_set readers;
  fd_set writers;
  FD_ZERO(&readers);
  FD_ZERO(&writers);
  int nfds = ares_fds(channel_, &readers, &writers);
  EXPECT_EQ(0, nfds);

  /* ares_process() must also ignore the high descriptor: FD_ISSET() on it
   * would read past the end of these sets. */
  EXPECT_NO_FATAL_FAILURE(ares_process(channel_, &readers, &writers));

  ares_cancel(channel_);
}
#endif /* !_WIN32 */

static int sock_config_cb_count = 0;
static int SocketConfigureCallback(ares_socket_t fd, int type, void *data) {
  int rc = *(int*)data;
  (void)type;
  if (verbose) std::cerr << "SocketConfigureCallback(" << fd << ") invoked" << std::endl;
  sock_config_cb_count++;
  return rc;
}

TEST_P(MockChannelTest, SockConfigureCallback) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {2, 3, 4, 5}));
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(SetReply(&server_, &rsp));

  // Get notified of new sockets
  int rc = ARES_SUCCESS;
  ares_set_socket_configure_callback(channel_, SocketConfigureCallback, &rc);

  HostResult result;
  sock_config_cb_count = 0;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_EQ(1, sock_config_cb_count);
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'www.google.com' aliases=[] addrs=[2.3.4.5]}", ss.str());
}

TEST_P(MockChannelTest, SockConfigureFailCallback) {
  // Notification of new sockets gives an error.
  int rc = -1;
  ares_set_socket_configure_callback(channel_, SocketConfigureCallback, &rc);

  HostResult result;
  sock_config_cb_count = 0;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_LT(1, sock_config_cb_count);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ECONNREFUSED, result.status_);
}

TEST_P(MockChannelTest, ServStateCallbackSuccess) {
  // Set up the server response. The server returns successfully with an answer
  // to the query.
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {2, 3, 4, 5}));
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(SetReply(&server_, &rsp));

  // Set up the server state callback. The channel used for this test has a
  // single server configured.
  char *exp_server_string = ares_get_servers_csv(channel_);
  ares_set_server_state_callback(channel_, ServerStateCallback,
                                 &exp_server_string);

  // Perform the hostname lookup. Expect 1 successful query to the server.
  HostResult result;
  server_state_cb_success_count = 0;
  server_state_cb_failure_count = 0;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback,
                     &result);
  Process();
  EXPECT_EQ(1, server_state_cb_success_count);
  EXPECT_EQ(0, server_state_cb_failure_count);
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'www.google.com' aliases=[] addrs=[2.3.4.5]}", ss.str());

  ares_free_string(exp_server_string);
}

TEST_P(MockChannelTest, ServStateCallbackFailure) {
  // Set up the server response. The server always returns SERVFAIL.
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A));
  rsp.set_rcode(SERVFAIL);
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp));

  // Set up the server state callback. The channel used for this test has a
  // single server configured.
  char *exp_server_string = ares_get_servers_csv(channel_);
  ares_set_server_state_callback(channel_, ServerStateCallback,
                                 &exp_server_string);

  // Perform the hostname lookup. Expect 3 failed queries to the server (due to
  // retries).
  HostResult result;
  server_state_cb_success_count = 0;
  server_state_cb_failure_count = 0;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback,
                     &result);
  Process();
  EXPECT_EQ(0, server_state_cb_success_count);
  EXPECT_EQ(3, server_state_cb_failure_count);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ESERVFAIL, result.status_);

  ares_free_string(exp_server_string);
}

TEST_P(MockChannelTest, ServStateCallbackRecover) {
  // Set up the server response. The server initially times out, but then
  // returns successfully (with NXDOMAIN) on the first retry.
  std::vector<byte> nothing;
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A));
  rsp.set_rcode(NXDOMAIN);
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(SetReplyData(&server_, nothing))
    .WillOnce(SetReply(&server_, &rsp));

  // Set up the server state callback. The channel used for this test has a
  // single server configured.
  char *exp_server_string = ares_get_servers_csv(channel_);
  ares_set_server_state_callback(channel_, ServerStateCallback,
                                 &exp_server_string);

  // Perform the hostname lookup. Expect 1 failed query and 1 successful query
  // to the server.
  HostResult result;
  server_state_cb_success_count = 0;
  server_state_cb_failure_count = 0;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback,
                     &result);
  Process();
  EXPECT_EQ(1, server_state_cb_success_count);
  EXPECT_EQ(1, server_state_cb_failure_count);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ENOTFOUND, result.status_);

  ares_free_string(exp_server_string);
}

TEST_P(MockChannelTest, ReInit) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {2, 3, 4, 5}));
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(SetReply(&server_, &rsp));

  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  EXPECT_EQ(ARES_SUCCESS, ares_reinit(channel_));
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'www.google.com' aliases=[] addrs=[2.3.4.5]}", ss.str());
}

// ares_reinit_after_restore() drops the channel's cached random bytes; queries
// keep working afterwards.
TEST_P(MockChannelTest, ReInitAfterRestore) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {2, 3, 4, 5}));
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillRepeatedly(SetReply(&server_, &rsp));

  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);

  EXPECT_EQ(ARES_SUCCESS, ares_reinit_after_restore(channel_));
  EXPECT_EQ(ARES_EFORMERR, ares_reinit_after_restore(NULL));

  HostResult again;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &again);
  Process();
  EXPECT_TRUE(again.done_);
  std::stringstream ss;
  ss << again.host_;
  EXPECT_EQ("{'www.google.com' aliases=[] addrs=[2.3.4.5]}", ss.str());
}

#define MAXUDPQUERIES_TOTAL 32
#define MAXUDPQUERIES_LIMIT 8

class MockUDPMaxQueriesTest
    : public MockChannelOptsTest,
      public ::testing::WithParamInterface<int> {
 public:
  MockUDPMaxQueriesTest()
    : MockChannelOptsTest(1, GetParam(), false, false,
                          FillOptions(&opts_),
                          ARES_OPT_UDP_MAX_QUERIES) {}
  static struct ares_options* FillOptions(struct ares_options * opts) {
    memset(opts, 0, sizeof(struct ares_options));
    opts->udp_max_queries = MAXUDPQUERIES_LIMIT;
    return opts;
  }
 private:
  struct ares_options opts_;
};

TEST_P(MockUDPMaxQueriesTest, GetHostByNameParallelLookups) {
  /* Counts the sockets the queries rotate through, so every query must go on
   * the wire: identical queries would otherwise share one. */
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_query_queue_options(channel_, 0, 0, ARES_FALSE));
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {2, 3, 4, 5}));
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp));

  // Get notified of new sockets so we can validate how many are created
  int rc = ARES_SUCCESS;
  ares_set_socket_callback(channel_, SocketConnectCallback, &rc);
  sock_cb_count = 0;

  HostResult result[MAXUDPQUERIES_TOTAL];
  for (size_t i=0; i<MAXUDPQUERIES_TOTAL; i++) {
    ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result[i]);
  }

  Process();

  EXPECT_EQ(MAXUDPQUERIES_TOTAL / MAXUDPQUERIES_LIMIT, sock_cb_count);

  for (size_t i=0; i<MAXUDPQUERIES_TOTAL; i++) {
    std::stringstream ss;
    EXPECT_TRUE(result[i].done_);
    ss << result[i].host_;
    EXPECT_EQ("{'www.google.com' aliases=[] addrs=[2.3.4.5]}", ss.str());
  }
}

// Regression test for #1152.  A transient failure (a single query timeout)
// must not force a brand new UDP socket to be opened for every subsequent
// query to the same server.  The connection that saw the timeout is retired
// for new queries (ARES_CONN_FLAG_NONEW) and drains, while new queries share
// one fresh connection.  Before the fix, ares_fetch_connection() rejected
// reuse whenever the server's consec_failures was > 0, so a single dropped
// packet caused a new socket per query and exhausted sockets/ports under load.
class MockUDPTransientFailureTest
    : public MockChannelOptsTest,
      public ::testing::WithParamInterface<int> {
 public:
  MockUDPTransientFailureTest()
    : MockChannelOptsTest(1, GetParam(), false, false,
                          FillOptions(&opts_),
                          ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES) {}
  static struct ares_options* FillOptions(struct ares_options * opts) {
    memset(opts, 0, sizeof(struct ares_options));
    opts->timeout = 150; /* ms (ARES_OPT_TIMEOUTMS) - keep the test quick */
    opts->tries   = 3;
    return opts;
  }
 private:
  struct ares_options opts_;
};

TEST_P(MockUDPTransientFailureTest, NoSocketExplosionOnTimeout) {
  /* Every lookup must send a query of its own: identical queries would
   * otherwise share one. */
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_query_queue_options(channel_, 0, 0, ARES_FALSE));
  // Configure the server to never reply, so every query times out (a
  // transient failure).  No SetReply() means ProcessRequest() drops the
  // packet; the AnyNumber() expectation just silences uninteresting-call
  // warnings for the many dropped requests.
  EXPECT_CALL(server_, OnRequest("www.example.com", T_A))
    .Times(testing::AnyNumber());

  int rc = ARES_SUCCESS;
  ares_set_socket_callback(channel_, SocketConnectCallback, &rc);
  sock_cb_count = 0;

  const size_t nqueries = 16;
  HostResult result[nqueries];
  for (size_t i = 0; i < nqueries; i++) {
    ares_gethostbyname(channel_, "www.example.com.", AF_INET, HostCallback,
                       &result[i]);
  }
  Process();

  // All queries complete (they fail with a timeout since the server never
  // replied).
  for (size_t i = 0; i < nqueries; i++) {
    EXPECT_TRUE(result[i].done_);
  }

  // The key assertion: with tries=3 the fix opens roughly one connection per
  // retry round (the retired connection is skipped and the single replacement
  // is reused by all queries), not one per query.  Before the fix this was on
  // the order of nqueries*tries sockets.
  EXPECT_LE(sock_cb_count, 6)
    << "opened " << sock_cb_count << " sockets for " << nqueries
    << " queries; a transient timeout must not force a new socket per query";
}

INSTANTIATE_TEST_SUITE_P(AddressFamilies, MockUDPTransientFailureTest,
                         ::testing::ValuesIn(ares::test::families), PrintFamily);

class CacheQueriesTest
    : public MockChannelOptsTest,
      public ::testing::WithParamInterface<int> {
 public:
  CacheQueriesTest()
    : MockChannelOptsTest(1, GetParam(), false, false,
                          FillOptions(&opts_),
                          ARES_OPT_QUERY_CACHE) {}
  static struct ares_options* FillOptions(struct ares_options * opts) {
    memset(opts, 0, sizeof(struct ares_options));
    opts->qcache_max_ttl = 3600;
    return opts;
  }

  void CheckNegativeCacheRecovery(DNSPacket *negative, int status,
                                  unsigned int delay_ms)
  {
    DNSPacket ok;
    ok.set_response()
      .set_aa()
      .add_question(new DNSQuestion("nodata.example.com", T_A))
      /* Do not cache the recovery response between cases. */
      .add_answer(new DNSARR("nodata.example.com", 0, { 2, 3, 4, 5 }));
    EXPECT_CALL(server_, OnRequest("nodata.example.com", T_A))
      .WillOnce(SetReply(&server_, negative))
      .WillOnce(SetReply(&server_, &ok));

    HostResult result1;
    ares_gethostbyname(channel_, "nodata.example.com.", AF_INET, HostCallback,
                       &result1);
    Process();
    ASSERT_TRUE(result1.done_);
    EXPECT_EQ(status, result1.status_);

    ares_sleep_time(delay_ms);

    HostResult result2;
    ares_gethostbyname(channel_, "nodata.example.com.", AF_INET, HostCallback,
                       &result2);
    Process();
    ASSERT_TRUE(result2.done_);
    EXPECT_EQ(ARES_SUCCESS, result2.status_);
    std::stringstream ss;
    ss << result2.host_;
    EXPECT_EQ("{'nodata.example.com' aliases=[] addrs=[2.3.4.5]}", ss.str());
  }

 private:
  struct ares_options opts_;
};

// A cache hit used to hand the callback a pointer to the cache's own record.
// That is fine only while the callback does nothing else -- but re-entering
// c-ares from a callback is documented as allowed, and two ordinary things a
// callback might do destroy the entry underneath it: changing the server list
// flushes the whole cache, and starting another lookup runs the expiry reaper
// first.  The record must therefore be the caller's own copy.
//
// Here the callback changes the server list, which flushes the cache, and then
// reads the record it was handed.
struct QcacheReentrantCbData {
  ares_channel_t *channel;
  bool            done;
  size_t          ancount;
};

static void QcacheReentrantCallback(void *arg, ares_status_t status,
                                    size_t timeouts,
                                    const ares_dns_record_t *dnsrec) {
  QcacheReentrantCbData *data = static_cast<QcacheReentrantCbData *>(arg);
  (void)timeouts;
  data->done = true;
  if (status != ARES_SUCCESS || dnsrec == NULL) {
    return;
  }
  /* Documented re-entry.  Reconfiguring servers flushes the query cache. */
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_servers_csv(data->channel, ARES_TEST_DEAD_SERVER));
  /* Still inside the callback, so this record must still be readable. */
  data->ancount = ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_ANSWER);
}

TEST_P(CacheQueriesTest, ReentrantFlushInCallbackNoUseAfterFree) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {2, 3, 4, 5}));
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp));

  /* Populate the cache. */
  QueryResult first;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &first, NULL);
  Process();
  EXPECT_TRUE(first.done_);

  /* Served from the cache, so the callback runs synchronously holding the
   * record the cache handed it. */
  QcacheReentrantCbData data;
  data.channel = channel_;
  data.done    = false;
  data.ancount = 0;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QcacheReentrantCallback, &data, NULL);

  EXPECT_TRUE(data.done);
  EXPECT_EQ((size_t)1, data.ancount);
}

/* With every query ID held by an outstanding query, a cache hit is still
 * answered; only a request that needs the network fails with ARES_ENOMEM. */
TEST_P(CacheQueriesTest, QueryIdExhaustionCacheHit)
{
  /* Every query must hold a query ID of its own: identical queries would
   * otherwise share one. */
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_query_queue_options(channel_, 0, 0, ARES_FALSE));
  const size_t             max_queries = 65536;
  std::vector<QueryResult> pending(max_queries);
  ares_socket_functions    sock_funcs = {};
  unsigned short           qid        = 0;

  /* Long TTL: under Valgrind with sharded CI runs this test can take longer
   * than 100 s, which would expire a short-lived cache entry. */
  DNSPacket                rsp;
  rsp.set_response()
    .set_aa()
    .add_question(new DNSQuestion("cached.example", T_A))
    .add_answer(new DNSARR("cached.example", 86400, { 2, 3, 4, 5 }));
  EXPECT_CALL(server_, OnRequest("cached.example", T_A))
    .WillOnce(SetReply(&server_, &rsp));
  EXPECT_CALL(server_, OnRequest("pending.example", T_A)).Times(0);
  EXPECT_CALL(server_, OnRequest("uncached.example", T_A)).Times(0);

  /* Populate the cache. */
  QueryResult first;
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "cached.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, QueryCallback, &first, nullptr));
  Process();
  EXPECT_TRUE(first.done_);
  EXPECT_EQ(ARES_SUCCESS, first.status_);

  /* Leave the event loop idle so all queries remain outstanding. */
  sock_funcs.asendv = QueryIdExhaustionSendv;
  ares_set_socket_functions(channel_, &sock_funcs, nullptr);
  for (size_t i = 0; i < max_queries; i++) {
    EXPECT_EQ(ARES_SUCCESS,
              ares_query_dnsrec(channel_, "pending.example", ARES_CLASS_IN,
                                ARES_REC_TYPE_A, QueryCallback, &pending[i],
                                nullptr));
  }
  EXPECT_EQ(max_queries, ares_queue_active_queries(channel_));

  QueryResult hit;
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "cached.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, QueryCallback, &hit, &qid));
  EXPECT_TRUE(hit.done_);
  EXPECT_EQ(ARES_SUCCESS, hit.status_);
  ASSERT_NE(nullptr, hit.dnsrec_.dnsrec_);
  EXPECT_EQ(qid, ares_dns_record_get_id(hit.dnsrec_.dnsrec_));
  EXPECT_EQ((size_t)1,
            ares_dns_record_rr_cnt(hit.dnsrec_.dnsrec_, ARES_SECTION_ANSWER));
  EXPECT_EQ(max_queries, ares_queue_active_queries(channel_));

  QueryResult miss;
  EXPECT_EQ(ARES_ENOMEM,
            ares_query_dnsrec(channel_, "uncached.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, QueryCallback, &miss, nullptr));
  EXPECT_TRUE(miss.done_);
  EXPECT_EQ(ARES_ENOMEM, miss.status_);
  EXPECT_EQ(nullptr, miss.dnsrec_.dnsrec_);
  EXPECT_EQ(max_queries, ares_queue_active_queries(channel_));

  ares_cancel(channel_);
  ares_set_socket_functions(channel_, nullptr, nullptr);
  EXPECT_EQ(0, ares_queue_active_queries(channel_));
  for (size_t i = 0; i < max_queries; i++) {
    EXPECT_TRUE(pending[i].done_);
    EXPECT_EQ(ARES_ECANCELLED, pending[i].status_);
  }
}

// The cache key covered the question and a couple of header flags but ignored
// the request's OPT record entirely, so two requests differing only in their
// EDNS options collided.  An answer obtained under one set of options is not
// interchangeable with one obtained under another -- most obviously, a request
// with the DO bit set must not be handed an answer fetched without it.
//
// Both requests here ask the identical question; only the EDNS state differs,
// so the server must see two of them.
TEST_P(CacheQueriesTest, EdnsOptionsSeparateCacheEntries) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {2, 3, 4, 5}));
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .Times(2)
    .WillRepeatedly(SetReply(&server_, &rsp));

  /* First: no OPT record at all. */
  ares_dns_record_t *req1 = nullptr;
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&req1, 0, ARES_FLAG_RD, ARES_OPCODE_QUERY,
                                   ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(req1, "www.google.com", ARES_REC_TYPE_A,
                                      ARES_CLASS_IN));
  QueryResult r1;
  EXPECT_EQ(ARES_SUCCESS,
            ares_send_dnsrec(channel_, req1, QueryCallback, &r1, nullptr));
  Process();
  EXPECT_TRUE(r1.done_);
  EXPECT_EQ(ARES_SUCCESS, r1.status_);

  /* Second: same question, but carrying EDNS with the DO bit set. */
  ares_dns_record_t *req2 = nullptr;
  ares_dns_rr_t     *opt  = nullptr;
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&req2, 0, ARES_FLAG_RD, ARES_OPCODE_QUERY,
                                   ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(req2, "www.google.com", ARES_REC_TYPE_A,
                                      ARES_CLASS_IN));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_rr_add(&opt, req2, ARES_SECTION_ADDITIONAL, "",
                                   ARES_REC_TYPE_OPT, ARES_CLASS_IN, 0));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_rr_set_u16(opt, ARES_RR_OPT_UDP_SIZE, 1232));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_u8(opt, ARES_RR_OPT_VERSION, 0));
  /* DO */
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_rr_set_u16(opt, ARES_RR_OPT_FLAGS, 0x8000));

  QueryResult r2;
  EXPECT_EQ(ARES_SUCCESS,
            ares_send_dnsrec(channel_, req2, QueryCallback, &r2, nullptr));
  Process();
  EXPECT_TRUE(r2.done_);
  EXPECT_EQ(ARES_SUCCESS, r2.status_);

  ares_dns_record_destroy(req1);
  ares_dns_record_destroy(req2);
}

// The test above sets the DO bit, which lives in the OPT flags -- it never
// reaches the loop that keys the individual EDNS options.  That loop is what
// separates two client subnets, so it needs its own coverage.
// The mirror image of the tests above: two things are deliberately left out
// of the cache key, and leaving them out is a security-relevant judgement --
// it declares that two requests differing only in these still have
// interchangeable answers.  Without a test, keying on either one later would
// turn every request from an affected application into a permanent cache miss
// and nothing would fail.

// A DNS cookie is per-server transport state and says nothing about the
// content of an answer, so two requests differing only in their cookie share
// an entry.  The server must therefore be asked exactly once.
// Two query types with no mnemonic in ares_dns_rec_type_tostr() both render as
// "UNKNOWN", so keying the mnemonic made every such type share one entry -- a
// lookup answered with a record of a type it never asked for.  Any 16-bit
// value reaches here through ares_query_dnsrec(); LOC (29) and DNAME (39) are
// both real and both outside the table.
TEST_P(CacheQueriesTest, UnknownQueryTypesDoNotShareCacheEntries) {
  DNSPacket rsp29;
  rsp29.set_response().set_aa().add_question(
    new DNSQuestion("example.net", 29));
  DNSPacket rsp39;
  rsp39.set_response().set_aa().add_question(
    new DNSQuestion("example.net", 39));

  // One call per type: neither may be served the other's answer.
  EXPECT_CALL(server_, OnRequest("example.net", 29))
    .Times(1)
    .WillRepeatedly(SetReply(&server_, &rsp29));
  EXPECT_CALL(server_, OnRequest("example.net", 39))
    .Times(1)
    .WillRepeatedly(SetReply(&server_, &rsp39));

  QueryResult r1;
  ares_query_dnsrec(channel_, "example.net", ARES_CLASS_IN,
                    static_cast<ares_dns_rec_type_t>(29), QueryCallback, &r1,
                    nullptr);
  Process();
  EXPECT_TRUE(r1.done_);

  QueryResult r2;
  ares_query_dnsrec(channel_, "example.net", ARES_CLASS_IN,
                    static_cast<ares_dns_rec_type_t>(39), QueryCallback, &r2,
                    nullptr);
  Process();
  EXPECT_TRUE(r2.done_);
}

// Issue 1384: two UPDATE messages for the same zone share a question but differ
// in the records they carry, so they are distinct requests.  The cache keyed
// them only by the question, so the second update was answered with the first's
// reply and never reached the server.
TEST_P(CacheQueriesTest, UpdateNotCached) {
  DNSPacket rsp;
  rsp.opcode_ = O_UPDATE;
  rsp.set_response().set_aa().add_question(
    new DNSQuestion("example.com", T_SOA));
  EXPECT_CALL(server_, OnRequest("example.com", T_SOA))
    .Times(2)
    .WillRepeatedly(SetReply(&server_, &rsp));

  ares_dns_record_t *req1 = nullptr;
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&req1, 0, 0, ARES_OPCODE_UPDATE,
                                   ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(req1, "example.com", ARES_REC_TYPE_SOA,
                                      ARES_CLASS_IN));
  ares_dns_rr_t *rr1 = nullptr;
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_rr_add(&rr1, req1, ARES_SECTION_AUTHORITY,
                                   "host.example.com", ARES_REC_TYPE_A,
                                   ARES_CLASS_IN, 300));
  struct in_addr addr1;
  EXPECT_EQ(1, ares_inet_pton(AF_INET, "192.0.2.1", &addr1));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_addr(rr1, ARES_RR_A_ADDR, &addr1));

  QueryResult r1;
  EXPECT_EQ(ARES_SUCCESS,
            ares_send_dnsrec(channel_, req1, QueryCallback, &r1, nullptr));
  Process();
  EXPECT_TRUE(r1.done_);
  EXPECT_EQ(ARES_SUCCESS, r1.status_);

  ares_dns_record_t *req2 = nullptr;
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&req2, 0, 0, ARES_OPCODE_UPDATE,
                                   ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(req2, "example.com", ARES_REC_TYPE_SOA,
                                      ARES_CLASS_IN));
  ares_dns_rr_t *rr2 = nullptr;
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_rr_add(&rr2, req2, ARES_SECTION_AUTHORITY,
                                   "host.example.com", ARES_REC_TYPE_A,
                                   ARES_CLASS_IN, 300));
  struct in_addr addr2;
  EXPECT_EQ(1, ares_inet_pton(AF_INET, "192.0.2.2", &addr2));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_addr(rr2, ARES_RR_A_ADDR, &addr2));

  QueryResult r2;
  EXPECT_EQ(ARES_SUCCESS,
            ares_send_dnsrec(channel_, req2, QueryCallback, &r2, nullptr));
  Process();
  EXPECT_TRUE(r2.done_);
  EXPECT_EQ(ARES_SUCCESS, r2.status_);

  ares_dns_record_destroy(req1);
  ares_dns_record_destroy(req2);
}

// Handing back a duplicate materialises the pending TTL decrement, so a
// callback that reads the TTL off the record it is given sees the remaining
// lifetime rather than the value the server sent.  docs/ares_init_options.3
// states this, so pin it.  Only visible to a caller that does not duplicate
// first -- QueryResult does, which is why the other cache tests cannot see it.
static unsigned int g_qcache_hit_ttl = 0;

static void QcacheTtlCallback(void *arg, ares_status_t status, size_t timeouts,
                              const ares_dns_record_t *dnsrec) {
  const ares_dns_rr_t *rr;
  (void)arg;
  (void)timeouts;
  if (status != ARES_SUCCESS || dnsrec == NULL) {
    return;
  }
  rr = ares_dns_record_rr_get_const(dnsrec, ARES_SECTION_ANSWER, 0);
  g_qcache_hit_ttl = rr ? ares_dns_rr_get_ttl(rr) : 0;
}

TEST_P(CacheQueriesTest, CacheHitReportsRemainingTtl) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {2, 3, 4, 5}));
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .Times(1)
    .WillRepeatedly(SetReply(&server_, &rsp));

  g_qcache_hit_ttl = 0;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QcacheTtlCallback, nullptr, nullptr);
  Process();
  EXPECT_EQ((unsigned int)100, g_qcache_hit_ttl);

  ares_sleep_time(2100);

  g_qcache_hit_ttl = 0;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QcacheTtlCallback, nullptr, nullptr);
  Process();
  // Served from the cache, and reporting what is left rather than the
  // original 100.
  EXPECT_GT(g_qcache_hit_ttl, (unsigned int)0);
  EXPECT_LT(g_qcache_hit_ttl, (unsigned int)100);
}

// A cached A answer must stop the AAAA query's retries, as a network one does
TEST_P(CacheQueriesTest, CachedAStopsAAAARetries)
{
  DNSPacket rsp;
  rsp.set_response()
    .set_aa()
    .add_question(new DNSQuestion("www.example.com", T_A))
    .add_answer(new DNSARR("www.example.com", 100, { 1, 2, 3, 4 }));
  EXPECT_CALL(server_, OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(&server_, &rsp));
  EXPECT_CALL(server_, OnRequest("www.example.com", T_AAAA)).Times(1);

  QueryResult qresult;
  ares_query_dnsrec(channel_, "www.example.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &qresult, nullptr);
  Process();

  AddrInfoResult             result;
  struct ares_addrinfo_hints hints = { 0, 0, 0, 0 };
  hints.ai_family                  = AF_UNSPEC;
  ares_getaddrinfo(channel_, "www.example.com.", NULL, &hints, AddrInfoCallback,
                   &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
}

TEST_P(CacheQueriesTest, EscapedTrailingDotCacheKey)
{
  DNSPacket rsp;
  rsp.set_response()
    .set_aa()
    .add_question(new DNSQuestion("a\\.", T_A))
    .add_answer(new DNSARR("a\\.", 100, { 1, 2, 3, 4 }));
  EXPECT_CALL(server_, OnRequest("a\\.", T_A))
    .Times(1)
    .WillRepeatedly(SetReply(&server_, &rsp));

  /* First lookup of single-label name "a." (presentation "a\.") populates the
   * query cache. */
  QueryResult r1;
  ares_query_dnsrec(channel_, "a\\.", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &r1, nullptr);
  Process();
  EXPECT_TRUE(r1.done_);
  EXPECT_EQ(ARES_SUCCESS, r1.status_);

  /* Root-qualified spelling "a\.." encodes the same wire name (\x02a.\x00) and
   * must be served from the cache without a second wire request. */
  QueryResult r2;
  ares_query_dnsrec(channel_, "a\\..", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &r2, nullptr);
  Process();
  EXPECT_TRUE(r2.done_);
  EXPECT_EQ(ARES_SUCCESS, r2.status_);

  /* Malformed name "a\" (trailing escape) must not collide with "a\."'s cache
   * key and must fail with ARES_EBADNAME. */
  QueryResult r3;
  ares_query_dnsrec(channel_, "a\\", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &r3, nullptr);
  Process();
  EXPECT_TRUE(r3.done_);
  EXPECT_EQ(ARES_EBADNAME, r3.status_);
}

TEST_P(CacheQueriesTest, CookieDoesNotSplitCacheEntries) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {2, 3, 4, 5}));
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .Times(1)
    .WillRepeatedly(SetReply(&server_, &rsp));

  const unsigned char  ck1[]   = {1, 2, 3, 4, 5, 6, 7, 8};
  const unsigned char  ck2[]   = {8, 7, 6, 5, 4, 3, 2, 1};
  const unsigned char *ck[2]   = {ck1, ck2};
  QueryResult          r[2];

  for (int i = 0; i < 2; i++) {
    ares_dns_record_t *req = nullptr;
    ares_dns_rr_t     *opt = nullptr;
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_record_create(&req, 0, ARES_FLAG_RD, ARES_OPCODE_QUERY,
                                     ARES_RCODE_NOERROR));
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_record_query_add(req, "www.google.com", ARES_REC_TYPE_A,
                                        ARES_CLASS_IN));
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_record_rr_add(&opt, req, ARES_SECTION_ADDITIONAL, "",
                                     ARES_REC_TYPE_OPT, ARES_CLASS_IN, 0));
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_rr_set_u16(opt, ARES_RR_OPT_UDP_SIZE, 1232));
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_rr_set_opt(opt, ARES_RR_OPT_OPTIONS,
                                  ARES_OPT_PARAM_COOKIE, ck[i], sizeof(ck1)));
    EXPECT_EQ(ARES_SUCCESS,
              ares_send_dnsrec(channel_, req, QueryCallback, &r[i], nullptr));
    Process();
    EXPECT_TRUE(r[i].done_);
    EXPECT_EQ(ARES_SUCCESS, r[i].status_);
    ares_dns_record_destroy(req);
  }
}

// The advertised UDP payload size constrains how a response is transported,
// not what it says, so it is excluded too.  Same expectation: one request.
TEST_P(CacheQueriesTest, UdpPayloadSizeDoesNotSplitCacheEntries) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {2, 3, 4, 5}));
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .Times(1)
    .WillRepeatedly(SetReply(&server_, &rsp));

  const unsigned short sizes[2] = {512, 1232};
  QueryResult          r[2];

  for (int i = 0; i < 2; i++) {
    ares_dns_record_t *req = nullptr;
    ares_dns_rr_t     *opt = nullptr;
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_record_create(&req, 0, ARES_FLAG_RD, ARES_OPCODE_QUERY,
                                     ARES_RCODE_NOERROR));
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_record_query_add(req, "www.google.com", ARES_REC_TYPE_A,
                                        ARES_CLASS_IN));
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_record_rr_add(&opt, req, ARES_SECTION_ADDITIONAL, "",
                                     ARES_REC_TYPE_OPT, ARES_CLASS_IN, 0));
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_rr_set_u16(opt, ARES_RR_OPT_UDP_SIZE, sizes[i]));
    EXPECT_EQ(ARES_SUCCESS,
              ares_send_dnsrec(channel_, req, QueryCallback, &r[i], nullptr));
    Process();
    EXPECT_TRUE(r[i].done_);
    EXPECT_EQ(ARES_SUCCESS, r[i].status_);
    ares_dns_record_destroy(req);
  }
}

TEST_P(CacheQueriesTest, EdnsClientSubnetSeparateCacheEntries) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {2, 3, 4, 5}));
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .Times(2)
    .WillRepeatedly(SetReply(&server_, &rsp));

  /* 192.0.2.0/24 and 198.51.100.0/24 */
  const unsigned char  ecs1[]  = {0x00, 0x01, 0x18, 0x00, 0xc0, 0x00, 0x02};
  const unsigned char  ecs2[]  = {0x00, 0x01, 0x18, 0x00, 0xc6, 0x33, 0x64};
  const unsigned char *ecs[2]  = {ecs1, ecs2};
  QueryResult          r[2];

  for (int i = 0; i < 2; i++) {
    ares_dns_record_t *req = nullptr;
    ares_dns_rr_t     *opt = nullptr;
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_record_create(&req, 0, ARES_FLAG_RD, ARES_OPCODE_QUERY,
                                     ARES_RCODE_NOERROR));
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_record_query_add(req, "www.google.com", ARES_REC_TYPE_A,
                                        ARES_CLASS_IN));
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_record_rr_add(&opt, req, ARES_SECTION_ADDITIONAL, "",
                                     ARES_REC_TYPE_OPT, ARES_CLASS_IN, 0));
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_rr_set_u16(opt, ARES_RR_OPT_UDP_SIZE, 1232));
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_rr_set_opt(opt, ARES_RR_OPT_OPTIONS,
                                  ARES_OPT_PARAM_EDNS_CLIENT_SUBNET, ecs[i],
                                  sizeof(ecs1)));
    EXPECT_EQ(ARES_SUCCESS,
              ares_send_dnsrec(channel_, req, QueryCallback, &r[i], nullptr));
    Process();
    EXPECT_TRUE(r[i].done_);
    EXPECT_EQ(ARES_SUCCESS, r[i].status_);
    ares_dns_record_destroy(req);
  }
}

// A server answering an EDNS query with FORMERR makes c-ares strip the OPT
// record from query->query and retry.  The cache key must not be derived from
// that record afterwards, or the entry is stored under a key no later lookup
// computes and the cache silently stops working for that name.
TEST_P(CacheQueriesTest, EdnsFallbackStillCaches) {
  DNSPacket rspfail;
  rspfail.set_response().set_aa().set_rcode(FORMERR)
    .add_question(new DNSQuestion("www.google.com", T_A));
  DNSPacket rspok;
  rspok.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {1, 2, 3, 4}));
  /* Two: the FORMERR and the retry.  The second lookup must be a cache hit. */
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .Times(2)
    .WillOnce(SetReply(&server_, &rspfail))
    .WillRepeatedly(SetReply(&server_, &rspok));

  HostResult r1;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &r1);
  Process();
  EXPECT_TRUE(r1.done_);
  EXPECT_EQ(ARES_SUCCESS, r1.status_);

  HostResult r2;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &r2);
  Process();
  EXPECT_TRUE(r2.done_);
  EXPECT_EQ(ARES_SUCCESS, r2.status_);
}

// The question name is caller-supplied and unescaped, so anything keyed after
// it could be imitated by a name containing that same text.  A request for
// "example.net|EDNS|0|8000" with no OPT record must not collide with a request
// for "example.net" carrying EDNS with the DNSSEC OK bit set.
TEST_P(CacheQueriesTest, EdnsSectionCannotBeImitatedByName) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("example.net", T_A))
    .add_answer(new DNSARR("example.net", 100, {5, 6, 7, 8}));
  ON_CALL(server_, OnRequest("example.net", T_A))
    .WillByDefault(SetReply(&server_, &rsp));

  /* Cache an answer for the real name, with EDNS and the DO bit set. */
  ares_dns_record_t *req = nullptr;
  ares_dns_rr_t     *opt = nullptr;
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&req, 0, ARES_FLAG_RD, ARES_OPCODE_QUERY,
                                   ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(req, "example.net", ARES_REC_TYPE_A,
                                      ARES_CLASS_IN));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_rr_add(&opt, req, ARES_SECTION_ADDITIONAL, "",
                                   ARES_REC_TYPE_OPT, ARES_CLASS_IN, 0));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_rr_set_u16(opt, ARES_RR_OPT_UDP_SIZE, 1232));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_u16(opt, ARES_RR_OPT_FLAGS, 0x8000));
  QueryResult r1;
  EXPECT_EQ(ARES_SUCCESS,
            ares_send_dnsrec(channel_, req, QueryCallback, &r1, nullptr));
  Process();
  EXPECT_TRUE(r1.done_);
  EXPECT_EQ(ARES_SUCCESS, r1.status_);
  ares_dns_record_destroy(req);

  /* A different name that spells out the EDNS suffix, with no OPT record.
   * It must not be served the entry above; with the cache keyed correctly it
   * is refused, because '|' is not valid in a hostname. */
  ares_dns_record_t *req2 = nullptr;
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&req2, 0, ARES_FLAG_RD, ARES_OPCODE_QUERY,
                                   ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(req2, "example.net|EDNS|0|8000",
                                      ARES_REC_TYPE_A, ARES_CLASS_IN));
  QueryResult r2;
  ares_send_dnsrec(channel_, req2, QueryCallback, &r2, nullptr);
  Process();
  EXPECT_TRUE(r2.done_);
  EXPECT_NE(ARES_SUCCESS, r2.status_);
  ares_dns_record_destroy(req2);
}

// With merging switched off, concurrent identical queries can insert the same
// cache key twice.  The hashtable holds no value destructor -- the expire list
// owns the entries -- so the second insert used to replace the slot and leave
// the first entry unreachable but still retained.  Worse, when that orphan
// later expired it removed the slot by key, evicting the *newer* entry that
// had replaced it.
//
// Two answers with different TTLs make that visible: the short-lived orphan
// expires first and takes the long-lived entry with it, so a later lookup that
// should have been a cache hit goes back to the server.
TEST_P(CacheQueriesTest, DuplicateInsertDoesNotEvictNewerEntry) {
  /* Every lookup must send a query of its own: identical queries would
   * otherwise share one. */
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_query_queue_options(channel_, 0, 0, ARES_FALSE));
  DNSPacket shortttl;
  shortttl.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 1, {2, 3, 4, 5}));
  DNSPacket longttl;
  longttl.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {2, 3, 4, 5}));

  /* Exactly two: the third lookup below must be served from the cache. */
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .Times(2)
    .WillOnce(SetReply(&server_, &shortttl))
    .WillOnce(SetReply(&server_, &longttl));

  /* Both issued before either completes, so neither can be served from the
   * cache and both reach the server -- giving two entries on one key. */
  QueryResult r1;
  QueryResult r2;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &r1, NULL);
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &r2, NULL);
  Process();
  EXPECT_TRUE(r1.done_);
  EXPECT_TRUE(r2.done_);

  /* Outlive the 1s entry but not the 100s one. */
  ares_sleep_time(2100);

  QueryResult r3;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &r3, NULL);
  Process();
  EXPECT_TRUE(r3.done_);
  EXPECT_EQ(ARES_SUCCESS, r3.status_);
}

TEST_P(CacheQueriesTest, GetHostByNameCache) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {2, 3, 4, 5}));
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp));

  // Get notified of new sockets so we can validate how many are created
  int rc = ARES_SUCCESS;
  ares_set_socket_callback(channel_, SocketConnectCallback, &rc);
  sock_cb_count = 0;

  HostResult result1;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result1);
  Process();

  std::stringstream ss1;
  EXPECT_TRUE(result1.done_);
  ss1 << result1.host_;
  EXPECT_EQ("{'www.google.com' aliases=[] addrs=[2.3.4.5]}", ss1.str());

  /* Run again, should return cached result */
  HostResult result2;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result2);
  Process();

  std::stringstream ss2;
  EXPECT_TRUE(result2.done_);
  ss2 << result2.host_;
  EXPECT_EQ("{'www.google.com' aliases=[] addrs=[2.3.4.5]}", ss2.str());

  EXPECT_EQ(1, sock_cb_count);
}

/* RFC 2308 Section 5 says negative responses without an SOA SHOULD NOT be
 * cached. The server returns NODATA first and an address second; the second
 * lookup must reach the wire and succeed. */
TEST_P(CacheQueriesTest, NoDataNotCachedWithoutSOA)
{
  DNSPacket nodata;
  nodata.set_response().set_aa().add_question(
    new DNSQuestion("nodata.example.com", T_A));
  CheckNegativeCacheRecovery(&nodata, ARES_ENODATA, 0);
}

TEST_P(CacheQueriesTest, NoDataWithSOACached)
{
  for (bool cname : { false, true }) {
    const char *name = cname ? "alias.example.com" : "plain.example.com";
    SCOPED_TRACE(name);
    DNSPacket nodata;
    nodata.set_response().set_aa().add_question(new DNSQuestion(name, T_A));
    if (cname) {
      nodata.add_answer(new DNSCnameRR(name, 100, "target.example.com"));
    }
    nodata.add_auth(new DNSSoaRR("example.com", 100, "ns.example.com",
                                 "admin.example.com", 1, 3600, 600, 86400,
                                 100));
    EXPECT_CALL(server_, OnRequest(name, T_A))
      .WillOnce(SetReply(&server_, &nodata));

    for (size_t i = 0; i < 2; i++) {
      HostResult  result;
      std::string query = std::string(name) + ".";
      ares_gethostbyname(channel_, query.c_str(), AF_INET, HostCallback,
                         &result);
      Process();
      ASSERT_TRUE(result.done_);
      EXPECT_EQ(ARES_ENODATA, result.status_);
    }
  }
}

/* RFC 2308 Section 5 bounds the negative TTL by both SOA TTL and MINIMUM. */
TEST_P(CacheQueriesTest, NoDataExpiresWithSOA)
{
  for (const auto &ttls : { std::make_pair(1, 100), std::make_pair(100, 1) }) {
    SCOPED_TRACE(testing::PrintToString(ttls));
    DNSPacket nodata;
    nodata.set_response()
      .set_aa()
      .add_question(new DNSQuestion("nodata.example.com", T_A))
      .add_auth(new DNSSoaRR("example.com", ttls.first, "ns.example.com",
                             "admin.example.com", 1, 3600, 600, 86400,
                             ttls.second));
    CheckNegativeCacheRecovery(&nodata, ARES_ENODATA, 2000);
  }
}

/* RFC 2308 Section 2.2 allows a CNAME chain in a NODATA answer. */
TEST_P(CacheQueriesTest, CnameNoDataExpiresWithSOA)
{
  for (const auto &ttls : { std::make_pair(1, 100), std::make_pair(100, 1) }) {
    SCOPED_TRACE(testing::PrintToString(ttls));
    DNSPacket nodata;
    nodata.set_response()
      .set_aa()
      .add_question(new DNSQuestion("nodata.example.com", T_A))
      .add_answer(
        new DNSCnameRR("nodata.example.com", 100, "target.example.com"))
      .add_auth(new DNSSoaRR("example.com", ttls.first, "ns.example.com",
                             "admin.example.com", 1, 3600, 600, 86400,
                             ttls.second));
    CheckNegativeCacheRecovery(&nodata, ARES_ENODATA, 2000);
  }
}

TEST_P(CacheQueriesTest, CnameNegativeAnswerExpiresAtCnameTTL)
{
  for (bool nxdomain : { false, true }) {
    SCOPED_TRACE(nxdomain);
    DNSPacket negative;
    negative.set_response()
      .set_aa()
      .set_rcode(nxdomain ? NXDOMAIN : NOERROR)
      .add_question(new DNSQuestion("nodata.example.com", T_A))
      .add_answer(new DNSCnameRR("nodata.example.com", 1, "target.example.com"))
      .add_auth(new DNSSoaRR("example.com", 100, "ns.example.com",
                             "admin.example.com", 1, 3600, 600, 86400, 100));
    CheckNegativeCacheRecovery(&negative,
                               nxdomain ? ARES_ENOTFOUND : ARES_ENODATA, 2000);
  }
}

TEST_P(CacheQueriesTest, CnameNoDataNotCachedWithoutSOA)
{
  DNSPacket nodata;
  nodata.set_response()
    .set_aa()
    .add_question(new DNSQuestion("nodata.example.com", T_A))
    .add_answer(
      new DNSCnameRR("nodata.example.com", 100, "target.example.com"));
  CheckNegativeCacheRecovery(&nodata, ARES_ENODATA, 0);
}

/* CNAME and ANY queries with a CNAME answer are positive cache entries. An A
 * answer after a CNAME must also remain cacheable without an authority SOA. */
TEST_P(CacheQueriesTest, CnamePositiveAnswersCached)
{
  for (int qtype : { T_CNAME, T_ANY, T_A }) {
    SCOPED_TRACE(qtype);
    DNSPacket positive;
    positive.set_response()
      .set_aa()
      .add_question(new DNSQuestion("positive.example.com", qtype))
      .add_answer(
        new DNSCnameRR("positive.example.com", 100, "target.example.com"));
    if (qtype == T_A) {
      positive.add_answer(
        new DNSARR("target.example.com", 100, { 2, 3, 4, 5 }));
    }
    EXPECT_CALL(server_, OnRequest("positive.example.com", qtype))
      .WillOnce(SetReply(&server_, &positive));

    for (size_t i = 0; i < 2; i++) {
      QueryResult result;
      ares_query_dnsrec(channel_, "positive.example.com", ARES_CLASS_IN,
                        static_cast<ares_dns_rec_type_t>(qtype), QueryCallback,
                        &result, NULL);
      Process();
      ASSERT_TRUE(result.done_);
      EXPECT_EQ(ARES_SUCCESS, result.status_);
      ASSERT_NE(nullptr, result.dnsrec_.dnsrec_);
      EXPECT_EQ(
        qtype == T_A ? 2U : 1U,
        ares_dns_record_rr_cnt(result.dnsrec_.dnsrec_, ARES_SECTION_ANSWER));
    }
  }
}

/* Unsupported RR types are stored as RAW_RR; their wire type still matches
 * the question and must not be mistaken for NODATA. */
TEST_P(CacheQueriesTest, RawAnswerCached)
{
  DNSPacket positive;
  positive.set_response()
    .set_aa()
    .add_question(new DNSQuestion("raw.example.com", T_NULL))
    .add_answer(new DNSAddressRR("raw.example.com", T_NULL, 100,
                                 std::vector<byte>{ 1, 2, 3, 4 }));
  EXPECT_CALL(server_, OnRequest("raw.example.com", T_NULL))
    .WillOnce(SetReply(&server_, &positive));

  for (size_t i = 0; i < 2; i++) {
    QueryResult result;
    ares_query_dnsrec(channel_, "raw.example.com", ARES_CLASS_IN,
                      static_cast<ares_dns_rec_type_t>(T_NULL), QueryCallback,
                      &result, NULL);
    Process();
    ASSERT_TRUE(result.done_);
    EXPECT_EQ(ARES_SUCCESS, result.status_);
    ASSERT_NE(nullptr, result.dnsrec_.dnsrec_);
    const ares_dns_rr_t *rr = ares_dns_record_rr_get_const(
      result.dnsrec_.dnsrec_, ARES_SECTION_ANSWER, 0);
    ASSERT_NE(nullptr, rr);
    EXPECT_EQ(ARES_REC_TYPE_RAW_RR, ares_dns_rr_get_type(rr));
    EXPECT_EQ(T_NULL, ares_dns_rr_get_u16(rr, ARES_RR_RAW_RR_TYPE));
  }
}

/* An unknown-type answer with RDLENGTH 0 is kept as a RAW_RR with a NULL data
 * buffer and a length of 0.  The query cache stores replies through
 * ares_dns_record_duplicate(), which writes and re-parses them, and the
 * writer used to reject that NULL pointer, so the reply was delivered but
 * never cached and every lookup went back to the server. */
TEST_P(CacheQueriesTest, EmptyRawAnswerCached)
{
  DNSPacket positive;
  positive.set_response()
    .set_aa()
    .add_question(new DNSQuestion("raw.example.com", T_NULL))
    .add_answer(
      new DNSAddressRR("raw.example.com", T_NULL, 100, std::vector<byte>()));
  ON_CALL(server_, OnRequest("raw.example.com", T_NULL))
    .WillByDefault(SetReply(&server_, &positive));

  /* Get notified of new sockets so we can validate how many are created */
  int rc = ARES_SUCCESS;
  ares_set_socket_callback(channel_, SocketConnectCallback, &rc);
  sock_cb_count = 0;

  for (size_t i = 0; i < 2; i++) {
    QueryResult result;
    ares_query_dnsrec(channel_, "raw.example.com", ARES_CLASS_IN,
                      static_cast<ares_dns_rec_type_t>(T_NULL), QueryCallback,
                      &result, NULL);
    Process();
    ASSERT_TRUE(result.done_);
    EXPECT_EQ(ARES_SUCCESS, result.status_);
    ASSERT_NE(nullptr, result.dnsrec_.dnsrec_);
    const ares_dns_rr_t *rr = ares_dns_record_rr_get_const(
      result.dnsrec_.dnsrec_, ARES_SECTION_ANSWER, 0);
    ASSERT_NE(nullptr, rr);
    EXPECT_EQ(ARES_REC_TYPE_RAW_RR, ares_dns_rr_get_type(rr));
    EXPECT_EQ(T_NULL, ares_dns_rr_get_u16(rr, ARES_RR_RAW_RR_TYPE));
  }

  /* The second lookup must come from the cache, not the server. */
  EXPECT_EQ(1, sock_cb_count);
}

// Our own query reflected back (QR clear, same id and question, no answers)
// used to be taken as a NODATA answer: the lookup failed with ARES_ENODATA and
// the empty "answer" was cached, hiding the server's real answer.
TEST_P(CacheQueriesTest, ReflectedQueryIgnored)
{
  DNSPacket reflected;
  reflected.set_rd().add_question(new DNSQuestion("www.google.com", T_A));
  DNSPacket rsp;
  rsp.set_response()
    .set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, { 1, 2, 3, 4 }));
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(SetReply(&server_, &reflected))
    .WillOnce(SetReply(&server_, &rsp));

  QueryResult result;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &result, NULL);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_EQ(1, (int)result.timeouts_);

  /* The real answer is what got cached: no further request is made. */
  HostResult host;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &host);
  Process();
  EXPECT_TRUE(host.done_);
  EXPECT_EQ(ARES_SUCCESS, host.status_);
}

/* The legacy ares_callback API (ares_query(), ares_search(), ares_send())
 * hands the application the reply serialized again by ares_dns_write()
 * (ares_dnsrec_convert_cb), so an unknown-type answer with RDLENGTH 0 used
 * to fail the whole lookup with ARES_EFORMERR after the resolver had already
 * accepted the reply. */
TEST_P(MockChannelTest, SearchEmptyRawAnswer)
{
  DNSPacket rsp;
  rsp.set_response()
    .set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, { 2, 3, 4, 5 }))
    .add_answer(
      new DNSAddressRR("www.google.com", T_NULL, 100, std::vector<byte>()));
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp));

  SearchResult result;
  ares_search(channel_, "www.google.com.", C_IN, T_A, SearchCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_FALSE(result.data_.empty());
}

#define TCPPARALLELLOOKUPS 32
TEST_P(MockTCPChannelTest, GetHostByNameParallelLookups) {
  /* Every lookup must send a query of its own: identical queries would
   * otherwise share one. */
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_query_queue_options(channel_, 0, 0, ARES_FALSE));
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {2, 3, 4, 5}));
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp));

  // Get notified of new sockets so we can validate how many are created
  int rc = ARES_SUCCESS;
  ares_set_socket_callback(channel_, SocketConnectCallback, &rc);
  sock_cb_count = 0;

  HostResult result[TCPPARALLELLOOKUPS];
  for (size_t i=0; i<TCPPARALLELLOOKUPS; i++) {
    ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result[i]);
  }

  Process();

  EXPECT_EQ(1, sock_cb_count);

  for (size_t i=0; i<TCPPARALLELLOOKUPS; i++) {
    std::stringstream ss;
    EXPECT_TRUE(result[i].done_);
    ss << result[i].host_;
    EXPECT_EQ("{'www.google.com' aliases=[] addrs=[2.3.4.5]}", ss.str());
  }
}

TEST_P(MockTCPChannelTest, ReadFullFrameThenDisconnect) {
  std::vector<byte> reply = MakeMaxReadTcpAReply();

  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(DoAll(SetReplyData(&server_, reply),
                    DisconnectAfterReply(&server_)));

  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback,
                     &result);
  Process();

  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_EQ(0, result.timeouts_);

  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'www.google.com' aliases=[] addrs=[1.2.3.4]}", ss.str());
}

TEST_P(MockTCPChannelTest, MalformedResponse) {
  std::vector<byte> one = {0x00};
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReplyData(&server_, one));

  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_EBADRESP, result.status_);
}

TEST_P(MockTCPChannelTest, FormErrResponse) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A));
  rsp.set_rcode(FORMERR);
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(SetReply(&server_, &rsp));
  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_EFORMERR, result.status_);
}

TEST_P(MockTCPChannelTest, ServFailResponse) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A));
  rsp.set_rcode(SERVFAIL);
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp));
  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ESERVFAIL, result.status_);
}

TEST_P(MockTCPChannelTest, NotImplResponse) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A));
  rsp.set_rcode(NOTIMP);
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp));
  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ENOTIMP, result.status_);
}

TEST_P(MockTCPChannelTest, RefusedResponse) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A));
  rsp.set_rcode(REFUSED);
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp));
  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_EREFUSED, result.status_);
}

TEST_P(MockTCPChannelTest, YXDomainResponse) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A));
  rsp.set_rcode(YXDOMAIN);
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(SetReply(&server_, &rsp));
  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ENOTFOUND, result.status_);
}

class MockExtraOptsTest
    : public MockChannelOptsTest,
      public ::testing::WithParamInterface< std::pair<int, bool> > {
 public:
  MockExtraOptsTest()
    : MockChannelOptsTest(1, GetParam().first, GetParam().second, false,
                          FillOptions(&opts_),
                          ARES_OPT_SOCK_SNDBUF|ARES_OPT_SOCK_RCVBUF) {}
  static struct ares_options* FillOptions(struct ares_options * opts) {
    memset(opts, 0, sizeof(struct ares_options));
    // Set a few options that affect socket communications
    opts->socket_send_buffer_size = 514;
    opts->socket_receive_buffer_size = 514;
    return opts;
  }
 private:
  struct ares_options opts_;
};

TEST_P(MockExtraOptsTest, SimpleQuery) {
  ares_set_local_ip4(channel_, 0x7F000001);
  byte addr6[16] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01};
  ares_set_local_ip6(channel_, addr6);
  ares_set_local_dev(channel_, "dummy");

  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {2, 3, 4, 5}));
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp));

  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'www.google.com' aliases=[] addrs=[2.3.4.5]}", ss.str());
}

class MockFlagsChannelOptsTest
    : public MockChannelOptsTest,
      public ::testing::WithParamInterface< std::pair<int, bool> > {
 public:
  MockFlagsChannelOptsTest(int flags)
    : MockChannelOptsTest(1, GetParam().first, GetParam().second, false,
                          FillOptions(&opts_, flags), ARES_OPT_FLAGS) {}
  static struct ares_options* FillOptions(struct ares_options * opts, int flags) {
    memset(opts, 0, sizeof(struct ares_options));
    opts->flags = flags;
    return opts;
  }
 private:
  struct ares_options opts_;
};

class MockNoCheckRespChannelTest : public MockFlagsChannelOptsTest {
 public:
  MockNoCheckRespChannelTest() : MockFlagsChannelOptsTest(ARES_FLAG_NOCHECKRESP) {}
};

TEST_P(MockNoCheckRespChannelTest, ServFailResponse) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A));
  rsp.set_rcode(SERVFAIL);
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp));
  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ESERVFAIL, result.status_);
}

TEST_P(MockNoCheckRespChannelTest, NotImplResponse) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A));
  rsp.set_rcode(NOTIMP);
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp));
  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ENOTIMP, result.status_);
}

TEST_P(MockNoCheckRespChannelTest, RefusedResponse) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A));
  rsp.set_rcode(REFUSED);
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp));
  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_EREFUSED, result.status_);
}

class MockEDNSChannelTest : public MockFlagsChannelOptsTest {
 public:
  MockEDNSChannelTest() : MockFlagsChannelOptsTest(ARES_FLAG_EDNS) {}
};

TEST_P(MockEDNSChannelTest, RetryWithoutEDNS) {
  DNSPacket rspfail;
  rspfail.set_response().set_aa().set_rcode(FORMERR)
    .add_question(new DNSQuestion("www.google.com", T_A));
  DNSPacket rspok;
  rspok.set_response()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {1, 2, 3, 4}));
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(SetReply(&server_, &rspfail))
    .WillOnce(SetReply(&server_, &rspok));
  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'www.google.com' aliases=[] addrs=[1.2.3.4]}", ss.str());
}


// Issue #911
TEST_P(MockUDPChannelTest, RetryWithoutEDNSNonCompliant) {
  DNSPacket rspfail;
  rspfail.set_response().set_aa().set_rcode(FORMERR)
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_additional(new DNSOptRR(0, 0, 0, 1280, { }, { }, false));
  DNSPacket rspok;
  rspok.set_response()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {1, 2, 3, 4}));
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(SetReply(&server_, &rspfail))
    .WillOnce(SetReply(&server_, &rspok));
  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'www.google.com' aliases=[] addrs=[1.2.3.4]}", ss.str());
}

class MockOnionSearchTest
    : public MockChannelOptsTest,
      public ::testing::WithParamInterface<int> {
 public:
  MockOnionSearchTest()
    : MockChannelOptsTest(1, GetParam(), false, false, FillOptions(&opts_),
                          ARES_OPT_DOMAINS)
  {
  }

  static struct ares_options* FillOptions(struct ares_options* opts)
  {
    static char  domain[]  = "onion";
    static char* domains[] = { domain };
    memset(opts, 0, sizeof(*opts));
    opts->ndomains = 1;
    opts->domains  = domains;
    return opts;
  }

 private:
  struct ares_options opts_;
};

// A search suffix must not turn a short name into a .onion name that is sent
// to the DNS server (RFC 7686).
TEST_P(MockOnionSearchTest, SearchSuffixOnionNotSent)
{
  DNSPacket bare_nx;
  bare_nx.set_response().set_aa().set_rcode(NXDOMAIN).add_question(
    new DNSQuestion("secret", T_A));
  EXPECT_CALL(server_, OnRequest("secret", T_A))
    .Times(1)
    .WillOnce(SetReply(&server_, &bare_nx));
  EXPECT_CALL(server_, OnRequest("secret.onion", T_A)).Times(0);

  SearchResult result;
  ares_search(channel_, "secret", C_IN, T_A, SearchCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ENOTFOUND, result.status_);
}

TEST_P(MockChannelTest, SearchDomains) {
  DNSPacket nofirst;
  nofirst.set_response().set_aa().set_rcode(NXDOMAIN)
    .add_question(new DNSQuestion("www.first.com", T_A));
  ON_CALL(server_, OnRequest("www.first.com", T_A))
    .WillByDefault(SetReply(&server_, &nofirst));
  DNSPacket nosecond;
  nosecond.set_response().set_aa().set_rcode(NXDOMAIN)
    .add_question(new DNSQuestion("www.second.org", T_A));
  ON_CALL(server_, OnRequest("www.second.org", T_A))
    .WillByDefault(SetReply(&server_, &nosecond));
  DNSPacket yesthird;
  yesthird.set_response().set_aa()
    .add_question(new DNSQuestion("www.third.gov", T_A))
    .add_answer(new DNSARR("www.third.gov", 0x0200, {2, 3, 4, 5}));
  ON_CALL(server_, OnRequest("www.third.gov", T_A))
    .WillByDefault(SetReply(&server_, &yesthird));

  HostResult result;
  ares_gethostbyname(channel_, "www", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'www.third.gov' aliases=[] addrs=[2.3.4.5]}", ss.str());
}

#ifdef HAVE_CONTAINER
// Issue #852
class ContainedMockChannelSysConfig
    : public MockChannelOptsTest,
      public ::testing::WithParamInterface<std::pair<int, bool>> {
 public:
  ContainedMockChannelSysConfig()
    : MockChannelOptsTest(1, GetParam().first, GetParam().second, true, nullptr, 0) {}
};

static NameContentList files_no_ndots = {
  {"/etc/resolv.conf", "nameserver 1.2.3.4\n" // Will be replaced
                       "search example.com example.org\n"
                       "options edns0 trust-ad\n"}, // ndots:1 is default
  {"/etc/hosts", "3.4.5.6 ahostname.com\n"},
  {"/etc/nsswitch.conf", "hosts: files dns\n"}};
CONTAINED_TEST_P(ContainedMockChannelSysConfig, SysConfigNdotsDefault,
                 "myhostname", "mydomainname.org", files_no_ndots) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.example.com", T_A))
    .add_answer(new DNSARR("www.example.com", 0x0200, {2, 3, 4, 5}));
  EXPECT_CALL(server_, OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(&server_, &rsp));

  HostResult result;
  ares_gethostbyname(channel_, "www", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'www.example.com' aliases=[] addrs=[2.3.4.5]}", ss.str());
  return HasFailure();
}


static NameContentList files_ndots0 = {
  {"/etc/resolv.conf", "nameserver 1.2.3.4\n" // Will be replaced
                       "search example.com example.org\n"
                       "options edns0 trust-ad ndots:0\n"}, // ndots:1 is default
  {"/etc/hosts", "3.4.5.6 ahostname.com\n"},
  {"/etc/nsswitch.conf", "hosts: files dns\n"}};
CONTAINED_TEST_P(ContainedMockChannelSysConfig, SysConfigNdots0,
                 "myhostname", "mydomainname.org", files_ndots0) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www", T_A))
    .add_answer(new DNSARR("www", 0x0200, {1, 2, 3, 4}));
  EXPECT_CALL(server_, OnRequest("www", T_A))
    .WillOnce(SetReply(&server_, &rsp));

  HostResult result;
  ares_gethostbyname(channel_, "www", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'www' aliases=[] addrs=[1.2.3.4]}", ss.str());
  return HasFailure();
}
#endif

// Asks for a name like an application would, and returns if the AD bit is set
// in the answer.  The second answer comes from the cache if it is enabled.
static bool AnswerHasAD(ares_channel_t *channel, const char *name,
                        const std::function<void()> &process)
{
  QueryResult result;
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel, name, ARES_CLASS_IN, ARES_REC_TYPE_A,
                              QueryCallback, &result, NULL));
  process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  bool has_ad =
    (ares_dns_record_get_flags(result.dnsrec_.dnsrec_) & ARES_FLAG_AD) != 0;

  // The message that ares_query() passes on
  SearchResult raw;
  ares_query(channel, name, C_IN, T_A, SearchCallback, &raw);
  process();
  EXPECT_TRUE(raw.done_);
  EXPECT_EQ(ARES_SUCCESS, raw.status_);
  EXPECT_LT((size_t)12, raw.data_.size());
  if (raw.data_.size() > 12) {
    EXPECT_EQ(has_ad, (raw.data_[3] & 0x20) != 0);
  }
  return has_ad;
}

// Two servers that set the AD bit, with ARES_FLAG_CLEAR_UNTRUSTED_AD and the
// query cache
class MockUntrustedADTest : public MockChannelOptsTest,
                            public ::testing::WithParamInterface<int> {
public:
  MockUntrustedADTest()
    : MockChannelOptsTest(2, GetParam(), false, false, FillOptions(&opts_),
                          ARES_OPT_FLAGS | ARES_OPT_NOROTATE |
                            ARES_OPT_QUERY_CACHE)
  {
  }

  static struct ares_options *FillOptions(struct ares_options *opts)
  {
    memset(opts, 0, sizeof(*opts));
    opts->flags          = ARES_FLAG_EDNS | ARES_FLAG_CLEAR_UNTRUSTED_AD;
    opts->qcache_max_ttl = 3600;
    return opts;
  }

  std::string Server(size_t i, bool trusted)
  {
    std::stringstream ss;
    ss << "dns://" << (GetParam() == AF_INET ? "127.0.0.1" : "[::1]") << ":"
       << servers_[i]->udpport() << "?tcpport=" << servers_[i]->tcpport()
       << (trusted ? "&trust-ad=1" : "");
    return ss.str();
  }

  bool HasADWith(const std::string &csv, const char *name)
  {
    EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel_, csv.c_str()));
    return AnswerHasAD(channel_, name, [this]() { Process(); });
  }

private:
  struct ares_options opts_;
};

TEST_P(MockUntrustedADTest, ClearPerServer)
{
  DNSPacket ok;
  ok.set_response()
    .set_ad()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, { 2, 3, 4, 5 }));
  DNSPacket ok2;
  ok2.set_response()
    .set_ad()
    .add_question(new DNSQuestion("www.example.com", T_A))
    .add_answer(new DNSARR("www.example.com", 100, { 2, 3, 4, 5 }));
  DNSPacket servfail;
  servfail.set_response().set_rcode(SERVFAIL).add_question(
    new DNSQuestion("www.example.com", T_A));

  ON_CALL(*servers_[0], OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(servers_[0].get(), &ok));
  ON_CALL(*servers_[1], OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(servers_[1].get(), &ok));
  ON_CALL(*servers_[0], OnRequest("www.example.com", T_A))
    .WillByDefault(SetReply(servers_[0].get(), &servfail));
  ON_CALL(*servers_[1], OnRequest("www.example.com", T_A))
    .WillByDefault(SetReply(servers_[1].get(), &ok2));

  // The first server answers, only the mark of this one counts.  The same
  // servers stay in the list, so an answer that was cached before the mark
  // changed must not be used any more.
  EXPECT_FALSE(
    HasADWith(Server(0, false) + "," + Server(1, true), "www.google.com"));
  EXPECT_TRUE(
    HasADWith(Server(0, true) + "," + Server(1, false), "www.google.com"));
  EXPECT_FALSE(
    HasADWith(Server(0, false) + "," + Server(1, true), "www.google.com"));

  // The second one answers after the first one failed
  EXPECT_TRUE(
    HasADWith(Server(0, false) + "," + Server(1, true), "www.example.com"));
  EXPECT_FALSE(
    HasADWith(Server(0, true) + "," + Server(1, false), "www.example.com"));

  // A server without a URI can't be marked
  struct ares_addr_port_node node;
  memset(&node, 0, sizeof(node));
  node.family   = GetParam();
  node.udp_port = servers_[0]->udpport();
  node.tcp_port = servers_[0]->tcpport();
  if (node.family == AF_INET) {
    node.addr.addr4.s_addr = htonl(INADDR_LOOPBACK);
  } else {
    node.addr.addr6._S6_un._S6_u8[15] = 1;
  }
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_ports(channel_, &node));
  EXPECT_FALSE(
    AnswerHasAD(channel_, "www.google.com", [this]() { Process(); }));
}

INSTANTIATE_TEST_SUITE_P(AddressFamilies, MockUntrustedADTest,
                         ::testing::ValuesIn(ares::test::families),
                         PrintFamily);

#ifndef WIN32
// Clients that use the mock server through the system configuration
class MockTrustADTest : public MockUDPChannelTest {
public:
  MockTrustADTest()
    : nameserver_(std::string(GetParam() == AF_INET ? "127.0.0.1" : "[::1]") +
                  ":" + std::to_string(server_.udpport())),
      trusted_("dns://" + nameserver_ + "?trust-ad=1")
  {
  }

  // csv is for servers that the application sets
  bool HasADWith(const std::string &config, int flags,
                 const std::string &csv = "")
  {
    TempFile            resolvconf(config);
    struct ares_options opts;
    ares_channel_t     *channel = nullptr;

    memset(&opts, 0, sizeof(opts));
    opts.resolvconf_path = (char *)resolvconf.filename();
    opts.flags           = ARES_FLAG_EDNS | flags;
    EXPECT_EQ(
      ARES_SUCCESS,
      ares_init_options(&channel, &opts, ARES_OPT_RESOLVCONF | ARES_OPT_FLAGS));
    if (!csv.empty()) {
      EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel, csv.c_str()));
    }

    from_resolvconf_ =
      GetNameServers(channel).find(nameserver_) != std::string::npos;
    bool has_ad =
      from_resolvconf_ && AnswerHasAD(channel, "www.google.com",
                                      [&]() { ProcessAltChannel(channel); });
    ares_destroy(channel);
    return has_ad;
  }

  const std::string nameserver_;
  const std::string trusted_;
  bool              from_resolvconf_ = false;
};

// With ARES_FLAG_CLEAR_UNTRUSTED_AD, the AD bit is only passed on from servers
// that the administrator or the application has marked
TEST_P(MockTrustADTest, ClearUntrusted)
{
  const int         clear  = ARES_FLAG_CLEAR_UNTRUSTED_AD;
  const std::string config = "nameserver " + nameserver_ + "\n";
  EnvValue          noenv("RES_OPTIONS", "");
  DNSPacket         rsp;
  rsp.set_response()
    .set_rd()
    .set_ra()
    .set_ad()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, { 2, 3, 4, 5 }));
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp));

  bool has_ad = HasADWith(config, 0);
  if (!from_resolvconf_) {
    GTEST_SKIP() << "resolv.conf is not used on this platform";
  }
  EXPECT_TRUE(has_ad);

  EXPECT_FALSE(HasADWith(config, clear));
  EXPECT_FALSE(HasADWith(config + "options edns0 rotate\n", clear));
  EXPECT_TRUE(HasADWith(config + "options edns0 trust-ad\n", clear));
  EXPECT_TRUE(HasADWith("options trust-ad\n" + config, clear));
  EXPECT_TRUE(HasADWith("nameserver " + trusted_ + "\n", clear));

  // The option is not for servers that the application sets
  EXPECT_FALSE(HasADWith("options trust-ad\n", clear, nameserver_));
  EXPECT_TRUE(HasADWith("", clear, trusted_));

  EnvValue v1("RES_OPTIONS", "trust-ad");
  EXPECT_TRUE(HasADWith(config, clear));
  EXPECT_FALSE(HasADWith(config, clear | ARES_FLAG_NOENV));
}

INSTANTIATE_TEST_SUITE_P(AddressFamilies, MockTrustADTest,
                         ::testing::ValuesIn(ares::test::families),
                         PrintFamily);
#endif

// Issue #858
TEST_P(CacheQueriesTest, BlankName) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion(".", T_SOA))
    .add_answer(new DNSSoaRR(".", 600, "a.root-servers.net", "nstld.verisign-grs.com", 123456, 3600, 3600, 3600, 3600));
  EXPECT_CALL(server_, OnRequest("", T_SOA))
    .WillOnce(SetReply(&server_, &rsp));

  QueryResult result;
  ares_query_dnsrec(channel_, ".", ARES_CLASS_IN, ARES_REC_TYPE_SOA, QueryCallback, &result, NULL);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(0, result.timeouts_);

  QueryResult cacheresult;
  ares_query_dnsrec(channel_, ".", ARES_CLASS_IN, ARES_REC_TYPE_SOA, QueryCallback, &cacheresult, NULL);
  Process();
  EXPECT_TRUE(cacheresult.done_);
  EXPECT_EQ(0, cacheresult.timeouts_);
}

/* Positive SOA records in the answer or additional section must expire at
 * their own TTL, including zero. */
TEST_P(CacheQueriesTest, PositiveSOAExpiresAtRecordTTL)
{
  for (bool additional : { false, true }) {
    for (int ttl : { 0, 1 }) {
      const std::string name =
        std::string(additional ? "additional" : "answer") +
        std::to_string(ttl) + ".example.com";
      SCOPED_TRACE(name);
      DNSPacket first;
      first.set_response()
        .set_aa()
        .add_question(new DNSQuestion(name, T_SOA))
        .add_answer(new DNSSoaRR(name, additional ? 100 : ttl, "ns.example.com",
                                 "admin.example.com", 1, 3600, 600, 86400,
                                 100));
      if (additional) {
        first.add_additional(new DNSSoaRR("other.example.com", ttl,
                                          "ns.example.com", "admin.example.com",
                                          1, 3600, 600, 86400, 100));
      }
      DNSPacket second;
      second.set_response()
        .set_aa()
        .add_question(new DNSQuestion(name, T_SOA))
        .add_answer(new DNSSoaRR(name, 100, "ns.example.com",
                                 "admin.example.com", 2, 3600, 600, 86400,
                                 100));
      EXPECT_CALL(server_, OnRequest(name, T_SOA))
        .WillOnce(SetReply(&server_, &first))
        .WillOnce(SetReply(&server_, &second));

      for (unsigned int i = 0; i < 2; i++) {
        QueryResult result;
        ares_query_dnsrec(channel_, name.c_str(), ARES_CLASS_IN,
                          ARES_REC_TYPE_SOA, QueryCallback, &result, NULL);
        Process();
        ASSERT_TRUE(result.done_);
        EXPECT_EQ(ARES_SUCCESS, result.status_);
        EXPECT_EQ(0U, result.timeouts_);
        ASSERT_NE(nullptr, result.dnsrec_.dnsrec_);
        const ares_dns_rr_t *rr = ares_dns_record_rr_get_const(
          result.dnsrec_.dnsrec_, ARES_SECTION_ANSWER, 0);
        ASSERT_NE(nullptr, rr);
        EXPECT_EQ(ARES_REC_TYPE_SOA, ares_dns_rr_get_type(rr));
        EXPECT_EQ(i + 1, ares_dns_rr_get_u32(rr, ARES_RR_SOA_SERIAL));
        if (i == 0 && ttl != 0) {
          ares_sleep_time(2000);
        }
      }
    }
  }
}

/* RFC 2308 Section 4 limits MINIMUM to negative caching. An authority SOA
 * also must not shorten the lifetime of a positive answer. */
TEST_P(CacheQueriesTest, PositiveSOACacheIgnoresMinimumAndAuthoritySOA)
{
  DNSPacket positive;
  positive.set_response()
    .set_aa()
    .add_question(new DNSQuestion("positive.example.com", T_SOA))
    .add_answer(new DNSSoaRR("positive.example.com", 100, "ns.example.com",
                             "admin.example.com", 1, 3600, 600, 86400, 0))
    .add_auth(new DNSSoaRR("example.com", 0, "ns.example.com",
                           "admin.example.com", 1, 3600, 600, 86400, 0));
  EXPECT_CALL(server_, OnRequest("positive.example.com", T_SOA))
    .WillOnce(SetReply(&server_, &positive));

  for (size_t i = 0; i < 2; i++) {
    QueryResult result;
    ares_query_dnsrec(channel_, "positive.example.com", ARES_CLASS_IN,
                      ARES_REC_TYPE_SOA, QueryCallback, &result, NULL);
    Process();
    ASSERT_TRUE(result.done_);
    EXPECT_EQ(ARES_SUCCESS, result.status_);
    ASSERT_NE(nullptr, result.dnsrec_.dnsrec_);
    const ares_dns_rr_t *rr = ares_dns_record_rr_get_const(
      result.dnsrec_.dnsrec_, ARES_SECTION_ANSWER, 0);
    ASSERT_NE(nullptr, rr);
    EXPECT_EQ(ARES_REC_TYPE_SOA, ares_dns_rr_get_type(rr));
    EXPECT_EQ(1U, ares_dns_rr_get_u32(rr, ARES_RR_SOA_SERIAL));
  }
}

TEST_P(CacheQueriesTest, SearchDomainsCache) {
  DNSPacket nofirst;
  nofirst.set_response().set_aa().set_rcode(NXDOMAIN)
    .add_question(new DNSQuestion("www.first.com", T_A))
    .add_auth(new DNSSoaRR("first.com", 600, "ns1.first.com", "admin.first.com", 123456, 3600, 3600, 3600, 3600));
  EXPECT_CALL(server_, OnRequest("www.first.com", T_A))
    .WillOnce(SetReply(&server_, &nofirst));
  DNSPacket nosecond;
  nosecond.set_response().set_aa().set_rcode(NXDOMAIN)
    .add_question(new DNSQuestion("www.second.org", T_A))
    .add_auth(new DNSSoaRR("second.org", 600, "ns1.second.org", "admin.second.org", 123456, 3600, 3600, 3600, 3600));
  EXPECT_CALL(server_, OnRequest("www.second.org", T_A))
    .WillOnce(SetReply(&server_, &nosecond));
  DNSPacket yesthird;
  yesthird.set_response().set_aa()
    .add_question(new DNSQuestion("www.third.gov", T_A))
    .add_answer(new DNSARR("www.third.gov", 0x0200, {2, 3, 4, 5}));
  EXPECT_CALL(server_, OnRequest("www.third.gov", T_A))
    .WillOnce(SetReply(&server_, &yesthird));

  // First pass through should send the queries.  The EXPECT_CALL .WillOnce
  // will make sure this only happens once (vs ON_CALL .WillByDefault)
  HostResult result;
  ares_gethostbyname(channel_, "www", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'www.third.gov' aliases=[] addrs=[2.3.4.5]}", ss.str());

  // This pass should be fully served by cache and yield the same result
  HostResult cacheresult;
  ares_gethostbyname(channel_, "www", AF_INET, HostCallback, &cacheresult);
  Process();
  EXPECT_TRUE(cacheresult.done_);
  std::stringstream sscache;
  sscache << cacheresult.host_;
  EXPECT_EQ("{'www.third.gov' aliases=[] addrs=[2.3.4.5]}", sscache.str());
}

// Relies on retries so is UDP-only
TEST_P(MockUDPChannelTest, SearchDomainsWithResentReply) {
  DNSPacket nofirst;
  nofirst.set_response().set_aa().set_rcode(NXDOMAIN)
    .add_question(new DNSQuestion("www.first.com", T_A));
  EXPECT_CALL(server_, OnRequest("www.first.com", T_A))
    .WillOnce(SetReply(&server_, &nofirst));
  DNSPacket nosecond;
  nosecond.set_response().set_aa().set_rcode(NXDOMAIN)
    .add_question(new DNSQuestion("www.second.org", T_A));
  EXPECT_CALL(server_, OnRequest("www.second.org", T_A))
    .WillOnce(SetReply(&server_, &nosecond));
  DNSPacket yesthird;
  yesthird.set_response().set_aa()
    .add_question(new DNSQuestion("www.third.gov", T_A))
    .add_answer(new DNSARR("www.third.gov", 0x0200, {2, 3, 4, 5}));
  // Before sending the real answer, resend an earlier reply
  EXPECT_CALL(server_, OnRequest("www.third.gov", T_A))
    .WillOnce(DoAll(SetReply(&server_, &nofirst),
                    SetReplyQID(&server_, 123)))
    .WillOnce(DoAll(SetReply(&server_, &yesthird),
                    SetReplyQID(&server_, -1)));

  HostResult result;
  ares_gethostbyname(channel_, "www", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'www.third.gov' aliases=[] addrs=[2.3.4.5]}", ss.str());
}

TEST_P(MockChannelTest, SearchDomainsBare) {
  DNSPacket nofirst;
  nofirst.set_response().set_aa().set_rcode(NXDOMAIN)
    .add_question(new DNSQuestion("www.first.com", T_A));
  ON_CALL(server_, OnRequest("www.first.com", T_A))
    .WillByDefault(SetReply(&server_, &nofirst));
  DNSPacket nosecond;
  nosecond.set_response().set_aa().set_rcode(NXDOMAIN)
    .add_question(new DNSQuestion("www.second.org", T_A));
  ON_CALL(server_, OnRequest("www.second.org", T_A))
    .WillByDefault(SetReply(&server_, &nosecond));
  DNSPacket nothird;
  nothird.set_response().set_aa().set_rcode(NXDOMAIN)
    .add_question(new DNSQuestion("www.third.gov", T_A));
  ON_CALL(server_, OnRequest("www.third.gov", T_A))
    .WillByDefault(SetReply(&server_, &nothird));
  DNSPacket yesbare;
  yesbare.set_response().set_aa()
    .add_question(new DNSQuestion("www", T_A))
    .add_answer(new DNSARR("www", 0x0200, {2, 3, 4, 5}));
  ON_CALL(server_, OnRequest("www", T_A))
    .WillByDefault(SetReply(&server_, &yesbare));

  HostResult result;
  ares_gethostbyname(channel_, "www", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(0, result.timeouts_);

  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'www' aliases=[] addrs=[2.3.4.5]}", ss.str());
}

TEST_P(MockChannelTest, SearchNoDataThenSuccess) {
  // First two search domains recognize the name but have no A records.
  DNSPacket nofirst;
  nofirst.set_response().set_aa()
    .add_question(new DNSQuestion("www.first.com", T_A));
  ON_CALL(server_, OnRequest("www.first.com", T_A))
    .WillByDefault(SetReply(&server_, &nofirst));
  DNSPacket nosecond;
  nosecond.set_response().set_aa()
    .add_question(new DNSQuestion("www.second.org", T_A));
  ON_CALL(server_, OnRequest("www.second.org", T_A))
    .WillByDefault(SetReply(&server_, &nosecond));
  DNSPacket yesthird;
  yesthird.set_response().set_aa()
    .add_question(new DNSQuestion("www.third.gov", T_A))
    .add_answer(new DNSARR("www.third.gov", 0x0200, {2, 3, 4, 5}));
  ON_CALL(server_, OnRequest("www.third.gov", T_A))
    .WillByDefault(SetReply(&server_, &yesthird));

  HostResult result;
  ares_gethostbyname(channel_, "www", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'www.third.gov' aliases=[] addrs=[2.3.4.5]}", ss.str());
}

TEST_P(MockChannelTest, SearchNoDataThenNoDataBare) {
  // First two search domains recognize the name but have no A records.
  DNSPacket nofirst;
  nofirst.set_response().set_aa()
    .add_question(new DNSQuestion("www.first.com", T_A));
  ON_CALL(server_, OnRequest("www.first.com", T_A))
    .WillByDefault(SetReply(&server_, &nofirst));
  DNSPacket nosecond;
  nosecond.set_response().set_aa()
    .add_question(new DNSQuestion("www.second.org", T_A));
  ON_CALL(server_, OnRequest("www.second.org", T_A))
    .WillByDefault(SetReply(&server_, &nosecond));
  DNSPacket nothird;
  nothird.set_response().set_aa()
    .add_question(new DNSQuestion("www.third.gov", T_A));
  ON_CALL(server_, OnRequest("www.third.gov", T_A))
    .WillByDefault(SetReply(&server_, &nothird));
  DNSPacket nobare;
  nobare.set_response().set_aa()
    .add_question(new DNSQuestion("www", T_A));
  ON_CALL(server_, OnRequest("www", T_A))
    .WillByDefault(SetReply(&server_, &nobare));

  HostResult result;
  ares_gethostbyname(channel_, "www", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ENODATA, result.status_);
}

TEST_P(MockChannelTest, SearchNoDataThenFail) {
  // First two search domains recognize the name but have no A records.
  DNSPacket nofirst;
  nofirst.set_response().set_aa()
    .add_question(new DNSQuestion("www.first.com", T_A));
  ON_CALL(server_, OnRequest("www.first.com", T_A))
    .WillByDefault(SetReply(&server_, &nofirst));
  DNSPacket nosecond;
  nosecond.set_response().set_aa()
    .add_question(new DNSQuestion("www.second.org", T_A));
  ON_CALL(server_, OnRequest("www.second.org", T_A))
    .WillByDefault(SetReply(&server_, &nosecond));
  DNSPacket nothird;
  nothird.set_response().set_aa()
    .add_question(new DNSQuestion("www.third.gov", T_A));
  ON_CALL(server_, OnRequest("www.third.gov", T_A))
    .WillByDefault(SetReply(&server_, &nothird));
  DNSPacket nobare;
  nobare.set_response().set_aa().set_rcode(NXDOMAIN)
    .add_question(new DNSQuestion("www", T_A));
  ON_CALL(server_, OnRequest("www", T_A))
    .WillByDefault(SetReply(&server_, &nobare));

  HostResult result;
  ares_gethostbyname(channel_, "www", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ENODATA, result.status_);
}

// Issue #852, systemd-resolved answers a single label name with SERVFAIL or
// REFUSED.  With the default of ndots:1 that name is tried last, so it must not
// hide the ARES_ENODATA from a search domain that has the name.
TEST_P(MockChannelTest, SearchNoDataThenSystemdFailBare)
{
  DNSPacket nofirst;
  nofirst.set_response().set_aa().add_question(
    new DNSQuestion("www.first.com", T_AAAA));
  ON_CALL(server_, OnRequest("www.first.com", T_AAAA))
    .WillByDefault(SetReply(&server_, &nofirst));
  DNSPacket nosecond;
  nosecond.set_response().set_aa().set_rcode(NXDOMAIN).add_question(
    new DNSQuestion("www.second.org", T_AAAA));
  ON_CALL(server_, OnRequest("www.second.org", T_AAAA))
    .WillByDefault(SetReply(&server_, &nosecond));
  DNSPacket nothird;
  nothird.set_response().set_aa().set_rcode(NXDOMAIN).add_question(
    new DNSQuestion("www.third.gov", T_AAAA));
  ON_CALL(server_, OnRequest("www.third.gov", T_AAAA))
    .WillByDefault(SetReply(&server_, &nothird));

  const int rcodes[] = { SERVFAIL, REFUSED };
  for (size_t i = 0; i < sizeof(rcodes) / sizeof(*rcodes); i++) {
    DNSPacket nobare;
    nobare.set_response().set_rcode(rcodes[i]).add_question(
      new DNSQuestion("www", T_AAAA));
    ON_CALL(server_, OnRequest("www", T_AAAA))
      .WillByDefault(SetReply(&server_, &nobare));

    SearchResult result;
    ares_search(channel_, "www", C_IN, T_AAAA, SearchCallback, &result);
    Process();
    EXPECT_TRUE(result.done_);
    EXPECT_EQ(ARES_ENODATA, result.status_);

    // ares_getaddrinfo() reports the same for the same replies
    AddrInfoResult             ai_result;
    struct ares_addrinfo_hints hints = { 0, AF_INET6, 0, 0 };
    ares_getaddrinfo(channel_, "www", NULL, &hints, AddrInfoCallback,
                     &ai_result);
    Process();
    EXPECT_TRUE(ai_result.done_);
    EXPECT_EQ(ARES_ENODATA, ai_result.status_);
  }
}

TEST_P(MockChannelTest, SearchAllocFailure) {
  SearchResult result;
  SetAllocFail(1);
  ares_search(channel_, "fully.qualified.", C_IN, T_A, SearchCallback, &result);
  /* Already done */
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ENOMEM, result.status_);
}

TEST_P(MockChannelTest, SearchHighNdots) {
  DNSPacket nobare;
  nobare.set_response().set_aa().set_rcode(NXDOMAIN)
    .add_question(new DNSQuestion("a.b.c.w.w.w", T_A));
  ON_CALL(server_, OnRequest("a.b.c.w.w.w", T_A))
    .WillByDefault(SetReply(&server_, &nobare));
  DNSPacket yesfirst;
  yesfirst.set_response().set_aa()
    .add_question(new DNSQuestion("a.b.c.w.w.w.first.com", T_A))
    .add_answer(new DNSARR("a.b.c.w.w.w.first.com", 0x0200, {2, 3, 4, 5}));
  ON_CALL(server_, OnRequest("a.b.c.w.w.w.first.com", T_A))
    .WillByDefault(SetReply(&server_, &yesfirst));

  SearchResult result;
  ares_search(channel_, "a.b.c.w.w.w", C_IN, T_A, SearchCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  std::stringstream ss;
  ss << PacketToString(result.data_);
  EXPECT_EQ("RSP QRY AA NOERROR Q:{'a.b.c.w.w.w.first.com' IN A} "
            "A:{'a.b.c.w.w.w.first.com' IN A TTL=512 2.3.4.5}",
            ss.str());
}

// Test that performing an EDNS search with an OPT RR options value works. The
// options value should be included on the requests to the mock server.
// We are going to do this only via TCP since this won't include the dynamically
// generated DNS cookie that would otherwise mess with this result.
TEST_P(MockTCPChannelTest, SearchOptVal) {
  /* Define the OPT RR options code and value to use. */
  unsigned short opt_opt = 3;
  unsigned char opt_val[] = { 'c', '-', 'a', 'r', 'e', 's' };

  /* Set up the expected request and reply on the mock server for the first,
   * second and third domains. The expected requests contain the OPT RR options
   * value defined above.
   */
  std::string nofirst_req = "REQ QRY RD  Q:{'example.first.com' IN A} "
    "ADD:{'' MAXUDP=1232 OPT RCODE2=0 "
    "0003"  // opt_opt
    "0006"  // length of opt_val
    "632d61726573"  // opt_val in hex
    "}";
  DNSPacket nofirst_rep;
  nofirst_rep.set_response().set_aa().set_rcode(NXDOMAIN)
    .add_question(new DNSQuestion("example.first.com", T_A));
  ON_CALL(server_, OnRequest("example.first.com", T_A))
    .WillByDefault(SetReplyExpRequest(&server_, &nofirst_rep, nofirst_req));

  std::string nosecond_req = "REQ QRY RD  Q:{'example.second.org' IN A} "
    "ADD:{'' MAXUDP=1232 OPT RCODE2=0 "
    "0003"  // opt_opt
    "0006"  // length of opt_val
    "632d61726573"  // opt_val in hex
    "}";
  DNSPacket nosecond_rep;
  nosecond_rep.set_response().set_aa().set_rcode(NXDOMAIN)
    .add_question(new DNSQuestion("example.second.org", T_A));
  ON_CALL(server_, OnRequest("example.second.org", T_A))
    .WillByDefault(SetReplyExpRequest(&server_, &nosecond_rep, nosecond_req));

  std::string nothird_req = "REQ QRY RD  Q:{'example.third.gov' IN A} "
    "ADD:{'' MAXUDP=1232 OPT RCODE2=0 "
    "0003"  // opt_opt
    "0006"  // length of opt_val
    "632d61726573"  // opt_val in hex
    "}";
  DNSPacket nothird_rep;
  nothird_rep.set_response().set_aa().set_rcode(NXDOMAIN)
    .add_question(new DNSQuestion("example.third.gov", T_A));
  ON_CALL(server_, OnRequest("example.third.gov", T_A))
    .WillByDefault(SetReplyExpRequest(&server_, &nothird_rep, nothird_req));

  /* Set up the expected request and reply on the mock server for the bare
   * domain. The expected request contains the OPT RR options value defined
   * above.
   */
  std::string yesbare_req = "REQ QRY RD  Q:{'example' IN A} "
    "ADD:{'' MAXUDP=1232 OPT RCODE2=0 "
    "0003"  // opt_opt
    "0006"  // length of opt_val
    "632d61726573"  // opt_val in hex
    "}";
  DNSPacket yesbare_rep;
  yesbare_rep.set_response().set_aa()
    .add_question(new DNSQuestion("example", T_A))
    .add_answer(new DNSARR("example", 0x0200, {2, 3, 4, 5}));
  ON_CALL(server_, OnRequest("example", T_A))
    .WillByDefault(SetReplyExpRequest(&server_, &yesbare_rep, yesbare_req));

  /* Construct the DNS record to search. */
  ares_dns_record_t *dnsrec = NULL;
  ares_dns_rr_t *rr = NULL;
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_create(&dnsrec, 0, ARES_FLAG_RD, ARES_OPCODE_QUERY,
      ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_query_add(dnsrec, "example", (ares_dns_rec_type_t)T_A,
      (ares_dns_class_t)C_IN));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL, "",
      ARES_REC_TYPE_OPT, ARES_CLASS_IN, 0));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_u16(rr, ARES_RR_OPT_UDP_SIZE, 1232));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_u8(rr, ARES_RR_OPT_VERSION, 0));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_u16(rr, ARES_RR_OPT_FLAGS, 0));
  EXPECT_EQ(ARES_SUCCESS,
    ares_dns_rr_set_opt(rr, ARES_RR_OPT_OPTIONS, opt_opt, opt_val,
      sizeof(opt_val)));

  /* Perform the search. Check that it succeeds with the expected response. */
  SearchResult result;
  ares_search_dnsrec(channel_, dnsrec, SearchCallbackDnsRec, &result);
  ares_dns_record_destroy(dnsrec);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  std::stringstream ss;
  ss << PacketToString(result.data_);
  EXPECT_EQ("RSP QRY AA NOERROR Q:{'example' IN A} "
            "A:{'example' IN A TTL=512 2.3.4.5}",
            ss.str());
}

// Outgoing queries are serialized with ares_dns_write_buf_tcp(), which puts a
// 2 byte length prefix (and possibly earlier queued queries) in the buffer
// ahead of the message.  Name compression offsets count from the start of the
// DNS message (RFC 1035 4.1.4), so a query with an additional record owned by
// the question name must reach the server with that owner intact.  Digits
// carry no case, keeping the request string immune to DNS 0x20.
TEST_P(MockTCPChannelTest, AdditionalOwnerPointerNotSkewedByTcpFraming)
{
  std::string exp_req = "REQ QRY RD  Q:{'1.2.3.4.5.6' IN A} "
                        "ADD:{'1.2.3.4.5.6' IN A TTL=0 2.3.4.5}";
  DNSPacket   reply;
  reply.set_response()
    .set_aa()
    .add_question(new DNSQuestion("1.2.3.4.5.6", T_A))
    .add_answer(new DNSARR("1.2.3.4.5.6", 100, { 9, 9, 9, 9 }));
  ON_CALL(server_, OnRequest("1.2.3.4.5.6", T_A))
    .WillByDefault(SetReplyExpRequest(&server_, &reply, exp_req));

  struct in_addr     addr;
  ares_dns_record_t *dnsrec = nullptr;
  ares_dns_rr_t     *rr     = nullptr;
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&dnsrec, 0, ARES_FLAG_RD, ARES_OPCODE_QUERY,
                                   ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(dnsrec, "1.2.3.4.5.6", ARES_REC_TYPE_A,
                                      ARES_CLASS_IN));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_record_rr_add(
                            &rr, dnsrec, ARES_SECTION_ADDITIONAL, "1.2.3.4.5.6",
                            ARES_REC_TYPE_A, ARES_CLASS_IN, 0));
  EXPECT_EQ(1, ares_inet_pton(AF_INET, "2.3.4.5", &addr));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_addr(rr, ARES_RR_A_ADDR, &addr));

  QueryResult result;
  EXPECT_EQ(ARES_SUCCESS, ares_send_dnsrec(channel_, dnsrec, QueryCallback,
                                           &result, nullptr));
  ares_dns_record_destroy(dnsrec);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
}

TEST_P(MockChannelTest, V4WorksV6Timeout) {
  std::vector<byte> nothing;
  DNSPacket reply;
  reply.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}));

  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &reply));

  ON_CALL(server_, OnRequest("www.google.com", T_AAAA))
    .WillByDefault(SetReplyData(&server_, nothing));

  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_UNSPEC, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(1, result.timeouts_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'www.google.com' aliases=[] addrs=[1.2.3.4]}", ss.str());
}

// Test case for Issue #662
TEST_P(MockChannelTest, PartialQueryCancel) {
  std::vector<byte> nothing;
  DNSPacket reply;
  reply.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}));

  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &reply));

  ON_CALL(server_, OnRequest("www.google.com", T_AAAA))
    .WillByDefault(SetReplyData(&server_, nothing));

  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_UNSPEC, HostCallback, &result);
  // After 100ms, issues ares_cancel(), this should be enough time for the A
  // record reply, but before the timeout on the AAAA record.
  Process(100);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ECANCELLED, result.status_);
}

TEST_P(MockChannelTest, UnspecifiedFamilyV6) {
  DNSPacket rsp6;
  rsp6.set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_AAAA))
    .add_answer(new DNSAaaaRR("example.com", 100,
                              {0x21, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                               0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x03}));
  ON_CALL(server_, OnRequest("example.com", T_AAAA))
    .WillByDefault(SetReply(&server_, &rsp6));

  DNSPacket rsp4;
  rsp4.set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_A));
  ON_CALL(server_, OnRequest("example.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp4));

  HostResult result;
  ares_gethostbyname(channel_, "example.com.", AF_UNSPEC, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  // Default to IPv6 when both are available.
  EXPECT_EQ("{'example.com' aliases=[] addrs=[2121:0000:0000:0000:0000:0000:0000:0303]}", ss.str());
}

TEST_P(MockChannelTest, UnspecifiedFamilyV4) {
  DNSPacket rsp6;
  rsp6.set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_AAAA));
  ON_CALL(server_, OnRequest("example.com", T_AAAA))
    .WillByDefault(SetReply(&server_, &rsp6));
  DNSPacket rsp4;
  rsp4.set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_A))
    .add_answer(new DNSARR("example.com", 100, {2, 3, 4, 5}));
  ON_CALL(server_, OnRequest("example.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp4));

  HostResult result;
  ares_gethostbyname(channel_, "example.com.", AF_UNSPEC, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'example.com' aliases=[] addrs=[2.3.4.5]}", ss.str());
}

TEST_P(MockChannelTest, UnspecifiedFamilyNoData) {
  DNSPacket rsp6;
  rsp6.set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_AAAA))
    .add_answer(new DNSCnameRR("example.com", 100, "elsewhere.com"));
  ON_CALL(server_, OnRequest("example.com", T_AAAA))
    .WillByDefault(SetReply(&server_, &rsp6));
  DNSPacket rsp4;
  rsp4.set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_A));
  ON_CALL(server_, OnRequest("example.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp4));

  HostResult result;
  ares_gethostbyname(channel_, "example.com.", AF_UNSPEC, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'' aliases=[] addrs=[]}", ss.str());
}

TEST_P(MockChannelTest, UnspecifiedFamilyCname6A4) {
  DNSPacket rsp6;
  rsp6.set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_AAAA))
    .add_answer(new DNSCnameRR("example.com", 100, "elsewhere.com"));
  ON_CALL(server_, OnRequest("example.com", T_AAAA))
    .WillByDefault(SetReply(&server_, &rsp6));
  DNSPacket rsp4;
  rsp4.set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_A))
    .add_answer(new DNSARR("example.com", 100, {1, 2, 3, 4}));
  ON_CALL(server_, OnRequest("example.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp4));

  HostResult result;
  ares_gethostbyname(channel_, "example.com.", AF_UNSPEC, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'example.com' aliases=[] addrs=[1.2.3.4]}", ss.str());
}

TEST_P(MockChannelTest, ExplicitIP) {
  HostResult result;
  ares_gethostbyname(channel_, "1.2.3.4", AF_INET, HostCallback, &result);
  EXPECT_TRUE(result.done_);  // Immediate return
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'1.2.3.4' aliases=[] addrs=[1.2.3.4]}", ss.str());
}

TEST_P(MockChannelTest, ExplicitIPAllocFail) {
  HostResult result;
  SetAllocSizeFail(strlen("1.2.3.4") + 1);
  ares_gethostbyname(channel_, "1.2.3.4", AF_INET, HostCallback, &result);
  EXPECT_TRUE(result.done_);  // Immediate return
  EXPECT_EQ(ARES_ENOMEM, result.status_);
}

TEST_P(MockChannelTest, SortListV4) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_A))
    .add_answer(new DNSARR("example.com", 100, {22, 23, 24, 25}))
    .add_answer(new DNSARR("example.com", 100, {12, 13, 14, 15}))
    .add_answer(new DNSARR("example.com", 100, {2, 3, 4, 5}));
  ON_CALL(server_, OnRequest("example.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp));

  {
    EXPECT_EQ(ARES_SUCCESS, ares_set_sortlist(channel_, "12.13.0.0/255.255.0.0 1234::5678"));
    HostResult result;
    ares_gethostbyname(channel_, "example.com.", AF_INET, HostCallback, &result);
    Process();
    EXPECT_TRUE(result.done_);
    std::stringstream ss;
    ss << result.host_;
    EXPECT_EQ("{'example.com' aliases=[] addrs=[12.13.14.15, 22.23.24.25, 2.3.4.5]}", ss.str());
  }
  {
    EXPECT_EQ(ARES_SUCCESS, ares_set_sortlist(channel_, "2.3.0.0/16 130.140.150.160/26"));
    HostResult result;
    ares_gethostbyname(channel_, "example.com.", AF_INET, HostCallback, &result);
    Process();
    EXPECT_TRUE(result.done_);
    std::stringstream ss;
    ss << result.host_;
    EXPECT_EQ("{'example.com' aliases=[] addrs=[2.3.4.5, 22.23.24.25, 12.13.14.15]}", ss.str());
  }
  struct ares_options options;
  memset(&options, 0, sizeof(options));
  int optmask = 0;
  EXPECT_EQ(ARES_SUCCESS, ares_save_options(channel_, &options, &optmask));
  EXPECT_TRUE((optmask & ARES_OPT_SORTLIST) == ARES_OPT_SORTLIST);
  ares_destroy_options(&options);
}

TEST_P(MockChannelTest, SortListV6) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_AAAA))
    .add_answer(new DNSAaaaRR("example.com", 100,
                              {0x11, 0x11, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                               0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02}))
    .add_answer(new DNSAaaaRR("example.com", 100,
                              {0x21, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                               0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x03}));
  ON_CALL(server_, OnRequest("example.com", T_AAAA))
    .WillByDefault(SetReply(&server_, &rsp));

  {
    ares_set_sortlist(channel_, "1111::/16 2.3.0.0/255.255.0.0");
    HostResult result;
    ares_gethostbyname(channel_, "example.com.", AF_INET6, HostCallback, &result);
    Process();
    EXPECT_TRUE(result.done_);
    std::stringstream ss;
    ss << result.host_;
    EXPECT_EQ("{'example.com' aliases=[] addrs=[1111:0000:0000:0000:0000:0000:0000:0202, "
              "2121:0000:0000:0000:0000:0000:0000:0303]}", ss.str());
  }
  {
    ares_set_sortlist(channel_, "2121::/8");
    HostResult result;
    ares_gethostbyname(channel_, "example.com.", AF_INET6, HostCallback, &result);
    Process();
    EXPECT_TRUE(result.done_);
    std::stringstream ss;
    ss << result.host_;
    EXPECT_EQ("{'example.com' aliases=[] addrs=[2121:0000:0000:0000:0000:0000:0000:0303, "
              "1111:0000:0000:0000:0000:0000:0000:0202]}", ss.str());
  }
}

TEST_P(MockChannelTest, GetHostByNameV6IgnoresARecords) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_AAAA))
    .add_answer(new DNSARR("example.com", 100, {2, 3, 4, 5}));
  ON_CALL(server_, OnRequest("example.com", T_AAAA))
    .WillByDefault(SetReply(&server_, &rsp));

  HostResult result;
  ares_gethostbyname(channel_, "example.com.", AF_INET6, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ENODATA, result.status_);
}

// Relies on retries so is UDP-only
TEST_P(MockUDPChannelTest, SearchDomainsAllocFail) {
  DNSPacket nofirst;
  nofirst.set_response().set_aa().set_rcode(NXDOMAIN)
    .add_question(new DNSQuestion("www.first.com", T_A));
  ON_CALL(server_, OnRequest("www.first.com", T_A))
    .WillByDefault(SetReply(&server_, &nofirst));
  DNSPacket nosecond;
  nosecond.set_response().set_aa().set_rcode(NXDOMAIN)
    .add_question(new DNSQuestion("www.second.org", T_A));
  ON_CALL(server_, OnRequest("www.second.org", T_A))
    .WillByDefault(SetReply(&server_, &nosecond));
  DNSPacket yesthird;
  yesthird.set_response().set_aa()
    .add_question(new DNSQuestion("www.third.gov", T_A))
    .add_answer(new DNSARR("www.third.gov", 0x0200, {2, 3, 4, 5}));
  ON_CALL(server_, OnRequest("www.third.gov", T_A))
    .WillByDefault(SetReply(&server_, &yesthird));

  // Fail a variety of different memory allocations, and confirm
  // that the operation either fails with ENOMEM or succeeds
  // with the expected result.
  const int kCount = 34;
  HostResult results[kCount];
  for (int ii = 1; ii <= kCount; ii++) {
    HostResult* result = &(results[ii - 1]);
    ClearFails();
    SetAllocFail(ii);
    ares_gethostbyname(channel_, "www", AF_INET, HostCallback, result);
    Process();
    EXPECT_TRUE(result->done_);
    if (result->status_ == ARES_SUCCESS) {
      std::stringstream ss;
      ss << result->host_;
      EXPECT_EQ("{'www.third.gov' aliases=[] addrs=[2.3.4.5]}", ss.str()) << " failed alloc #" << ii;
      if (verbose) std::cerr << "Succeeded despite failure of alloc #" << ii << std::endl;
    }
  }

  // Explicitly destroy the channel now, so that the HostResult objects
  // are still valid (in case any pending work refers to them).
  ares_destroy(channel_);
  channel_ = nullptr;
}

// Relies on retries so is UDP-only
TEST_P(MockUDPChannelTest, Resend) {
  std::vector<byte> nothing;
  DNSPacket reply;
  reply.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}));

  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(SetReplyData(&server_, nothing))
    .WillOnce(SetReplyData(&server_, nothing))
    .WillOnce(SetReply(&server_, &reply));

  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(2, result.timeouts_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'www.google.com' aliases=[] addrs=[1.2.3.4]}", ss.str());
}

TEST_P(MockChannelTest, CancelImmediate) {
  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  LibraryTest::SetAllocFail(1);
  ares_cancel(channel_);
  LibraryTest::ClearFails();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ECANCELLED, result.status_);
  EXPECT_EQ(0, result.timeouts_);
}

TEST_P(MockChannelTest, CancelCallbackQueryNotCancelled)
{
  DNSPacket reply;
  reply.set_response()
    .set_aa()
    .add_question(new DNSQuestion("www.third.gov", T_A))
    .add_answer(
      new DNSARR("www.third.gov", 0x0100, { 0x01, 0x02, 0x03, 0x04 }));

  ON_CALL(server_, OnRequest("www.third.gov", T_A))
    .WillByDefault(SetReply(&server_, &reply));

  HostResult        first;
  HostResult        second;
  HostResult        third;
  CancelCallbackArg arg = { channel_, &first, &third, ARES_FALSE, NULL };

  ares_gethostbyname(channel_, "www.first.com.", AF_INET, CancelCallback, &arg);
  ares_gethostbyname(channel_, "www.second.org.", AF_INET, HostCallback,
                     &second);

  ares_cancel(channel_);
  EXPECT_TRUE(first.done_);
  EXPECT_EQ(ARES_ECANCELLED, first.status_);
  EXPECT_TRUE(second.done_);
  EXPECT_EQ(ARES_ECANCELLED, second.status_);
  EXPECT_FALSE(third.done_);

  Process();
  EXPECT_TRUE(third.done_);
  EXPECT_EQ(ARES_SUCCESS, third.status_);
}

TEST_P(MockChannelTest, CancelReentrant)
{
  HostResult        first;
  HostResult        second;
  CancelCallbackArg arg = { channel_, &first, NULL, ARES_TRUE, NULL };

  ares_gethostbyname(channel_, "www.first.com.", AF_INET, CancelCallback, &arg);
  ares_gethostbyname(channel_, "www.second.org.", AF_INET, HostCallback,
                     &second);

  ares_cancel(channel_);
  EXPECT_TRUE(first.done_);
  EXPECT_EQ(ARES_ECANCELLED, first.status_);
  EXPECT_TRUE(second.done_);
  EXPECT_EQ(ARES_ECANCELLED, second.status_);
}

TEST_P(MockChannelTest, CancelCallbackQueryCancelledByReentrantCancel)
{
  HostResult        first;
  HostResult        second;
  HostResult        third;
  CancelCallbackArg arg = { channel_, &first, &third, ARES_TRUE, NULL };

  ares_gethostbyname(channel_, "www.first.com.", AF_INET, CancelCallback, &arg);
  ares_gethostbyname(channel_, "www.second.org.", AF_INET, HostCallback,
                     &second);

  ares_cancel(channel_);
  EXPECT_TRUE(first.done_);
  EXPECT_EQ(ARES_ECANCELLED, first.status_);
  EXPECT_TRUE(second.done_);
  EXPECT_EQ(ARES_ECANCELLED, second.status_);
  EXPECT_TRUE(third.done_);
  EXPECT_EQ(ARES_ECANCELLED, third.status_);
}

TEST_P(MockChannelTest, CancelActiveQueryCount)
{
  HostResult          first;
  HostResult          second;
  std::vector<size_t> active_queries;
  CancelCallbackArg   first_arg  = { channel_, &first, NULL, ARES_FALSE,
                                     &active_queries };
  CancelCallbackArg   second_arg = { channel_, &second, NULL, ARES_FALSE,
                                     &active_queries };

  ares_gethostbyname(channel_, "www.first.com.", AF_INET, CancelCallback,
                     &first_arg);
  ares_gethostbyname(channel_, "www.second.org.", AF_INET, CancelCallback,
                     &second_arg);

  ares_cancel(channel_);
  EXPECT_TRUE(first.done_);
  EXPECT_EQ(ARES_ECANCELLED, first.status_);
  EXPECT_TRUE(second.done_);
  EXPECT_EQ(ARES_ECANCELLED, second.status_);

  /* Requests are counted until their callback runs: the second request's
   * cancellation is still undelivered while the first callback runs.  A
   * request whose own callback is running is not counted. */
  ASSERT_EQ(2, active_queries.size());
  EXPECT_EQ(1, active_queries[0]);
  EXPECT_EQ(0, active_queries[1]);
}

TEST_P(MockChannelTest, CancelReentrantActiveQueryCount)
{
  HostResult          first;
  HostResult          second;
  std::vector<size_t> active_queries;
  CancelCallbackArg   first_arg  = { channel_, &first, NULL, ARES_TRUE,
                                     &active_queries };
  CancelCallbackArg   second_arg = { channel_, &second, NULL, ARES_FALSE,
                                     &active_queries };

  ares_gethostbyname(channel_, "www.first.com.", AF_INET, CancelCallback,
                     &first_arg);
  ares_gethostbyname(channel_, "www.second.org.", AF_INET, CancelCallback,
                     &second_arg);

  ares_cancel(channel_);
  EXPECT_TRUE(first.done_);
  EXPECT_EQ(ARES_ECANCELLED, first.status_);
  EXPECT_TRUE(second.done_);
  EXPECT_EQ(ARES_ECANCELLED, second.status_);

  /* Requests are counted until their callback runs: the second request's
   * cancellation is still undelivered while the first callback runs.  A
   * request whose own callback is running is not counted. */
  ASSERT_EQ(2, active_queries.size());
  EXPECT_EQ(1, active_queries[0]);
  EXPECT_EQ(0, active_queries[1]);
}

TEST_P(MockChannelTest, GetHostByAddrNotFound)
{
  const char *name = "1.2.0.192.in-addr.arpa";
  DNSPacket   reply;
  reply.set_response().set_aa().set_rcode(NXDOMAIN).add_question(
    new DNSQuestion(name, T_PTR));
  EXPECT_CALL(server_, OnRequest(name, T_PTR))
    .WillOnce(SetReply(&server_, &reply));

  byte       addr[4] = { 192, 0, 2, 1 };
  HostResult result;
  ares_gethostbyaddr(channel_, addr, sizeof(addr), AF_INET, HostCallback,
                     &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ENOTFOUND, result.status_);
}

TEST_P(MockChannelTest, GetHostByAddrIPv6)
{
  const char *name =
    "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa";
  DNSPacket reply;
  reply.set_response()
    .set_aa()
    .add_question(new DNSQuestion(name, T_PTR))
    .add_answer(new DNSPtrRR(name, 60, "host.example"));
  EXPECT_CALL(server_, OnRequest(name, T_PTR))
    .WillOnce(SetReply(&server_, &reply));

  byte addr[16];
  ASSERT_EQ(1, ares_inet_pton(AF_INET6, "2001:db8::1", addr));
  HostResult result;
  ares_gethostbyaddr(channel_, addr, sizeof(addr), AF_INET6, HostCallback,
                     &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_EQ("host.example", result.host_.name_);
}

TEST_P(MockChannelTest, GetHostByAddrInvalidHostname)
{
  const char *name = "1.2.0.192.in-addr.arpa";
  DNSPacket   reply;
  reply.set_response()
    .set_aa()
    .add_question(new DNSQuestion(name, T_PTR))
    .add_answer(new DNSPtrRR(name, 60, "bad host"));
  EXPECT_CALL(server_, OnRequest(name, T_PTR))
    .WillOnce(SetReply(&server_, &reply));

  byte       addr[4] = { 192, 0, 2, 1 };
  HostResult result;
  ares_gethostbyaddr(channel_, addr, sizeof(addr), AF_INET, HostCallback,
                     &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_EBADRESP, result.status_);
}

TEST_P(MockChannelTest, GetNameInfoNumericAndService)
{
  struct sockaddr_in  sa4;
  struct sockaddr_in6 sa6;

  memset(&sa4, 0, sizeof(sa4));
  sa4.sin_family = AF_INET;
  sa4.sin_port   = htons(53);
  ASSERT_EQ(1, ares_inet_pton(AF_INET, "192.0.2.1", &sa4.sin_addr));

  memset(&sa6, 0, sizeof(sa6));
  sa6.sin6_family = AF_INET6;
  sa6.sin6_port   = htons(8080);
  ASSERT_EQ(1, ares_inet_pton(AF_INET6, "2001:db8::1", &sa6.sin6_addr));
#ifdef HAVE_STRUCT_SOCKADDR_IN6_SIN6_SCOPE_ID
  sa6.sin6_scope_id = 42;
#endif

  /* Numeric IPv4 + numeric service */
  {
    NameInfoResult result;
    ares_getnameinfo(channel_, (const struct sockaddr *)&sa4, sizeof(sa4),
                     ARES_NI_LOOKUPHOST | ARES_NI_LOOKUPSERVICE |
                       ARES_NI_NUMERICHOST | ARES_NI_NUMERICSERV,
                     NameInfoCallback, &result);
    EXPECT_TRUE(result.done_);
    EXPECT_EQ(ARES_SUCCESS, result.status_);
    EXPECT_EQ("192.0.2.1", result.node_);
    EXPECT_EQ("53", result.service_);
  }

  /* Numeric IPv6 + numeric scope + numeric service */
  {
    NameInfoResult result;
    ares_getnameinfo(channel_, (const struct sockaddr *)&sa6, sizeof(sa6),
                     ARES_NI_LOOKUPHOST | ARES_NI_LOOKUPSERVICE |
                       ARES_NI_NUMERICHOST | ARES_NI_NUMERICSERV |
                       ARES_NI_NUMERICSCOPE,
                     NameInfoCallback, &result);
    EXPECT_TRUE(result.done_);
    EXPECT_EQ(ARES_SUCCESS, result.status_);
#ifdef HAVE_STRUCT_SOCKADDR_IN6_SIN6_SCOPE_ID
    EXPECT_EQ("2001:db8::1%42", result.node_);
#else
    EXPECT_EQ("2001:db8::1", result.node_);
#endif
    EXPECT_EQ("8080", result.service_);
  }

  /* Service-only lookup (port 53 and port 0) */
  {
    NameInfoResult result;
    ares_getnameinfo(channel_, (const struct sockaddr *)&sa4, sizeof(sa4),
                     ARES_NI_LOOKUPSERVICE | ARES_NI_NUMERICSERV,
                     NameInfoCallback, &result);
    EXPECT_TRUE(result.done_);
    EXPECT_EQ(ARES_SUCCESS, result.status_);
    EXPECT_EQ("", result.node_);
    EXPECT_EQ("53", result.service_);
  }
  {
    struct sockaddr_in sa4_noport = sa4;
    NameInfoResult     result;
    sa4_noport.sin_port = 0;
    ares_getnameinfo(channel_, (const struct sockaddr *)&sa4_noport,
                     sizeof(sa4_noport),
                     ARES_NI_LOOKUPSERVICE | ARES_NI_NUMERICSERV,
                     NameInfoCallback, &result);
    EXPECT_TRUE(result.done_);
    EXPECT_EQ(ARES_SUCCESS, result.status_);
    EXPECT_EQ("", result.node_);
    EXPECT_EQ("", result.service_);
  }

  /* Invalid flags and invalid sockaddr length */
  {
    NameInfoResult result;
    ares_getnameinfo(channel_, (const struct sockaddr *)&sa4, sizeof(sa4),
                     ARES_NI_LOOKUPHOST | ARES_NI_NUMERICHOST |
                       ARES_NI_NAMEREQD,
                     NameInfoCallback, &result);
    EXPECT_TRUE(result.done_);
    EXPECT_EQ(ARES_EBADFLAGS, result.status_);
  }
  {
    NameInfoResult result;
    ares_getnameinfo(channel_, (const struct sockaddr *)&sa4, 1,
                     ARES_NI_LOOKUPHOST | ARES_NI_NUMERICHOST,
                     NameInfoCallback, &result);
    EXPECT_TRUE(result.done_);
    EXPECT_EQ(ARES_ENOTIMP, result.status_);
  }

  /* Numeric formatting must not allocate, so it still succeeds when the
   * first allocation would fail. */
  {
    NameInfoResult result;
    SetAllocFail(1);
    ares_getnameinfo(channel_, (const struct sockaddr *)&sa6, sizeof(sa6),
                     ARES_NI_LOOKUPHOST | ARES_NI_LOOKUPSERVICE |
                       ARES_NI_NUMERICHOST | ARES_NI_NUMERICSERV |
                       ARES_NI_NUMERICSCOPE,
                     NameInfoCallback, &result);
    ClearFails();
    EXPECT_TRUE(result.done_);
    EXPECT_EQ(ARES_SUCCESS, result.status_);
    EXPECT_EQ("8080", result.service_);
  }
  {
    NameInfoResult result;
    SetAllocFail(1);
    ares_getnameinfo(channel_, (const struct sockaddr *)&sa4, sizeof(sa4),
                     ARES_NI_LOOKUPSERVICE | ARES_NI_NUMERICSERV,
                     NameInfoCallback, &result);
    ClearFails();
    EXPECT_TRUE(result.done_);
    EXPECT_EQ(ARES_SUCCESS, result.status_);
    EXPECT_EQ("53", result.service_);
  }
}

TEST_P(MockChannelTest, GetNameInfoMockPTRAndFallback)
{
  /* PTR success with ARES_NI_NOFQDN + numeric service */
  {
    const char *ptr_name = "1.2.0.192.in-addr.arpa";
    std::string fqdn     = "host.example";
    std::string expected = "host.example";
#ifdef HAVE_GETHOSTNAME
    char hbuf[255];
    memset(hbuf, 0, sizeof(hbuf));
    if (gethostname(hbuf, (GETHOSTNAME_TYPE_ARG2)(sizeof(hbuf) - 1)) == 0) {
      const char *dot = strchr(hbuf, '.');
      if (dot != nullptr && dot[1] != '\0' && dot[strlen(dot) - 1] != '.') {
        fqdn     = std::string("myhost") + dot;
        expected = "myhost";
      }
    }
#endif
    DNSPacket reply;
    reply.set_response()
      .set_aa()
      .add_question(new DNSQuestion(ptr_name, T_PTR))
      .add_answer(new DNSPtrRR(ptr_name, 60, fqdn));
    EXPECT_CALL(server_, OnRequest(ptr_name, T_PTR))
      .WillOnce(SetReply(&server_, &reply));

    struct sockaddr_in sa4;
    memset(&sa4, 0, sizeof(sa4));
    sa4.sin_family = AF_INET;
    sa4.sin_port   = htons(53);
    ASSERT_EQ(1, ares_inet_pton(AF_INET, "192.0.2.1", &sa4.sin_addr));

    NameInfoResult result;
    ares_getnameinfo(channel_, (const struct sockaddr *)&sa4, sizeof(sa4),
                     ARES_NI_LOOKUPHOST | ARES_NI_LOOKUPSERVICE |
                       ARES_NI_NUMERICSERV | ARES_NI_NOFQDN,
                     NameInfoCallback, &result);
    Process();
    EXPECT_TRUE(result.done_);
    EXPECT_EQ(ARES_SUCCESS, result.status_);
    EXPECT_EQ(expected, result.node_);
    EXPECT_EQ("53", result.service_);
  }

  /* PTR NXDOMAIN falls back to numeric IPv6 + scope ID + service */
  {
    const char *ptr_name =
      "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0."
      "0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa";
    DNSPacket reply;
    reply.set_response()
      .set_aa()
      .set_rcode(NXDOMAIN)
      .add_question(new DNSQuestion(ptr_name, T_PTR));
    EXPECT_CALL(server_, OnRequest(ptr_name, T_PTR))
      .WillOnce(SetReply(&server_, &reply));

    struct sockaddr_in6 sa6;
    memset(&sa6, 0, sizeof(sa6));
    sa6.sin6_family = AF_INET6;
    sa6.sin6_port   = htons(53);
    ASSERT_EQ(1, ares_inet_pton(AF_INET6, "2001:db8::1", &sa6.sin6_addr));
#ifdef HAVE_STRUCT_SOCKADDR_IN6_SIN6_SCOPE_ID
    sa6.sin6_scope_id = 7;
#endif

    NameInfoResult result;
    ares_getnameinfo(channel_, (const struct sockaddr *)&sa6, sizeof(sa6),
                     ARES_NI_LOOKUPHOST | ARES_NI_LOOKUPSERVICE |
                       ARES_NI_NUMERICSERV | ARES_NI_NUMERICSCOPE,
                     NameInfoCallback, &result);
    Process();
    EXPECT_TRUE(result.done_);
    EXPECT_EQ(ARES_SUCCESS, result.status_);
#ifdef HAVE_STRUCT_SOCKADDR_IN6_SIN6_SCOPE_ID
    EXPECT_EQ("2001:db8::1%7", result.node_);
#else
    EXPECT_EQ("2001:db8::1", result.node_);
#endif
    EXPECT_EQ("53", result.service_);
  }

  /* PTR reply with NOERROR and answers but no usable PTR (CNAME only) falls
   * back to the numeric address when no name is required. */
  {
    const char *ptr_name = "1.2.0.192.in-addr.arpa";
    DNSPacket   reply;
    reply.set_response()
      .set_aa()
      .add_question(new DNSQuestion(ptr_name, T_PTR))
      .add_answer(new DNSCnameRR(ptr_name, 60, "other.example"));
    EXPECT_CALL(server_, OnRequest(ptr_name, T_PTR))
      .WillOnce(SetReply(&server_, &reply));

    struct sockaddr_in sa4;
    memset(&sa4, 0, sizeof(sa4));
    sa4.sin_family = AF_INET;
    sa4.sin_port   = htons(53);
    ASSERT_EQ(1, ares_inet_pton(AF_INET, "192.0.2.1", &sa4.sin_addr));

    NameInfoResult result;
    ares_getnameinfo(channel_, (const struct sockaddr *)&sa4, sizeof(sa4),
                     ARES_NI_LOOKUPHOST | ARES_NI_LOOKUPSERVICE |
                       ARES_NI_NUMERICSERV,
                     NameInfoCallback, &result);
    Process();
    EXPECT_TRUE(result.done_);
    EXPECT_EQ(ARES_SUCCESS, result.status_);
    EXPECT_EQ("192.0.2.1", result.node_);
    EXPECT_EQ("53", result.service_);
  }

  /* The same reply with ARES_NI_NAMEREQD reports the host as not found. */
  {
    const char *ptr_name = "1.2.0.192.in-addr.arpa";
    DNSPacket   reply;
    reply.set_response()
      .set_aa()
      .add_question(new DNSQuestion(ptr_name, T_PTR))
      .add_answer(new DNSARR(ptr_name, 60, { 10, 11, 12, 13 }));
    EXPECT_CALL(server_, OnRequest(ptr_name, T_PTR))
      .WillOnce(SetReply(&server_, &reply));

    struct sockaddr_in sa4;
    memset(&sa4, 0, sizeof(sa4));
    sa4.sin_family = AF_INET;
    sa4.sin_port   = htons(53);
    ASSERT_EQ(1, ares_inet_pton(AF_INET, "192.0.2.1", &sa4.sin_addr));

    NameInfoResult result;
    ares_getnameinfo(channel_, (const struct sockaddr *)&sa4, sizeof(sa4),
                     ARES_NI_LOOKUPHOST | ARES_NI_LOOKUPSERVICE |
                       ARES_NI_NUMERICSERV | ARES_NI_NAMEREQD,
                     NameInfoCallback, &result);
    Process();
    EXPECT_TRUE(result.done_);
    EXPECT_EQ(ARES_ENOTFOUND, result.status_);
    EXPECT_EQ("", result.node_);
  }
}

TEST_P(MockChannelTest, CancelImmediateGetHostByAddr) {
  HostResult result;
  struct in_addr addr;
  addr.s_addr = htonl(0x08080808);

  ares_gethostbyaddr(channel_, &addr, sizeof(addr), AF_INET, HostCallback, &result);
  ares_cancel(channel_);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ECANCELLED, result.status_);
  EXPECT_EQ(0, result.timeouts_);
}

// Relies on retries so is UDP-only
TEST_P(MockUDPChannelTest, CancelLater) {
  std::vector<byte> nothing;

  // On second request, cancel the channel.
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(SetReplyData(&server_, nothing))
    .WillOnce(CancelChannel(&server_, channel_));

  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ECANCELLED, result.status_);
  EXPECT_EQ(0, result.timeouts_);
}

TEST_P(MockChannelTest, DisconnectFirstAttempt) {
  DNSPacket reply;
  reply.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}));

  // On second request, cancel the channel.
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(Disconnect(&server_))
    .WillOnce(SetReply(&server_, &reply));

  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'www.google.com' aliases=[] addrs=[1.2.3.4]}", ss.str());
}

TEST_P(MockChannelTest, GetHostByNameDestroyAbsolute) {
  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);

  ares_destroy(channel_);
  channel_ = nullptr;

  EXPECT_TRUE(result.done_);  // Synchronous
  EXPECT_EQ(ARES_EDESTRUCTION, result.status_);
  EXPECT_EQ(0, result.timeouts_);
}

TEST_P(MockChannelTest, GetHostByNameDestroyRelative) {
  HostResult result;
  ares_gethostbyname(channel_, "www", AF_INET, HostCallback, &result);

  ares_destroy(channel_);
  channel_ = nullptr;

  EXPECT_TRUE(result.done_);  // Synchronous
  EXPECT_EQ(ARES_EDESTRUCTION, result.status_);
  EXPECT_EQ(0, result.timeouts_);
}

TEST_P(MockChannelTest, GetHostByNameCNAMENoData) {
  DNSPacket response;
  response.set_response().set_aa()
    .add_question(new DNSQuestion("cname.first.com", T_A))
    .add_answer(new DNSCnameRR("cname.first.com", 100, "a.first.com"));
  ON_CALL(server_, OnRequest("cname.first.com", T_A))
    .WillByDefault(SetReply(&server_, &response));

  HostResult result;
  ares_gethostbyname(channel_, "cname.first.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ENODATA, result.status_);
}

TEST_P(MockChannelTest, GetHostByAddrDestroy) {
  unsigned char gdns_addr4[4] = {0x08, 0x08, 0x08, 0x08};
  HostResult result;
  ares_gethostbyaddr(channel_, gdns_addr4, sizeof(gdns_addr4), AF_INET, HostCallback, &result);

  ares_destroy(channel_);
  channel_ = nullptr;

  EXPECT_TRUE(result.done_);  // Synchronous
  EXPECT_EQ(ARES_EDESTRUCTION, result.status_);
  EXPECT_EQ(0, result.timeouts_);
}

TEST_P(MockChannelTest, TriggerResendThenConnFailSERVFAIL) {
  // Set up the server response. The server always returns SERVFAIL.
  DNSPacket badrsp;
  badrsp.set_response().set_aa().set_rcode(SERVFAIL)
    .add_question(new DNSQuestion("www.google.com", T_A));
  DNSPacket goodrsp;
  goodrsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}));
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(SetReplyAndFailSend(&server_, &badrsp))
    .WillOnce(SetReply(&server_, &goodrsp));

  ares_socket_functions sock_funcs;
  memset(&sock_funcs, 0, sizeof(sock_funcs));

  sock_funcs.asendv = ares_sendv_fail;

  ares_set_socket_functions(channel_, &sock_funcs, NULL);

  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback,
                     &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'www.google.com' aliases=[] addrs=[1.2.3.4]}", ss.str());
}

TEST_P(MockUDPChannelTest, TriggerResendThenConnFailEDNS) {
  // Set up the server response to simulate an EDNS failure
  DNSPacket badrsp;
  badrsp.set_response().set_aa().set_rcode(FORMERR)
    .add_question(new DNSQuestion("www.google.com", T_A));
  DNSPacket goodrsp;
  goodrsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}));
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(SetReplyAndFailSend(&server_, &badrsp))
    .WillOnce(SetReply(&server_, &goodrsp));

  ares_socket_functions sock_funcs;
  memset(&sock_funcs, 0, sizeof(sock_funcs));

  sock_funcs.asendv = ares_sendv_fail;

  ares_set_socket_functions(channel_, &sock_funcs, NULL);

  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback,
                     &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'www.google.com' aliases=[] addrs=[1.2.3.4]}", ss.str());
}

// Regression for issue #1043: a long chain of retryable connection failures
// used to recurse ares_requeue_query() -> ares_send_query() until the stack was
// exhausted.  With a very high retry count and a socket that always fails to be
// created (a retryable ARES_ECONNREFUSED), the retries must be processed
// iteratively and the query must terminate cleanly rather than crashing.
class MockRetryDepthChannelTest : public MockChannelOptsTest,
                                  public ::testing::WithParamInterface<int> {
public:
  MockRetryDepthChannelTest()
    : MockChannelOptsTest(1, GetParam(), false, false, FillOptions(&opts_),
                          ARES_OPT_TRIES)
  {
  }

  static struct ares_options *FillOptions(struct ares_options *opts)
  {
    memset(opts, 0, sizeof(struct ares_options));
    /* Large enough that the old recursive path would overflow the stack. */
    opts->tries = 100000;
    return opts;
  }

private:
  struct ares_options opts_;
};

static size_t g_always_fail_socket_calls = 0;

static ares_socket_t always_fail_socket(int af, int type, int protocol,
                                        void *user_data)
{
  (void)af;
  (void)type;
  (void)protocol;
  (void)user_data;
  g_always_fail_socket_calls++;
  return ARES_SOCKET_BAD;
}

TEST_P(MockRetryDepthChannelTest, HighRetryNoStackOverflow) {
  ares_socket_functions sock_funcs;
  memset(&sock_funcs, 0, sizeof(sock_funcs));
  sock_funcs.asocket = always_fail_socket;
  ares_set_socket_functions(channel_, &sock_funcs, NULL);

  g_always_fail_socket_calls = 0;

  QueryResult result;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &result, NULL);
  Process();

  /* If the retries didn't drive the query to a terminal state on their own
   * (e.g. it parked awaiting a response that will never arrive), cancel it so
   * the query terminates deterministically. */
  if (!result.done_) {
    ares_cancel(channel_);
    Process();
  }

  /* The essential property is that we reached this point at all: on unpatched
   * code the retryable failures recursed ares_requeue_query()/ares_send_query()
   * until the stack overflowed and the process aborted before getting here.  We
   * also confirm the retries were attempted iteratively (more than one socket
   * creation) and that the query reached a terminal state. */
  EXPECT_GT(g_always_fail_socket_calls, (size_t)1);
  EXPECT_TRUE(result.done_);
}

// Regression for CVE-2026-33630 / GHSA-6wfj-rwm7-3542: invoking ares_cancel()
// from within a normal response callback must not double-free the query.  The
// callback is dispatched from the read_answers() deferred-requeue flush, and the
// query must be detached from all lookup lists before the callback runs so that
// the reentrant ares_cancel() cannot find and free it a second time.
struct CancelInCbData {
  ares_channel_t *channel;
  bool            done;
  size_t          cbs;
  ares_status_t   status;
  size_t          timeouts;
};

static void CancelChannelCallback(void *arg, ares_status_t status,
                                  size_t timeouts,
                                  const ares_dns_record_t *dnsrec)
{
  CancelInCbData *data = static_cast<CancelInCbData *>(arg);
  (void)dnsrec;
  data->done     = true;
  data->status   = status;
  data->timeouts = timeouts;
  data->cbs++;
  /* Reentrant cancel from within the callback.  Must not double-free. */
  ares_cancel(data->channel);
}

// ares_destroy() notifies each still-running query that the channel is going
// away, and holds a pointer to the next one in its list while doing so.  A
// reentrant ares_cancel() from one of those callbacks frees every remaining
// query -- including that cached next, which ares_destroy() then follows.
//
// ares_cancel() is immune to the same pattern because it swaps the list head
// before walking it; ares_destroy() did not.  Two queries are required: with
// only one in flight there is no next to cache and nothing goes wrong.
// The fixture is MockUDPSingleTryTest, defined above: tries=1 so a teardown
// ends the query outright instead of retrying it, which is the precondition
// this family of bugs shares.

// ares_cancel() and ares_destroy() free a query themselves rather than going
// through end_query().  Both used to invoke the application callback while the
// query was still in queries_by_qid, on conn->queries_to_conn and in
// queries_by_timeout -- only all_queries was unlinked first.  A reentrant
// teardown from within that callback therefore still found the query, ended it
// a second time, and freed it; the ares_free_query() that followed then
// double-freed.  One query in flight is enough.
static void ReconfigureServersCallback(void *arg, ares_status_t status,
                                       size_t                   timeouts,
                                       const ares_dns_record_t *dnsrec) {
  CancelInCbData *data = static_cast<CancelInCbData *>(arg);
  (void)status;
  (void)timeouts;
  (void)dnsrec;
  data->done = true;
  data->cbs++;
  /* Frees every server absent from the new configuration, closing their
   * connections -- which still hold the queries being torn down. */
  ares_set_servers_csv(data->channel, ARES_TEST_DEAD_SERVER);
}

// Reconfiguring the server list from a cancellation callback.
TEST_P(MockUDPSingleTryTest, ReconfigureInCancelCallbackNoDoubleFree) {
  CancelInCbData data;
  data.channel = channel_;
  data.done    = false;
  data.cbs     = 0;

  QueryResult result;
  /* Left unanswered, so both stay attached to the connection. */
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, ReconfigureServersCallback,
                              &data, NULL));
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "www.example.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, QueryCallback, &result, NULL));

  ares_cancel(channel_);
  EXPECT_TRUE(data.done);
  EXPECT_TRUE(result.done_);
  /* Each lookup must be notified exactly once, not twice. */
  EXPECT_EQ((size_t)1, data.cbs);
}

/* The replacement lookup's result outlives the callback that starts it. */
static QueryResult g_replacement_result;

static void NewQueryOnFailingWriteCallback(void *arg, ares_status_t status,
                                           size_t                   timeouts,
                                           const ares_dns_record_t *dnsrec) {
  CancelInCbData *data = static_cast<CancelInCbData *>(arg);
  (void)status;
  (void)timeouts;
  (void)dnsrec;

  data->cbs++;

  /* Only the first cancellation callback starts a replacement lookup. */
  if (data->done) {
    return;
  }
  data->done = true;

  LibraryTest::SetFailSend();

  ares_query_dnsrec(data->channel, "www.probe.com", ARES_CLASS_IN,
                    ARES_REC_TYPE_A, QueryCallback, &g_replacement_result,
                    NULL);
}

// No reconfiguration at all: the cancellation callback simply starts a
// replacement lookup -- an ordinary retry pattern -- and that lookup's write
// fails.  ares_close_connection() then walks conn->queries_to_conn, which
// still holds the queries ares_cancel() is in the middle of.  Wider than the
// case above: it needs nothing more than a connection error.
TEST_P(MockUDPSingleTryTest, NewQueryInCancelCallbackConnErrorNoDoubleFree) {
  CancelInCbData data;
  static ares_socket_functions sock_funcs;
  memset(&sock_funcs, 0, sizeof(sock_funcs));
  sock_funcs.asendv = LibraryTest::ares_sendv_fail;
  ares_set_socket_functions(channel_, &sock_funcs, NULL);

  data.channel = channel_;
  data.done    = false;
  data.cbs     = 0;

  g_replacement_result.done_ = false;

  QueryResult result;
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, NewQueryOnFailingWriteCallback,
                              &data, NULL));
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "www.example.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, QueryCallback, &result, NULL));

  ares_cancel(channel_);
  EXPECT_TRUE(data.done);
  EXPECT_TRUE(result.done_);
  /* Each lookup must be notified exactly once, not twice. */
  EXPECT_EQ((size_t)1, data.cbs);
  /* Pins that the replacement lookup ran and its write failed, which is what
   * drives the connection teardown this test is about. */
  EXPECT_TRUE(g_replacement_result.done_);
}

// The same shape through ares_destroy() rather than ares_cancel().  Swapping
// the all_queries head does not help here: the reentrant teardown reaches the
// query through the connection, not through all_queries.
TEST_P(MockUDPSingleTryTest, ReconfigureInDestroyCallbackNoDoubleFree) {
  CancelInCbData data;
  data.channel = channel_;
  data.done    = false;
  data.cbs     = 0;

  QueryResult result;
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, ReconfigureServersCallback,
                              &data, NULL));
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "www.example.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, QueryCallback, &result, NULL));

  ares_destroy(channel_);
  channel_ = nullptr; /* destroyed here, don't let the fixture repeat it */

  EXPECT_TRUE(data.done);
  EXPECT_TRUE(result.done_);
  /* Each lookup must be notified exactly once, not twice. */
  EXPECT_EQ((size_t)1, data.cbs);
}

// Once ares_destroy() has begun, a lookup started from a destruction callback
// is refused rather than allocated into a channel being torn down -- and the
// refusal still runs the caller's callback with ARES_EDESTRUCTION, so context
// attached to `arg` can be reclaimed.  ares_cancel() leaves sys_up true, so a
// destruction callback is the only way to reach this.
struct DestroyReentryData {
  ares_channel_t *channel;
  size_t          outer_cbs;
  size_t          replacement_cbs;
  ares_status_t   replacement_status;
};

static void DestroyReplacementCallback(void *arg, ares_status_t status,
                                       size_t                   timeouts,
                                       const ares_dns_record_t *dnsrec) {
  DestroyReentryData *data = static_cast<DestroyReentryData *>(arg);
  (void)timeouts;
  (void)dnsrec;
  data->replacement_cbs++;
  data->replacement_status = status;
}

static void DestroyReentryCallback(void *arg, ares_status_t status,
                                   size_t                   timeouts,
                                   const ares_dns_record_t *dnsrec) {
  DestroyReentryData *data = static_cast<DestroyReentryData *>(arg);
  (void)status;
  (void)timeouts;
  (void)dnsrec;
  data->outer_cbs++;
  ares_query_dnsrec(data->channel, "www.example.com", ARES_CLASS_IN,
                    ARES_REC_TYPE_A, DestroyReplacementCallback, data, NULL);
}

TEST_F(LibraryTest, NewQueryInDestroyCallbackIsRefusedAndNotified) {
  ares_channel_t     *channel = nullptr;
  struct ares_options opts;
  int                 optmask = 0;

  memset(&opts, 0, sizeof(opts));
  opts.tries  = 1;
  optmask    |= ARES_OPT_TRIES;
  opts.flags  = ARES_FLAG_NOSEARCH;
  optmask    |= ARES_OPT_FLAGS;

  EXPECT_EQ(ARES_SUCCESS, ares_init_options(&channel, &opts, optmask));
  // Nothing listens here; no traffic is needed.
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel, ARES_TEST_DEAD_SERVER));

  DestroyReentryData data;
  data.channel            = channel;
  data.outer_cbs          = 0;
  data.replacement_cbs    = 0;
  data.replacement_status = ARES_SUCCESS;

  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel, "www.google.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, DestroyReentryCallback, &data,
                              NULL));

  ares_destroy(channel);

  EXPECT_EQ((size_t)1, data.outer_cbs);
  // Refused -- but notified, so the caller can release whatever it attached.
  EXPECT_EQ((size_t)1, data.replacement_cbs);
  EXPECT_EQ(ARES_EDESTRUCTION, data.replacement_status);
}

// A request made from within the ARES_EDESTRUCTION notification of a refused
// request is refused without a further notification, and hands nothing back.
// Whatever the library allocated for that request before the refusal must not
// be leaked.  Each entry point below allocates a different wrapper before it
// reaches ares_request_start(); ARES_ENOSERVER, ARES_ENOMEM and the like are
// not involved.  SendDnsrec allocates no wrapper and is the control.
enum DestroyRetryKind {
  kRetryQueryDnsrec,
  kRetryQueryLegacy,
  kRetrySendDnsrec,
  kRetrySendLegacy,
  kRetrySearchDnsrec,
  kRetrySearchLegacy,
  kRetryGetAddrInfoInet,
  kRetryGetAddrInfoInet6,
  kRetryGetAddrInfoUnspec,
  kRetryGetHostByName,
  kRetryGetHostByAddr,
  kRetryGetNameInfo
};

static const char *DestroyRetryKindName(DestroyRetryKind kind) {
  switch (kind) {
    case kRetryQueryDnsrec:
      return "QueryDnsrec";
    case kRetryQueryLegacy:
      return "QueryLegacy";
    case kRetrySendDnsrec:
      return "SendDnsrecControl";
    case kRetrySendLegacy:
      return "SendLegacy";
    case kRetrySearchDnsrec:
      return "SearchDnsrec";
    case kRetrySearchLegacy:
      return "SearchLegacy";
    case kRetryGetAddrInfoInet:
      return "GetAddrInfoInet";
    case kRetryGetAddrInfoInet6:
      return "GetAddrInfoInet6";
    case kRetryGetAddrInfoUnspec:
      return "GetAddrInfoUnspec";
    case kRetryGetHostByName:
      return "GetHostByName";
    case kRetryGetHostByAddr:
      return "GetHostByAddr";
    case kRetryGetNameInfo:
      return "GetNameInfo";
  }
  return "Unknown";
}

struct DestroyRetryData {
  ares_channel_t   *channel;
  DestroyRetryKind  kind;
  size_t            outer_cbs;
  size_t            retries_started;
  size_t            retry_cbs;
  ares_status_t     retry_status;
};

// A retry callback retries only this many times in all, so a regression that
// notifies the silent refusal fails a count instead of overflowing the stack.
static const size_t kDestroyRetryLimit = 4;

static void DestroyRetryStart(DestroyRetryData *data);

static ares_dns_record_t *DestroyRetryRecord(const char *name) {
  ares_dns_record_t *dnsrec = NULL;
  EXPECT_EQ(ARES_SUCCESS, ares_dns_record_create(&dnsrec, 0, ARES_FLAG_RD,
                                                 ARES_OPCODE_QUERY,
                                                 ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(dnsrec, name, ARES_REC_TYPE_A,
                                      ARES_CLASS_IN));
  return dnsrec;
}

// Records the notification, then retries on failure as an application commonly
// does.  The retry made from the refusal notification is refused silently.
static void DestroyRetryNotified(DestroyRetryData *data, int status) {
  data->retry_cbs++;
  data->retry_status = static_cast<ares_status_t>(status);
  if (data->retries_started < kDestroyRetryLimit) {
    DestroyRetryStart(data);
  }
}

static void DestroyRetryDnsrecCallback(void *arg, ares_status_t status,
                                       size_t                   timeouts,
                                       const ares_dns_record_t *dnsrec) {
  (void)timeouts;
  (void)dnsrec;
  DestroyRetryNotified(static_cast<DestroyRetryData *>(arg), status);
}

static void DestroyRetryLegacyCallback(void *arg, int status, int timeouts,
                                       unsigned char *abuf, int alen) {
  (void)timeouts;
  (void)abuf;
  (void)alen;
  DestroyRetryNotified(static_cast<DestroyRetryData *>(arg), status);
}

static void DestroyRetryAddrInfoCallback(void *arg, int status, int timeouts,
                                         struct ares_addrinfo *result) {
  (void)timeouts;
  (void)result;
  DestroyRetryNotified(static_cast<DestroyRetryData *>(arg), status);
}

static void DestroyRetryHostCallback(void *arg, int status, int timeouts,
                                     struct hostent *host) {
  (void)timeouts;
  (void)host;
  DestroyRetryNotified(static_cast<DestroyRetryData *>(arg), status);
}

static void DestroyRetryNameInfoCallback(void *arg, int status, int timeouts,
                                         char *node, char *service) {
  (void)timeouts;
  (void)node;
  (void)service;
  DestroyRetryNotified(static_cast<DestroyRetryData *>(arg), status);
}

static void DestroyRetryAddrInfo(DestroyRetryData *data, int family) {
  struct ares_addrinfo_hints hints;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = family;
  ares_getaddrinfo(data->channel, "www.example.com", NULL, &hints,
                   DestroyRetryAddrInfoCallback, data);
}

static void DestroyRetryStart(DestroyRetryData *data) {
  const char *name = "www.example.com";

  data->retries_started++;
  switch (data->kind) {
    case kRetryQueryDnsrec:
      ares_query_dnsrec(data->channel, name, ARES_CLASS_IN, ARES_REC_TYPE_A,
                        DestroyRetryDnsrecCallback, data, NULL);
      break;
    case kRetryQueryLegacy:
      ares_query(data->channel, name, ARES_CLASS_IN, ARES_REC_TYPE_A,
                 DestroyRetryLegacyCallback, data);
      break;
    case kRetrySendDnsrec:
    case kRetrySendLegacy: {
      ares_dns_record_t *dnsrec = DestroyRetryRecord(name);
      unsigned char     *qbuf   = NULL;
      size_t             qlen   = 0;
      if (data->kind == kRetrySendDnsrec) {
        ares_send_dnsrec(data->channel, dnsrec, DestroyRetryDnsrecCallback,
                         data, NULL);
      } else {
        EXPECT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &qbuf, &qlen));
        ares_send(data->channel, qbuf, static_cast<int>(qlen),
                  DestroyRetryLegacyCallback, data);
        ares_free_string(qbuf);
      }
      ares_dns_record_destroy(dnsrec);
      break;
    }
    case kRetrySearchDnsrec: {
      ares_dns_record_t *dnsrec = DestroyRetryRecord(name);
      ares_search_dnsrec(data->channel, dnsrec, DestroyRetryDnsrecCallback,
                         data);
      ares_dns_record_destroy(dnsrec);
      break;
    }
    case kRetrySearchLegacy:
      ares_search(data->channel, name, ARES_CLASS_IN, ARES_REC_TYPE_A,
                  DestroyRetryLegacyCallback, data);
      break;
    case kRetryGetAddrInfoInet:
      DestroyRetryAddrInfo(data, AF_INET);
      break;
    case kRetryGetAddrInfoInet6:
      DestroyRetryAddrInfo(data, AF_INET6);
      break;
    case kRetryGetAddrInfoUnspec:
      // One request for both families, refused before any query exists.
      DestroyRetryAddrInfo(data, AF_UNSPEC);
      break;
    case kRetryGetHostByName:
      ares_gethostbyname(data->channel, name, AF_INET,
                         DestroyRetryHostCallback, data);
      break;
    case kRetryGetHostByAddr: {
      struct in_addr addr;
      memset(&addr, 0, sizeof(addr));
      addr.s_addr = htonl(0xC0000201); // 192.0.2.1
      ares_gethostbyaddr(data->channel, &addr, sizeof(addr), AF_INET,
                         DestroyRetryHostCallback, data);
      break;
    }
    case kRetryGetNameInfo: {
      struct sockaddr_in sa;
      memset(&sa, 0, sizeof(sa));
      sa.sin_family      = AF_INET;
      sa.sin_addr.s_addr = htonl(0xC0000201); // 192.0.2.1
      ares_getnameinfo(data->channel, reinterpret_cast<struct sockaddr *>(&sa),
                       sizeof(sa), ARES_NI_LOOKUPHOST,
                       DestroyRetryNameInfoCallback, data);
      break;
    }
  }
}

static void DestroyRetryOuterCallback(void *arg, ares_status_t status,
                                      size_t                   timeouts,
                                      const ares_dns_record_t *dnsrec) {
  DestroyRetryData *data = static_cast<DestroyRetryData *>(arg);
  (void)status;
  (void)timeouts;
  (void)dnsrec;
  data->outer_cbs++;
  DestroyRetryStart(data);
}

class DestroyRetryTest
  : public LibraryTest,
    public ::testing::WithParamInterface<DestroyRetryKind> {};

TEST_P(DestroyRetryTest, RetryFromRefusalNotificationIsRefusedSilently) {
  ares_channel_t     *channel = nullptr;
  struct ares_options opts;
  int                 optmask = 0;
  // DNS only, so no hosts file entry can answer a lookup and call back inline.
  char                lookups[] = "b";

  memset(&opts, 0, sizeof(opts));
  opts.tries   = 1;
  optmask     |= ARES_OPT_TRIES;
  opts.flags   = ARES_FLAG_NOSEARCH;
  optmask     |= ARES_OPT_FLAGS;
  opts.lookups = lookups;
  optmask     |= ARES_OPT_LOOKUPS;

  EXPECT_EQ(ARES_SUCCESS, ares_init_options(&channel, &opts, optmask));
  // Nothing listens here; no traffic is needed.
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel, ARES_TEST_DEAD_SERVER));

  DestroyRetryData data;
  data.channel         = channel;
  data.kind            = GetParam();
  data.outer_cbs       = 0;
  data.retries_started = 0;
  data.retry_cbs       = 0;
  data.retry_status    = ARES_SUCCESS;

  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel, "www.google.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, DestroyRetryOuterCallback, &data,
                              NULL));

  ares_destroy(channel);

  EXPECT_EQ((size_t)1, data.outer_cbs);
  // The first retry is refused and notified; the retry made from that
  // notification is refused silently, so its callback never runs.
  EXPECT_EQ((size_t)2, data.retries_started);
  EXPECT_EQ((size_t)1, data.retry_cbs);
  EXPECT_EQ(ARES_EDESTRUCTION, data.retry_status);
}

INSTANTIATE_TEST_SUITE_P(
  EntryPoints, DestroyRetryTest,
  ::testing::Values(kRetryQueryDnsrec, kRetryQueryLegacy, kRetrySendDnsrec,
                    kRetrySendLegacy, kRetrySearchDnsrec, kRetrySearchLegacy,
                    kRetryGetAddrInfoInet, kRetryGetAddrInfoInet6,
                    kRetryGetAddrInfoUnspec, kRetryGetHostByName,
                    kRetryGetHostByAddr, kRetryGetNameInfo),
  [](const ::testing::TestParamInfo<DestroyRetryKind> &info) {
    return std::string(DestroyRetryKindName(info.param));
  });

INSTANTIATE_TEST_SUITE_P(AddressFamilies, MockUDPSingleTryTest,
                         ::testing::ValuesIn(ares::test::families),
                         PrintFamily);

// ares_process_pending_write() flushes each server's TCP connection.  A flush
// that fails tears the connection down, which ends a query that is out of
// retries and runs its callback right there.  A callback that reconfigures the
// servers removes the one being flushed, and the walk must not go on to use
// that server, its connection or its place in the list.
class MockTCPSingleTryStayOpenTest
  : public MockChannelOptsTest,
    public ::testing::WithParamInterface<int> {
public:
  MockTCPSingleTryStayOpenTest()
    : MockChannelOptsTest(1, GetParam(), true, false, FillOptions(&opts_),
                          ARES_OPT_TRIES | ARES_OPT_FLAGS)
  {
  }

  static struct ares_options *FillOptions(struct ares_options *opts)
  {
    memset(opts, 0, sizeof(struct ares_options));
    opts->tries = 1;
    /* ARES_OPT_FLAGS replaces the defaults, which include EDNS. */
    opts->flags = ARES_FLAG_STAYOPEN | ARES_FLAG_EDNS;
    return opts;
  }

private:
  struct ares_options opts_;
};

static void PendingWriteNotifyCallback(void *data)
{
  *static_cast<bool *>(data) = true;
}

TEST_P(MockTCPSingleTryStayOpenTest, ReconfigureInPendingWriteFailureCallback) {
  static ares_socket_functions sock_funcs;
  memset(&sock_funcs, 0, sizeof(sock_funcs));
  sock_funcs.asendv = ares_sendv_fail;
  ares_set_socket_functions(channel_, &sock_funcs, NULL);

  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {2, 3, 4, 5}));
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp));

  /* Answered, so the TCP connection is connected; STAYOPEN keeps it. */
  QueryResult first;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &first, NULL);
  Process();
  EXPECT_TRUE(first.done_);

  /* From here writes on that connection wait for ares_process_pending_write. */
  bool pending = false;
  ares_set_pending_write_cb(channel_, PendingWriteNotifyCallback, &pending);

  CancelInCbData data;
  data.channel = channel_;
  data.done    = false;
  data.cbs     = 0;
  ares_query_dnsrec(channel_, "www.example.com", ARES_CLASS_IN,
                    ARES_REC_TYPE_A, ReconfigureServersCallback, &data, NULL);
  EXPECT_TRUE(pending);
  EXPECT_FALSE(data.done);

  LibraryTest::SetFailSend();

  ares_process_pending_write(channel_);

  EXPECT_TRUE(data.done);
  EXPECT_EQ((size_t)1, data.cbs);

  ares_set_pending_write_cb(channel_, NULL, NULL);
}

static int CountSocketCreate(ares_socket_t, int, void *data)
{
  (*static_cast<int *>(data))++;
  return ARES_SUCCESS;
}

// After ares_reinit_after_restore() a TCP query opens a new connection, even
// while the old one, whose source port every restored copy shares, still has
// a query in flight, and later queries keep using the new one.
TEST_P(MockTCPSingleTryStayOpenTest, ReInitAfterRestoreRetiresConnection) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {2, 3, 4, 5}));
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp));

  int created = 0;
  ares_set_socket_callback(channel_, CountSocketCreate, &created);

  QueryResult before;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &before, NULL);
  EXPECT_EQ(1, created);

  EXPECT_EQ(ARES_SUCCESS, ares_reinit_after_restore(channel_));

  QueryResult after;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &after, NULL);
  EXPECT_EQ(2, created);

  Process();
  EXPECT_TRUE(before.done_);
  EXPECT_EQ(ARES_SUCCESS, before.status_);
  EXPECT_TRUE(after.done_);
  EXPECT_EQ(ARES_SUCCESS, after.status_);

  /* Closing the old connection once idle must leave the new one in place */
  QueryResult later;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &later, NULL);
  Process();
  EXPECT_TRUE(later.done_);
  EXPECT_EQ(2, created);
}

// A write held for ares_process_pending_write() on the connection being
// retired still goes out.
TEST_P(MockTCPSingleTryStayOpenTest, ReInitAfterRestoreFlushesPendingWrite) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {2, 3, 4, 5}));
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp));

  /* Answered, so the TCP connection is connected; STAYOPEN keeps it. */
  QueryResult first;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &first, NULL);
  Process();
  EXPECT_TRUE(first.done_);

  bool pending = false;
  ares_set_pending_write_cb(channel_, PendingWriteNotifyCallback, &pending);

  QueryResult held;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &held, NULL);
  EXPECT_TRUE(pending);

  EXPECT_EQ(ARES_SUCCESS, ares_reinit_after_restore(channel_));
  ares_process_pending_write(channel_);
  Process();
  EXPECT_TRUE(held.done_);
  EXPECT_EQ(ARES_SUCCESS, held.status_);
}

// A held write that fails once the connection is retired ends its query on the
// next ares_process_pending_write() call, never inside
// ares_reinit_after_restore(), where its callback could re-enter the library.
TEST_P(MockTCPSingleTryStayOpenTest, ReInitAfterRestoreDefersPendingWriteFailure) {
  static ares_socket_functions sock_funcs;
  memset(&sock_funcs, 0, sizeof(sock_funcs));
  sock_funcs.asendv = ares_sendv_fail;
  ares_set_socket_functions(channel_, &sock_funcs, NULL);

  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {2, 3, 4, 5}));
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp));

  /* Answered, so the TCP connection is connected; STAYOPEN keeps it. */
  QueryResult first;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &first, NULL);
  Process();
  EXPECT_TRUE(first.done_);

  bool pending = false;
  ares_set_pending_write_cb(channel_, PendingWriteNotifyCallback, &pending);

  QueryResult held;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &held, NULL);
  EXPECT_TRUE(pending);

  LibraryTest::SetFailSend();

  EXPECT_EQ(ARES_SUCCESS, ares_reinit_after_restore(channel_));
  EXPECT_FALSE(held.done_);

  ares_process_pending_write(channel_);
  EXPECT_TRUE(held.done_);
  EXPECT_NE(ARES_SUCCESS, held.status_);

  ares_set_pending_write_cb(channel_, NULL, NULL);
}

INSTANTIATE_TEST_SUITE_P(AddressFamilies, MockTCPSingleTryStayOpenTest,
                         ::testing::ValuesIn(ares::test::families),
                         PrintFamily);

class MockTCPStayOpenTwoServersTest
  : public MockChannelOptsTest,
    public ::testing::WithParamInterface<int> {
public:
  MockTCPStayOpenTwoServersTest()
    : MockChannelOptsTest(2, GetParam(), true, false, FillOptions(&opts_),
                          ARES_OPT_FLAGS | ARES_OPT_NOROTATE)
  {
  }

  static struct ares_options *FillOptions(struct ares_options *opts)
  {
    memset(opts, 0, sizeof(*opts));
    /* ARES_OPT_FLAGS replaces the defaults, which include EDNS. */
    opts->flags = ARES_FLAG_STAYOPEN | ARES_FLAG_EDNS;
    return opts;
  }

  // Let the library act on what its connections have waiting, without queries
  // to wait for, until it has no connection left
  void ProcessIdle()
  {
    for (int i = 0; i < 50; i++) {
      fd_set         readers;
      fd_set         writers;
      struct timeval tv;
      int            nfds;

      FD_ZERO(&readers);
      FD_ZERO(&writers);
      nfds = ares_fds(channel_, &readers, &writers);
      if (nfds == 0) {
        return;
      }
      tv.tv_sec  = 0;
      tv.tv_usec = 100 * 1000;
      if (select(nfds, &readers, &writers, nullptr, &tv) > 0) {
        ares_process(channel_, &readers, &writers);
      }
    }
    ADD_FAILURE() << "the connection is still open";
  }

private:
  struct ares_options opts_;
};

static void CountServerFailures(const char *server_string, ares_bool_t success,
                                int flags, void *data)
{
  (void)server_string;
  (void)flags;
  if (!success) {
    (*static_cast<int *>(data))++;
  }
}

// A server closing a TCP connection that has no queries on it is normal
// connection management, RFC 7766 section 6.2.4, not a failure of the server:
// the next query must still go to it, not to the next server in the list.
TEST_P(MockTCPStayOpenTwoServersTest, IdleCloseIsNotAServerFailure)
{
  DNSPacket rsp;
  rsp.set_response()
    .set_aa()
    .add_question(new DNSQuestion("www.example.com", T_A))
    .add_answer(new DNSARR("www.example.com", 100, { 1, 2, 3, 4 }));
  ON_CALL(*servers_[0], OnRequest("www.example.com", T_A))
    .WillByDefault(SetReply(servers_[0].get(), &rsp));
  ON_CALL(*servers_[1], OnRequest("www.example.com", T_A))
    .WillByDefault(SetReply(servers_[1].get(), &rsp));
  EXPECT_CALL(*servers_[0], OnRequest("www.example.com", T_A)).Times(2);
  EXPECT_CALL(*servers_[1], OnRequest("www.example.com", T_A)).Times(0);

  int failures = 0;
  ares_set_server_state_callback(channel_, CountServerFailures, &failures);

  QueryResult result1;
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "www.example.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, QueryCallback, &result1, NULL));
  Process();
  EXPECT_TRUE(result1.done_);
  EXPECT_EQ(ARES_SUCCESS, result1.status_);

  servers_[0]->Disconnect();
  ProcessIdle();
  EXPECT_EQ(0, failures);

  QueryResult result2;
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "www.example.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, QueryCallback, &result2, NULL));
  Process();
  EXPECT_TRUE(result2.done_);
  EXPECT_EQ(ARES_SUCCESS, result2.status_);
  EXPECT_EQ(0, failures);
}

INSTANTIATE_TEST_SUITE_P(AddressFamilies, MockTCPStayOpenTwoServersTest,
                         ::testing::ValuesIn(ares::test::families),
                         PrintFamily);

class MockUDPStayOpenTest
  : public MockChannelOptsTest,
    public ::testing::WithParamInterface<int> {
public:
  MockUDPStayOpenTest()
    : MockChannelOptsTest(1, GetParam(), false, false, FillOptions(&opts_),
                          ARES_OPT_FLAGS)
  {
  }

  static struct ares_options *FillOptions(struct ares_options *opts)
  {
    memset(opts, 0, sizeof(struct ares_options));
    /* ARES_OPT_FLAGS replaces the defaults, which include EDNS. */
    opts->flags = ARES_FLAG_STAYOPEN | ARES_FLAG_EDNS;
    return opts;
  }

private:
  struct ares_options opts_;
};

// A restored copy shares the open sockets, and so their source ports, with
// every other copy; after ares_reinit_after_restore() a query opens a new one
// rather than reusing the socket STAYOPEN kept.
TEST_P(MockUDPStayOpenTest, ReInitAfterRestoreRetiresConnections) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {2, 3, 4, 5}));
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &rsp));

  int created = 0;
  ares_set_socket_callback(channel_, CountSocketCreate, &created);

  for (int i = 0; i < 2; i++) {
    QueryResult result;
    ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN,
                      ARES_REC_TYPE_A, QueryCallback, &result, NULL);
    Process();
    EXPECT_TRUE(result.done_);
  }
  EXPECT_EQ(1, created);

  EXPECT_EQ(ARES_SUCCESS, ares_reinit_after_restore(channel_));

  QueryResult result;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &result, NULL);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_EQ(2, created);
}

INSTANTIATE_TEST_SUITE_P(AddressFamilies, MockUDPStayOpenTest,
                         ::testing::ValuesIn(ares::test::families),
                         PrintFamily);

TEST_P(MockUDPChannelTest, CancelInDestroyCallbackNoUseAfterFree) {
  CancelInCbData data;
  data.channel = channel_;
  data.done    = false;
  data.cbs     = 0;

  /* Left unanswered, so both are still pending when the channel goes down. */
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, CancelChannelCallback, &data,
                              NULL));
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "www.example.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, CancelChannelCallback, &data,
                              NULL));
  /* Without this the test can pass vacuously if a query failed to start. */
  EXPECT_EQ(2, ares_queue_active_queries(channel_));

  ares_destroy(channel_);
  channel_ = nullptr; /* destroyed here, don't let the fixture repeat it */

  EXPECT_TRUE(data.done);
  /* Every query must be notified exactly once. */
  EXPECT_EQ((size_t)2, data.cbs);
}

// The tests below use the tries=1 fixtures defined above, MockUDPSingleTryTest
// and MockTCPSingleTryStayOpenTest: the first failure ends the query outright
// instead of retrying it, which is what drives execution into end_query()'s
// synchronous (requeue==NULL) branch.
//

// Connection-teardown route into the synchronous branch.  A malformed reply
// makes process_answer() return EBADRESP, so handle_conn_error() tears the
// connection down and ares_close_connection() requeues its queries with a NULL
// requeue; with tries=1 the query is ended right there.  CVE-2026-33630 fixed
// the deferred flush path only, so this one still double-freed.  It runs over
// TCP because an unparsable UDP datagram is dropped instead of tearing the
// connection down (see UnattributableMalformedDatagramDropped).
TEST_P(MockTCPSingleTryStayOpenTest, CancelInCallbackConnTeardownNoDoubleFree)
{
  /* Too short to be a DNS header, so it fails to parse. */
  std::vector<byte> malformed = {0x00, 0x00, 0x00, 0x00};
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReplyData(&server_, malformed));

  CancelInCbData data;
  data.channel  = channel_;
  data.done     = false;
  data.cbs      = 0;
  data.status   = ARES_SUCCESS;
  data.timeouts = 0;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    CancelChannelCallback, &data, NULL);
  Process();
  EXPECT_TRUE(data.done);
  /* Ended by the teardown, not by a timeout */
  EXPECT_EQ((size_t)1, data.cbs);
  EXPECT_EQ(ARES_EBADRESP, data.status);
  EXPECT_EQ((size_t)0, data.timeouts);
}

// Server-removal route into the same synchronous branch, which the
// connection-teardown test above does not cover.  Reconfiguring the server list
// destroys the servers that are gone, and ares_close_sockets() closes their
// connections with a NULL requeue -- a second way to reach end_query() with the
// query still linked.  No Process() call is needed: the query is attached to a
// connection by ares_query_dnsrec() itself, and nothing has replied to it.
TEST_P(MockUDPSingleTryTest, CancelInCallbackServerRemovalNoDoubleFree) {
  CancelInCbData data;
  data.channel = channel_;
  data.done    = false;
  data.cbs     = 0;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    CancelChannelCallback, &data, NULL);

  /* Drops the server the in-flight query is attached to. */
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_servers_csv(channel_, ARES_TEST_DEAD_SERVER));
  EXPECT_TRUE(data.done);
}

// ares_send_query_int() calls handle_conn_error() on a retryable write failure
// and then keeps using its own query.  That teardown requeues the *other*
// queries on the connection, and with tries=1 they are ended outright; if one
// of their callbacks reentrantly cancels the channel, this query is freed too
// -- it is still linked in all_queries, having only joined
// conn->queries_to_conn on the success path further down.  Using it afterwards
// is a use-after-free.
//
// The first query is left unanswered so it stays on the connection, then the
// next write is made to fail with ECONNREFUSED so the second query takes the
// error path while the first is still attached.
//
// Note this is masked on code that has not fixed the end_query() double-free:
// that aborts inside handle_conn_error() before control returns here.
TEST_P(MockUDPSingleTryTest, CancelInSiblingCallbackConnErrorNoUseAfterFree) {
  CancelInCbData data;
  static ares_socket_functions sock_funcs;
  memset(&sock_funcs, 0, sizeof(sock_funcs));
  sock_funcs.asendv = ares_sendv_fail;
  ares_set_socket_functions(channel_, &sock_funcs, NULL);

  data.channel = channel_;
  data.done    = false;
  data.cbs     = 0;

  /* No reply configured for this one, so it stays attached to the connection. */
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    CancelChannelCallback, &data, NULL);

  LibraryTest::SetFailSend();

  QueryResult result;
  ares_query_dnsrec(channel_, "www.example.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &result, NULL);

  /* The write failure above tears the connection down, which ends the first
   * query.  Its callback cancels the channel. */
  EXPECT_TRUE(data.done);
  EXPECT_EQ((size_t)1, data.cbs);
  /* Callbacks no longer run in the middle of the send: the first query's
   * callback runs only once ares_query_dnsrec() unwinds, by which time the
   * sibling has ended on its own failed write.  The cancel finds nothing
   * left to cancel. */
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ECONNREFUSED, result.status_);
}

// The socket-state callback -- registered with ARES_OPT_SOCK_STATE_CB, the
// usual way c-ares is driven from an event loop -- used to be dispatched from
// the middle of opening a connection, and ares_open_connection() keeps using
// that connection afterwards.  A reentrant ares_cancel() from the callback
// frees both the connection (through the idle sweep) and the in-flight query,
// leaving the library using either.
struct SockStateCancelData {
  ares_channel_t *channel;
  size_t          calls;
};

static void SockStateCancelCallback(void *data, ares_socket_t socket_fd,
                                    int readable, int writable)
{
  SockStateCancelData *d = static_cast<SockStateCancelData *>(data);
  (void)socket_fd;
  (void)readable;
  (void)writable;
  d->calls++;
  // Reentrant cancel from the socket-state notification.
  if (d->channel != nullptr) {
    ares_cancel(d->channel);
  }
}

TEST_F(LibraryTest, CancelInSockStateCallbackNoUseAfterFree) {
  SockStateCancelData data;
  ares_channel_t     *chan = nullptr;
  struct ares_options opts;
  int                 optmask = 0;

  data.channel = nullptr;
  data.calls   = 0;

  memset(&opts, 0, sizeof(opts));
  opts.sock_state_cb      = SockStateCancelCallback;
  opts.sock_state_cb_data = &data;
  optmask                 = ARES_OPT_SOCK_STATE_CB;

  EXPECT_EQ(ARES_SUCCESS, ares_init_options(&chan, &opts, optmask));
  ASSERT_NE(nullptr, chan);
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(chan, ARES_TEST_DEAD_SERVER));

  /* Armed only now, so channel setup itself does not cancel. */
  data.channel = chan;

  QueryResult result;
  ares_query_dnsrec(chan, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &result, NULL);

  /* Opening the connection notifies, the notification cancels, and the
   * library must still be able to finish -- and the lookup must actually be
   * cancelled rather than the cancel quietly doing nothing. */
  EXPECT_GT(data.calls, (size_t)0);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ECANCELLED, result.status_);

  data.channel = nullptr; /* don't cancel from teardown notifications */
  ares_destroy(chan);
}

// Deferring the notification must not reorder it past the close of the
// descriptor it names.  An event loop is told "stop watching fd N"; if fd N is
// already closed by then, the number can have been handed to something else --
// including to application code running from a deferred query callback -- and
// the application ends up setting and clearing interest in a descriptor it now
// owns for another purpose.
//
// The invariant is checked directly: while the callback naming the descriptor
// runs, that descriptor must still be open.
#ifndef _WIN32
struct SockStateCloseOrderData {
  size_t closes_seen;
  size_t closed_while_already_shut;
};

static void SockStateCloseOrderCallback(void *data, ares_socket_t socket_fd,
                                        int readable, int writable)
{
  SockStateCloseOrderData *d = static_cast<SockStateCloseOrderData *>(data);
  if (readable || writable) {
    return;
  }
  d->closes_seen++;
  // F_GETFD on a closed descriptor fails with EBADF.  c-ares must not have
  // closed it yet at this point.
  if (fcntl(static_cast<int>(socket_fd), F_GETFD) == -1 && errno == EBADF) {
    d->closed_while_already_shut++;
  }
}

TEST_F(LibraryTest, SockStateCloseIsReportedBeforeDescriptorCloses) {
  SockStateCloseOrderData data;
  ares_channel_t         *chan = nullptr;
  struct ares_options     opts;

  data.closes_seen               = 0;
  data.closed_while_already_shut = 0;

  memset(&opts, 0, sizeof(opts));
  opts.sock_state_cb      = SockStateCloseOrderCallback;
  opts.sock_state_cb_data = &data;

  EXPECT_EQ(ARES_SUCCESS,
            ares_init_options(&chan, &opts, ARES_OPT_SOCK_STATE_CB));
  ASSERT_NE(nullptr, chan);
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(chan, ARES_TEST_DEAD_SERVER));

  QueryResult result;
  ares_query_dnsrec(chan, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &result, NULL);
  ares_destroy(chan);

  EXPECT_GT(data.closes_seen, (size_t)0);
  EXPECT_EQ((size_t)0, data.closed_while_already_shut)
    << "the application was told to stop watching a descriptor c-ares had "
       "already closed";
}
#endif

// Reconfiguring the servers from an I/O hook frees the server and its
// connection while the library is still holding both.  Deferred reclamation is
// what makes these safe: the objects are unlinked from every lookup structure
// immediately, so nothing can find them, but their memory survives until the
// outermost call unwinds.  Without it these are heap-use-after-free in
// ares_conn_connect() and handle_conn_error() respectively.
//
// This is the class behind CVE-2025-31498 and CVE-2025-62408 -- a connection
// cleaned up while a caller further up the stack still held it.
struct ReconfigureFromHookData {
  ares_channel_t *channel;
  bool            done;
  int             status;
};

static int ReconfigureConfigureCallback(ares_socket_t fd, int type, void *data)
{
  ReconfigureFromHookData *d = static_cast<ReconfigureFromHookData *>(data);
  (void)fd;
  (void)type;
  // Frees the server this connection is being opened for.
  ares_set_servers_csv(d->channel, ARES_TEST_DEAD_SERVER2);
  return 0;
}

static void ReconfigureFromHookCallback(void *arg, ares_status_t status,
                                        size_t                   timeouts,
                                        const ares_dns_record_t *dnsrec)
{
  ReconfigureFromHookData *d = static_cast<ReconfigureFromHookData *>(arg);
  (void)timeouts;
  (void)dnsrec;
  d->done   = true;
  d->status = static_cast<int>(status);
}

TEST_F(LibraryTest, ReconfigureInConfigureHookNoUseAfterFree) {
  ares_channel_t         *chan = nullptr;
  struct ares_options     opts;
  int                     optmask = 0;
  ReconfigureFromHookData data;

  memset(&opts, 0, sizeof(opts));
  opts.tries  = 1;
  optmask    |= ARES_OPT_TRIES;
  opts.flags  = ARES_FLAG_NOSEARCH;
  optmask    |= ARES_OPT_FLAGS;

  EXPECT_EQ(ARES_SUCCESS, ares_init_options(&chan, &opts, optmask));
  ASSERT_NE(nullptr, chan);
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(chan, ARES_TEST_DEAD_SERVER));

  data.channel = chan;
  data.done    = false;
  data.status  = ARES_SUCCESS;
  ares_set_socket_configure_callback(chan, ReconfigureConfigureCallback, &data);

  ares_query_dnsrec(chan, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    ReconfigureFromHookCallback, &data, NULL);

  // Must complete rather than be stranded -- every exit from the send path
  // either enqueues the query or ends it.
  EXPECT_TRUE(data.done);
  EXPECT_EQ((size_t)0, ares_queue_active_queries(chan));
  ares_destroy(chan);
}

// Reconfiguring the servers from the application's own send function.  The
// write itself goes through: the send function reports every byte sent.  But
// the reconfiguration has already closed the connection being written to and
// removed its server, so the query must be moved to the new configuration
// rather than attached to the closed connection -- where it would sit on a
// list that is freed once the call unwinds, in flight on no socket.
struct ReconfigureFromSendData {
  ares_channel_t *channel;
  bool            done;
  int             status;
};

static ares_ssize_t ReconfigureSendv(ares_socket_t fd, const struct iovec *iov,
                                     int iovcnt, void *user_data)
{
  ReconfigureFromSendData *d =
    static_cast<ReconfigureFromSendData *>(user_data);
  ares_ssize_t len = 0;
  (void)fd;
  for (int i = 0; i < iovcnt; i++) {
    len += static_cast<ares_ssize_t>(iov[i].iov_len);
  }
  // Frees the server this connection belongs to.  Reconfiguring to the same
  // list again is a no-op, so the retry is written normally.
  ares_set_servers_csv(d->channel, ARES_TEST_DEAD_SERVER2);
  return len;
}

static void ReconfigureFromSendCallback(void *arg, ares_status_t status,
                                        size_t                   timeouts,
                                        const ares_dns_record_t *dnsrec)
{
  ReconfigureFromSendData *d = static_cast<ReconfigureFromSendData *>(arg);
  (void)timeouts;
  (void)dnsrec;
  d->done   = true;
  d->status = static_cast<int>(status);
}

TEST_F(LibraryTest, ReconfigureInSuccessfulSendNoUseAfterFree) {
  ares_channel_t         *chan = nullptr;
  struct ares_options     opts;
  int                     optmask = 0;
  ares_socket_functions   funcs;
  ReconfigureFromSendData data;
  ares_socket_t           socks[ARES_GETSOCK_MAXNUM];

  memset(&opts, 0, sizeof(opts));
  opts.flags  = ARES_FLAG_NOSEARCH;
  optmask    |= ARES_OPT_FLAGS;

  EXPECT_EQ(ARES_SUCCESS, ares_init_options(&chan, &opts, optmask));
  ASSERT_NE(nullptr, chan);
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(chan, ARES_TEST_DEAD_SERVER));

  data.channel = chan;
  data.done    = false;
  data.status  = ARES_SUCCESS;
  memset(&funcs, 0, sizeof(funcs));
  funcs.asendv = ReconfigureSendv;
  ares_set_socket_functions(chan, &funcs, &data);

  ares_query_dnsrec(chan, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    ReconfigureFromSendCallback, &data, NULL);

  // Moved to the new server and written there, so it is in flight on a
  // socket the application can watch.
  EXPECT_FALSE(data.done);
  EXPECT_EQ((size_t)1, ares_queue_active_queries(chan));
  EXPECT_NE(0, ares_getsock(chan, socks, ARES_GETSOCK_MAXNUM));

  ares_cancel(chan);
  EXPECT_TRUE(data.done);
  EXPECT_EQ(ARES_ECANCELLED, data.status);
  EXPECT_EQ((size_t)0, ares_queue_active_queries(chan));
  ares_destroy(chan);
}

// The connection the send function tore down has already been reported as
// closed, and its descriptor closed or handed to that notification.  Nothing
// after the send may report socket state for it: doing so names
// ARES_SOCKET_BAD, a descriptor the application was never given.
struct BadSocketStateData {
  size_t calls;
  size_t bad;
};

static void BadSocketStateCallback(void *data, ares_socket_t socket_fd,
                                   int readable, int writable)
{
  BadSocketStateData *d = static_cast<BadSocketStateData *>(data);
  (void)readable;
  (void)writable;
  d->calls++;
  if (socket_fd == ARES_SOCKET_BAD) {
    d->bad++;
  }
}

TEST_F(LibraryTest, ReconfigureInSendReportsNoBadSocket) {
  ares_channel_t         *chan = nullptr;
  struct ares_options     opts;
  int                     optmask = 0;
  ares_socket_functions   funcs;
  ReconfigureFromSendData data;
  BadSocketStateData      sock;

  memset(&opts, 0, sizeof(opts));
  memset(&sock, 0, sizeof(sock));
  opts.flags               = ARES_FLAG_NOSEARCH;
  optmask                 |= ARES_OPT_FLAGS;
  opts.sock_state_cb       = BadSocketStateCallback;
  opts.sock_state_cb_data  = &sock;
  optmask                 |= ARES_OPT_SOCK_STATE_CB;

  EXPECT_EQ(ARES_SUCCESS, ares_init_options(&chan, &opts, optmask));
  ASSERT_NE(nullptr, chan);
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(chan, ARES_TEST_DEAD_SERVER));

  data.channel = chan;
  data.done    = false;
  data.status  = ARES_SUCCESS;
  memset(&funcs, 0, sizeof(funcs));
  funcs.asendv = ReconfigureSendv;
  ares_set_socket_functions(chan, &funcs, &data);

  ares_query_dnsrec(chan, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    ReconfigureFromSendCallback, &data, NULL);
  ares_cancel(chan);
  EXPECT_TRUE(data.done);

  EXPECT_NE((size_t)0, sock.calls);
  EXPECT_EQ((size_t)0, sock.bad);
  ares_destroy(chan);
}

// The same reconfiguration from the send function, reached through the
// deferred TCP write: ares_set_pending_write_cb() queues the write and the
// application later flushes it with ares_process_pending_write().  That flush
// is its own outermost library call, so the connection and server the
// reconfiguration closes must stay readable until it returns, and its walk of
// the server list must not step from a list node the reconfiguration freed.
// Covers both a send that reports success and one that fails.  A failure
// on the removed server must not be charged to the server that replaced it.
struct PendingWriteReconfigureData {
  ares_channel_t *channel;
  bool            reconfigure;
  bool            fail;
  bool            pending;
  size_t          done;
  size_t          server_failures;
};

static int PendingWriteConnect(ares_socket_t fd, const struct sockaddr *addr,
                               ares_socklen_t addrlen, void *user_data)
{
  (void)fd;
  (void)addr;
  (void)addrlen;
  (void)user_data;
  // Pretend the connection is in progress; the test signals it writable.
  return 0;
}

static ares_ssize_t PendingWriteSendv(ares_socket_t fd, const struct iovec *iov,
                                      int iovcnt, void *user_data)
{
  PendingWriteReconfigureData *d =
    static_cast<PendingWriteReconfigureData *>(user_data);
  ares_ssize_t len = 0;
  (void)fd;
  for (int i = 0; i < iovcnt; i++) {
    len += static_cast<ares_ssize_t>(iov[i].iov_len);
  }
  if (!d->reconfigure) {
    return len;
  }
  d->reconfigure = false;
  // Closes this connection and frees its server.
  ares_set_servers_csv(d->channel, ARES_TEST_DEAD_SERVER2);
  if (d->fail) {
#ifdef USE_WINSOCK
    WSASetLastError(WSAECONNREFUSED);
#else
    errno = ECONNREFUSED;
#endif
    return -1;
  }
  return len;
}

static void PendingWriteNotify(void *user_data)
{
  PendingWriteReconfigureData *d =
    static_cast<PendingWriteReconfigureData *>(user_data);
  d->pending = true;
}

static void PendingWriteServerState(const char *server_string,
                                    ares_bool_t success, int flags,
                                    void *user_data)
{
  PendingWriteReconfigureData *d =
    static_cast<PendingWriteReconfigureData *>(user_data);
  (void)server_string;
  (void)flags;
  if (!success) {
    d->server_failures++;
  }
}

static void PendingWriteCallback(void *arg, ares_status_t status,
                                 size_t                   timeouts,
                                 const ares_dns_record_t *dnsrec)
{
  PendingWriteReconfigureData *d =
    static_cast<PendingWriteReconfigureData *>(arg);
  (void)timeouts;
  (void)dnsrec;
  EXPECT_EQ(ARES_ECANCELLED, status);
  d->done++;
}

static void ReconfigureInPendingWrite(bool fail)
{
  ares_channel_t             *chan = nullptr;
  struct ares_options         opts;
  int                         optmask = 0;
  ares_socket_functions       funcs;
  PendingWriteReconfigureData data;
  ares_socket_t               socks[ARES_GETSOCK_MAXNUM];
  int                         bitmask;

  memset(&opts, 0, sizeof(opts));
  opts.flags  = ARES_FLAG_NOSEARCH | ARES_FLAG_USEVC;
  optmask    |= ARES_OPT_FLAGS;

  EXPECT_EQ(ARES_SUCCESS, ares_init_options(&chan, &opts, optmask));
  ASSERT_NE(nullptr, chan);
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(chan, ARES_TEST_DEAD_SERVER));

  data.channel         = chan;
  data.reconfigure     = false;
  data.fail            = fail;
  data.pending         = false;
  data.done            = 0;
  data.server_failures = 0;
  memset(&funcs, 0, sizeof(funcs));
  funcs.aconnect = PendingWriteConnect;
  funcs.asendv   = PendingWriteSendv;
  ares_set_socket_functions(chan, &funcs, &data);
  ares_set_pending_write_cb(chan, PendingWriteNotify, &data);
  ares_set_server_state_callback(chan, PendingWriteServerState, &data);

  // The first query opens the connection; its write waits for it to connect.
  ares_query_dnsrec(chan, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    PendingWriteCallback, &data, NULL);
  bitmask = ares_getsock(chan, socks, ARES_GETSOCK_MAXNUM);
  ASSERT_NE(0, ARES_GETSOCK_WRITABLE(bitmask, 0));

  // Report it connected, which writes the first query.
  ares_process_fd(chan, ARES_SOCKET_BAD, socks[0]);
  EXPECT_FALSE(data.pending);

  // Now connected, so the second query's write is deferred to the
  // application.
  ares_query_dnsrec(chan, "www.example.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    PendingWriteCallback, &data, NULL);
  EXPECT_TRUE(data.pending);

  data.reconfigure = true;
  ares_process_pending_write(chan);
  EXPECT_FALSE(data.reconfigure);

  // Both queries were moved to the new server, which has not failed.
  EXPECT_EQ((size_t)0, data.done);
  EXPECT_EQ((size_t)0, data.server_failures);
  EXPECT_EQ((size_t)2, ares_queue_active_queries(chan));

  ares_cancel(chan);
  EXPECT_EQ((size_t)2, data.done);
  EXPECT_EQ((size_t)0, ares_queue_active_queries(chan));
  ares_destroy(chan);
}

TEST_F(LibraryTest, ReconfigureInSuccessfulPendingWriteNoUseAfterFree) {
  ReconfigureInPendingWrite(false);
}

TEST_F(LibraryTest, ReconfigureInFailedPendingWriteNoUseAfterFree) {
  ReconfigureInPendingWrite(true);
}

// The pending-write callback is application code too, and runs once the query
// has been buffered on the connection.  Reconfiguring from it closes that
// connection, so the query must be requeued rather than attached to it.
static void PendingWriteReconfigureNotify(void *user_data)
{
  PendingWriteReconfigureData *d =
    static_cast<PendingWriteReconfigureData *>(user_data);
  d->pending = true;
  if (d->reconfigure) {
    d->reconfigure = false;
    // Closes the connection the query was just buffered on.
    ares_set_servers_csv(d->channel, ARES_TEST_DEAD_SERVER2);
  }
}

TEST_F(LibraryTest, ReconfigureInPendingWriteCallbackNoUseAfterFree) {
  ares_channel_t             *chan = nullptr;
  struct ares_options         opts;
  int                         optmask = 0;
  ares_socket_functions       funcs;
  PendingWriteReconfigureData data;
  ares_socket_t               socks[ARES_GETSOCK_MAXNUM];
  int                         bitmask;

  memset(&opts, 0, sizeof(opts));
  opts.flags  = ARES_FLAG_NOSEARCH | ARES_FLAG_USEVC;
  optmask    |= ARES_OPT_FLAGS;

  EXPECT_EQ(ARES_SUCCESS, ares_init_options(&chan, &opts, optmask));
  ASSERT_NE(nullptr, chan);
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(chan, ARES_TEST_DEAD_SERVER));

  data.channel         = chan;
  data.reconfigure     = false;
  data.fail            = false;
  data.pending         = false;
  data.done            = 0;
  data.server_failures = 0;
  memset(&funcs, 0, sizeof(funcs));
  funcs.aconnect = PendingWriteConnect;
  funcs.asendv   = PendingWriteSendv;
  ares_set_socket_functions(chan, &funcs, &data);
  ares_set_pending_write_cb(chan, PendingWriteReconfigureNotify, &data);

  // The first query opens the connection; its write waits for it to connect.
  ares_query_dnsrec(chan, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    PendingWriteCallback, &data, NULL);
  bitmask = ares_getsock(chan, socks, ARES_GETSOCK_MAXNUM);
  ASSERT_NE(0, ARES_GETSOCK_WRITABLE(bitmask, 0));

  // Report it connected, which writes the first query.
  ares_process_fd(chan, ARES_SOCKET_BAD, socks[0]);
  EXPECT_FALSE(data.pending);

  // Now connected, so the second query is buffered and the pending-write
  // callback runs, reconfiguring the servers.
  data.reconfigure = true;
  ares_query_dnsrec(chan, "www.example.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    PendingWriteCallback, &data, NULL);
  EXPECT_TRUE(data.pending);
  EXPECT_FALSE(data.reconfigure);

  // Both queries were moved to the new server.
  EXPECT_EQ((size_t)0, data.done);
  EXPECT_EQ((size_t)2, ares_queue_active_queries(chan));

  ares_cancel(chan);
  EXPECT_EQ((size_t)2, data.done);
  EXPECT_EQ((size_t)0, ares_queue_active_queries(chan));
  ares_destroy(chan);
}

// Fake socket functions, installed with ares_set_socket_functions_ex(), that
// never touch a real descriptor.  Each test arms one of them to reconfigure
// the servers part-way through c-ares's use of a connection, and they count
// every call that names ARES_SOCKET_BAD, which a closed connection must never
// pass to application code.
//
// Stream mode, for the DNS-over-TCP framing tests: when "stream" is set,
// FakeSockSendto() collects the queries c-ares writes in stream->sent, and each
// FakeSockRecvfrom() hands out the next queued chunk of stream->pending and
// reports EAGAIN once the chunks run out, so a test controls exactly which
// bytes of the stream each ares_process_fd() call sees.
struct FakeSockStream {
  std::vector<unsigned char> sent;
  std::vector<unsigned char> pending;
  std::vector<size_t>        chunks;
  std::vector<int>           statuses;
};

struct FakeSockData {
  ares_channel_t    *channel;
  ares_socket_t      next_fd;
  bool               tfo;
  bool               getsockname_fail_first;
  ares_socket_t      getsockname_last_fd;
  bool               getsockname_reconfigure;
  bool               recv_reconfigure;
  bool               recv_answer_then_reconfigure;
  bool               recv_answered;
  bool               recv_answer;
  bool               close_reconfigure;
  unsigned char      query[512];
  size_t             query_len;
  struct sockaddr_in peer;
  unsigned short     recv_port; /* network order; 0 reports the peer's port */
  bool               recv_no_port; /* report the peer's address with port 0 */
  size_t             recv_calls;
  bool               recv_refuse_after_answer;
  bool               recv_tcp_partial_then_close;
  size_t             recv_tcp_stage;
  size_t             query_callbacks;
  bool               cb_reconfigure_twice;
  size_t             cb_calls;
  size_t             close_calls;
  size_t             send_calls;
  bool               send_wouldblock_once;
  ares_socket_t      closed_fds[8];
  size_t             n_closed;
  bool               reuse_closed_fd;
  size_t             bad_fd_calls;
  size_t             sock_state_bad;
  bool               swap_on_close;
  bool               swap_done;
  const void        *swap_funcs;
  void              *swap_data;
  int                swap_status;
  bool               done;
  int                status;
  FakeSockStream    *stream; /* set: stream mode, see above */
};

static void FakeSockSetErrno(bool wouldblock)
{
#ifdef USE_WINSOCK
  WSASetLastError(wouldblock ? WSAEWOULDBLOCK : WSAENOTCONN);
#else
  errno = wouldblock ? EAGAIN : ENOTCONN;
#endif
}

static void FakeSockSetErrnoRefused(void)
{
#ifdef USE_WINSOCK
  WSASetLastError(WSAECONNREFUSED);
#else
  errno = ECONNREFUSED;
#endif
}

static ares_ssize_t FakeSockStreamRecv(FakeSockStream *s, void *buffer,
                                       size_t length)
{
  size_t len;
  if (s->chunks.empty()) {
    FakeSockSetErrno(true);
    return -1;
  }
  len = s->chunks.front();
  s->chunks.erase(s->chunks.begin());
  EXPECT_LE(len, length);
  EXPECT_LE(len, s->pending.size());
  memcpy(buffer, s->pending.data(), len);
  s->pending.erase(s->pending.begin(),
                   s->pending.begin() + static_cast<std::ptrdiff_t>(len));
  return static_cast<ares_ssize_t>(len);
}

static ares_socket_t FakeSockSocket(int domain, int type, int protocol,
                                    void *user_data)
{
  FakeSockData *d = static_cast<FakeSockData *>(user_data);
  (void)domain;
  (void)type;
  (void)protocol;
  if (d->reuse_closed_fd && d->n_closed > 0) {
    ares_socket_t fd = d->closed_fds[0];
    size_t        i;
    for (i = 1; i < d->n_closed; i++) {
      if (d->closed_fds[i] < fd) {
        fd = d->closed_fds[i];
      }
    }
    for (i = 0; i < d->n_closed; i++) {
      if (d->closed_fds[i] == fd) {
        d->closed_fds[i] = d->closed_fds[--d->n_closed];
        break;
      }
    }
    return fd;
  }
  return d->next_fd++;
}

static int FakeSockClose(ares_socket_t sock, void *user_data)
{
  FakeSockData *d = static_cast<FakeSockData *>(user_data);
  d->close_calls++;
  if (sock != ARES_SOCKET_BAD && d->n_closed < 8) {
    d->closed_fds[d->n_closed++] = sock;
  }
  if (sock == ARES_SOCKET_BAD) {
    d->bad_fd_calls++;
  }
  if (d->close_reconfigure) {
    d->close_reconfigure = false;
    // Frees the server this connection belonged to.
    ares_set_servers_csv(d->channel, ARES_TEST_DEAD_SERVER2);
  }
  return 0;
}

static int FakeSockSetsockopt(ares_socket_t sock, ares_socket_opt_t opt,
                              const void *val, ares_socklen_t val_size,
                              void *user_data)
{
  FakeSockData *d = static_cast<FakeSockData *>(user_data);
  (void)sock;
  (void)val;
  (void)val_size;
  if (opt == ARES_SOCKET_OPT_TCP_FASTOPEN && !d->tfo) {
    return -1;
  }
  return 0;
}

static int FakeSockConnect(ares_socket_t sock, const struct sockaddr *address,
                           ares_socklen_t address_len, unsigned int flags,
                           void *user_data)
{
  FakeSockData *d = static_cast<FakeSockData *>(user_data);
  (void)sock;
  (void)flags;
  if (address->sa_family == AF_INET && address_len >= sizeof(d->peer)) {
    memcpy(&d->peer, address, sizeof(d->peer));
  }
  return 0;
}

static ares_ssize_t FakeSockRecvfrom(ares_socket_t sock, void *buffer,
                                     size_t length, int flags,
                                     struct sockaddr *address,
                                     ares_socklen_t  *address_len,
                                     void            *user_data)
{
  FakeSockData *d = static_cast<FakeSockData *>(user_data);
  (void)flags;
  d->recv_calls++;
  if (sock == ARES_SOCKET_BAD) {
    d->bad_fd_calls++;
  }
  if (d->stream != NULL) {
    return FakeSockStreamRecv(d->stream, buffer, length);
  }
  if (d->recv_tcp_partial_then_close) {
    size_t frame_len;
    if (d->recv_tcp_stage > 0) {
      /* The peer has closed: every later read reports end of stream. */
      return 0;
    }
    d->recv_tcp_stage = 1;
        /* Deliver the first frame in the sent stream (2-byte length prefix plus
     * the message) as an answer, with the first bytes of the second frame
     * appended; the rest of the second frame never arrives. */
    frame_len = 2 + (((size_t)d->query[0] << 8) | (size_t)d->query[1]);
    if (d->query_len < frame_len + 4 || length < frame_len + 4) {
      FakeSockSetErrno(true);
      return -1;
    }
    memcpy(buffer, d->query, frame_len + 4);
    static_cast<unsigned char *>(buffer)[4] |= 0x80; /* QR */
    if (address != NULL && address_len != NULL &&
        *address_len >= (ares_socklen_t)sizeof(d->peer)) {
      memcpy(address, &d->peer, sizeof(d->peer));
      *address_len = sizeof(d->peer);
    }
    return static_cast<ares_ssize_t>(frame_len + 4);
  }
  if (d->recv_refuse_after_answer && !d->recv_answer) {
    /* Answer the first buffered query (recv_answer lets the generic answer
     * path below run), then report ECONNREFUSED in the same pass.  The
     * deferred error must be applied after the answer callback runs, not
     * swallowed by read_answers()'s "drained" status. */
    FakeSockSetErrnoRefused();
    return -1;
  }
  if (d->query_len < 12 || length < d->query_len) {
    FakeSockSetErrno(true);
    return -1;
  }
  if (d->recv_answer_then_reconfigure) {
    // Answer first; reconfigure on the next call, which has nothing to read.
    if (d->recv_answered) {
      d->recv_answer_then_reconfigure = false;
      ares_set_servers_csv(d->channel, ARES_TEST_DEAD_SERVER2);
      FakeSockSetErrno(true);
      return -1;
    }
    d->recv_answered = true;
  } else if (d->recv_reconfigure) {
    d->recv_reconfigure = false;
    // Frees the server this connection belongs to.
    ares_set_servers_csv(d->channel, ARES_TEST_DEAD_SERVER2);
  } else if (d->recv_answer) {
    d->recv_answer = false;
  } else {
    FakeSockSetErrno(true);
    return -1;
  }
  // Answer the query: the same message with QR set, no records.
  memcpy(buffer, d->query, d->query_len);
  static_cast<unsigned char *>(buffer)[2] |= 0x80;
  if (address != NULL && address_len != NULL &&
      *address_len >= (ares_socklen_t)sizeof(d->peer)) {
    memcpy(address, &d->peer, sizeof(d->peer));
    if (d->recv_no_port) {
      reinterpret_cast<struct sockaddr_in *>(address)->sin_port = 0;
    } else if (d->recv_port != 0) {
      reinterpret_cast<struct sockaddr_in *>(address)->sin_port = d->recv_port;
    }
    *address_len = sizeof(d->peer);
  }
  return static_cast<ares_ssize_t>(d->query_len);
}

static ares_ssize_t FakeSockSendto(ares_socket_t sock, const void *buffer,
                                   size_t length, int flags,
                                   const struct sockaddr *address,
                                   ares_socklen_t address_len, void *user_data)
{
  FakeSockData *d = static_cast<FakeSockData *>(user_data);
  (void)flags;
  (void)address;
  (void)address_len;
  d->send_calls++;
  if (sock == ARES_SOCKET_BAD) {
    d->bad_fd_calls++;
  }
  if (d->stream != NULL) {
    const unsigned char *b = static_cast<const unsigned char *>(buffer);
    d->stream->sent.insert(d->stream->sent.end(), b, b + length);
    return static_cast<ares_ssize_t>(length);
  }
  if (d->send_wouldblock_once) {
    d->send_wouldblock_once = false;
    FakeSockSetErrno(true);
    return -1;
  }
  if (d->recv_tcp_partial_then_close) {
    /* TCP: keep every frame written on the connection, in order. */
    if (d->query_len + length <= sizeof(d->query)) {
      memcpy(d->query + d->query_len, buffer, length);
      d->query_len += length;
    }
  } else if (length <= sizeof(d->query)) {
    memcpy(d->query, buffer, length);
    d->query_len = length;
  }
  return static_cast<ares_ssize_t>(length);
}

static int FakeSockGetsockname(ares_socket_t sock, struct sockaddr *address,
                               ares_socklen_t *address_len, void *user_data)
{
  FakeSockData      *d = static_cast<FakeSockData *>(user_data);
  struct sockaddr_in sin;
  if (sock == ARES_SOCKET_BAD) {
    d->bad_fd_calls++;
  }
  // As during TCP Fast Open, before the first write has connected.
  if (d->getsockname_fail_first && sock != d->getsockname_last_fd) {
    d->getsockname_last_fd = sock;
    FakeSockSetErrno(false);
    return -1;
  }
  if (d->getsockname_reconfigure) {
    d->getsockname_reconfigure = false;
    // Frees the server this connection belongs to.
    ares_set_servers_csv(d->channel, ARES_TEST_DEAD_SERVER2);
  }
  if (*address_len < (ares_socklen_t)sizeof(sin)) {
    FakeSockSetErrno(false);
    return -1;
  }
  memset(&sin, 0, sizeof(sin));
  sin.sin_family      = AF_INET;
  sin.sin_port        = htons(40000);
  sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  memcpy(address, &sin, sizeof(sin));
  *address_len = sizeof(sin);
  return 0;
}

static void FakeSockStateCallback(void *data, ares_socket_t socket_fd,
                                  int readable, int writable)
{
  FakeSockData *d = static_cast<FakeSockData *>(data);
  if (socket_fd == ARES_SOCKET_BAD) {
    d->sock_state_bad++;
  }
  if (!readable && !writable && d->swap_on_close && !d->swap_done) {
    d->swap_done = true;
    d->swap_status = ares_set_socket_functions_ex(
      d->channel,
      static_cast<const struct ares_socket_functions_ex *>(d->swap_funcs),
      d->swap_data);
  }
}

static void FakeSockQueryCallback(void *arg, ares_status_t status,
                                  size_t                   timeouts,
                                  const ares_dns_record_t *dnsrec)
{
  FakeSockData *d = static_cast<FakeSockData *>(arg);
  (void)timeouts;
  (void)dnsrec;
  d->query_callbacks++;
  d->done   = true;
  d->status = static_cast<int>(status);
}

static void FakeSockReconfigureCallback(void *arg, ares_status_t status,
                                        size_t                   timeouts,
                                        const ares_dns_record_t *dnsrec)
{
  FakeSockData *d = static_cast<FakeSockData *>(arg);
  (void)status;
  (void)timeouts;
  (void)dnsrec;
  d->cb_calls++;
  if (d->cb_reconfigure_twice && d->cb_calls == 1) {
    /* Move the remaining query twice: the first move tears down the
     * connection that reported the deferred error, and the second tears
     * down the connection the first move created. */
    ares_set_servers_csv(d->channel, ARES_TEST_DEAD_SERVER2);
    ares_set_servers_csv(d->channel, ARES_TEST_DEAD_SERVER3);
  }
}

static void FakeSockMakeFuncs(struct ares_socket_functions_ex *funcs,
                              unsigned int                     flags)
{
  memset(funcs, 0, sizeof(*funcs));
  funcs->version      = 1;
  funcs->flags        = flags;
  funcs->asocket      = FakeSockSocket;
  funcs->aclose       = FakeSockClose;
  funcs->asetsockopt  = FakeSockSetsockopt;
  funcs->aconnect     = FakeSockConnect;
  funcs->arecvfrom    = FakeSockRecvfrom;
  funcs->asendto      = FakeSockSendto;
  funcs->agetsockname = FakeSockGetsockname;
}

static void FakeSockInit(ares_channel_t **chan, FakeSockData *data,
                         int extra_flags, unsigned int sockfunc_flags,
                         bool sock_state = true, int tries = 0)
{
  struct ares_options             opts;
  int                             optmask = 0;
  struct ares_socket_functions_ex funcs;

  memset(&opts, 0, sizeof(opts));
  opts.flags  = ARES_FLAG_NOSEARCH | extra_flags;
  optmask    |= ARES_OPT_FLAGS;
  // A socket-state callback defers the close of a connection's descriptor
  // until the outermost call unwinds; without one it is closed inline.
  if (sock_state) {
    opts.sock_state_cb       = FakeSockStateCallback;
    opts.sock_state_cb_data  = data;
    optmask                 |= ARES_OPT_SOCK_STATE_CB;
  }
  if (tries > 0) {
    opts.tries  = tries;
    optmask    |= ARES_OPT_TRIES;
  }
  ASSERT_EQ(ARES_SUCCESS, ares_init_options(chan, &opts, optmask));
  ASSERT_NE(nullptr, *chan);
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(*chan, ARES_TEST_DEAD_SERVER));

  data->channel             = *chan;
  data->next_fd             = 100;
  data->getsockname_last_fd = ARES_SOCKET_BAD;

  FakeSockMakeFuncs(&funcs, sockfunc_flags);
  EXPECT_EQ(ARES_SUCCESS, ares_set_socket_functions_ex(*chan, &funcs, data));
}

TEST_F(LibraryTest, SocketFunctionsSwapFreshChannelAndRefuseInUse)
{
  ares_channel_t                 *chan = nullptr;
  FakeSockData                    a;
  FakeSockData                    b;
  struct ares_socket_functions_ex funcs;

  memset(&a, 0, sizeof(a));
  memset(&b, 0, sizeof(b));
  FakeSockInit(&chan, &a, 0, 0);
  b.channel = chan;
  b.next_fd = 200;

  /* Swapping on a fresh channel works, and the new functions are used. */
  FakeSockMakeFuncs(&funcs, 0);
  EXPECT_EQ(ARES_SUCCESS, ares_set_socket_functions_ex(chan, &funcs, &b));

  ares_query_dnsrec(chan, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    FakeSockQueryCallback, &b, NULL);
  EXPECT_FALSE(b.done);
  EXPECT_GT(ares_queue_active_queries(chan), (size_t)0);
  EXPECT_GT(b.next_fd, (ares_socket_t)200);
  EXPECT_GT(b.send_calls, (size_t)0);

  /* Swapping while a query is outstanding is refused. */
  EXPECT_EQ(ARES_EFORMERR, ares_set_socket_functions_ex(chan, &funcs, &a));

  ares_cancel(chan);
  EXPECT_TRUE(b.done);
  EXPECT_EQ(ARES_ECANCELLED, b.status);
  ares_destroy(chan);

  EXPECT_GT(b.close_calls, (size_t)0);
  EXPECT_EQ((size_t)0, a.close_calls);
  EXPECT_EQ((size_t)0, a.send_calls);
  EXPECT_EQ((ares_socket_t)100, a.next_fd);
}

TEST_F(LibraryTest, SocketFunctionsRefusedWithIdleConnection)
{
  ares_channel_t                 *chan = nullptr;
  FakeSockData                    a;
  FakeSockData                    b;
  struct ares_socket_functions_ex funcs;

  memset(&a, 0, sizeof(a));
  memset(&b, 0, sizeof(b));
  FakeSockInit(&chan, &a, ARES_FLAG_STAYOPEN, 0);
  b.channel = chan;
  b.next_fd = 200;

  ares_query_dnsrec(chan, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    FakeSockQueryCallback, &a, NULL);
  ares_cancel(chan);
  EXPECT_TRUE(a.done);
  EXPECT_EQ((size_t)0, ares_queue_active_queries(chan));

  /* No query is left, but STAYOPEN keeps the connection, and its
   * descriptor came from a's asocket, so the swap is still refused. */
  EXPECT_EQ((size_t)0, a.close_calls);
  FakeSockMakeFuncs(&funcs, 0);
  EXPECT_EQ(ARES_EFORMERR, ares_set_socket_functions_ex(chan, &funcs, &b));

  ares_destroy(chan);

  EXPECT_GT(a.close_calls, (size_t)0);
  EXPECT_EQ((size_t)0, b.close_calls);
}

TEST_F(LibraryTest, SocketFunctionsRefusedUntilDeferredClose)
{
  ares_channel_t                 *chan = nullptr;
  FakeSockData                    a;
  FakeSockData                    b;
  struct ares_socket_functions_ex funcs;

  memset(&a, 0, sizeof(a));
  memset(&b, 0, sizeof(b));
  FakeSockInit(&chan, &a, 0, 0);
  b.channel = chan;
  b.next_fd = 200;
  FakeSockMakeFuncs(&funcs, 0);
  a.swap_on_close = true;
  a.swap_funcs    = &funcs;
  a.swap_data     = &b;

  ares_query_dnsrec(chan, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    FakeSockQueryCallback, &a, NULL);
  EXPECT_FALSE(a.done);

  // Cancelling closes the idle connection.  Its close notification runs while
  // the descriptor is still open, so a swap requested from it must be refused
  // and the old implementation must close its own descriptor.
  ares_cancel(chan);
  EXPECT_TRUE(a.done);
  EXPECT_EQ(ARES_ECANCELLED, a.status);
  EXPECT_TRUE(a.swap_done);
  EXPECT_EQ(ARES_EFORMERR, a.swap_status);
  EXPECT_GT(a.close_calls, (size_t)0);
  EXPECT_EQ((size_t)0, b.close_calls);

  ares_destroy(chan);
  EXPECT_EQ((size_t)0, b.close_calls);
}

// A lookup callback that removes the server every other lookup is sent to,
// which closes their connection, and then tries to replace the socket
// functions.  Only the first call removes the server.
struct SockSwapInCallbackData {
  ares_channel_t                 *channel;
  FakeSockData                    next; /* user data of the new functions */
  struct ares_socket_functions_ex funcs;
  std::vector<int>                swap_status;
};

static void SockSwapInCallback(void *arg, ares_status_t status, size_t timeouts,
                               const ares_dns_record_t *dnsrec)
{
  SockSwapInCallbackData *d = static_cast<SockSwapInCallbackData *>(arg);
  (void)status;
  (void)timeouts;
  (void)dnsrec;
  if (d->swap_status.empty()) {
    EXPECT_EQ(ARES_SUCCESS,
              ares_set_servers_csv(d->channel, ARES_TEST_DEAD_SERVER2));
  }
  d->swap_status.push_back(
    ares_set_socket_functions_ex(d->channel, &d->funcs, &d->next));
}

// No socket-state callback, so closing a connection closes its descriptor at
// once and only the outstanding lookups can refuse the swap.
static void SockSwapInCallbackInit(SockSwapInCallbackData *d,
                                   FakeSockData *data, int tries)
{
  memset(data, 0, sizeof(*data));
  memset(&d->next, 0, sizeof(d->next));
  d->next.next_fd = 200;
  FakeSockMakeFuncs(&d->funcs, 0);
  FakeSockInit(&d->channel, data, 0, 0, false, tries);
}

// The removed server was the only try of the other lookup, so it has ended,
// but its callback has not run yet.  The swap is refused until the last
// callback, which has no other lookup to wait for.
TEST_F(LibraryTest, SocketFunctionsRefusedUntilLastCallback)
{
  FakeSockData           data;
  SockSwapInCallbackData swap;

  SockSwapInCallbackInit(&swap, &data, 1);
  ares_query_dnsrec(swap.channel, "a.example", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    SockSwapInCallback, &swap, NULL);
  ares_query_dnsrec(swap.channel, "b.example", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    SockSwapInCallback, &swap, NULL);

  data.recv_answer = true;
  ares_process_fd(swap.channel, 100, ARES_SOCKET_BAD);

  EXPECT_EQ(std::vector<int>({ ARES_EFORMERR, ARES_SUCCESS }),
            swap.swap_status);
  EXPECT_EQ((size_t)1, data.close_calls);

  ares_destroy(swap.channel);
  EXPECT_EQ((size_t)0, swap.next.close_calls);
}

// The query of the other lookup has ended with a step still to run, so the
// lookup is outstanding without a query on the wire.
TEST_F(LibraryTest, SocketFunctionsRefusedWithStepToRun)
{
  FakeSockData               data;
  SockSwapInCallbackData     swap;
  struct ares_addrinfo_hints hints;
  AddrInfoResult             other;

  SockSwapInCallbackInit(&swap, &data, 1);
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  hints.ai_flags  = ARES_AI_NOSORT;
  ares_getaddrinfo(swap.channel, "b.example.", NULL, &hints, AddrInfoCallback,
                   &other);
  ares_query_dnsrec(swap.channel, "a.example", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    SockSwapInCallback, &swap, NULL);

  data.recv_answer = true;
  ares_process_fd(swap.channel, 100, ARES_SOCKET_BAD);

  EXPECT_EQ(std::vector<int>({ ARES_EFORMERR }), swap.swap_status);
  EXPECT_TRUE(other.done_);

  ares_destroy(swap.channel);
  EXPECT_EQ((size_t)0, swap.next.close_calls);
}

// The other lookup has tries left, so removing its server makes it wait to be
// sent again to the new one.
TEST_F(LibraryTest, SocketFunctionsRefusedWithRetryPending)
{
  FakeSockData           data;
  SockSwapInCallbackData swap;
  QueryResult            other;

  SockSwapInCallbackInit(&swap, &data, 0);
  ares_query_dnsrec(swap.channel, "b.example", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &other, NULL);
  ares_query_dnsrec(swap.channel, "a.example", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    SockSwapInCallback, &swap, NULL);
  EXPECT_EQ((size_t)2, data.send_calls);

  data.recv_answer = true;
  ares_process_fd(swap.channel, 100, ARES_SOCKET_BAD);

  EXPECT_EQ(std::vector<int>({ ARES_EFORMERR }), swap.swap_status);
  /* The retry went out through the functions still installed */
  EXPECT_FALSE(other.done_);
  EXPECT_EQ((size_t)3, data.send_calls);
  EXPECT_EQ((size_t)0, swap.next.send_calls);

  ares_destroy(swap.channel);
  EXPECT_TRUE(other.done_);
  EXPECT_EQ((size_t)0, swap.next.close_calls);
}

struct LegacySockCounts {
  unsigned int asocket;
  unsigned int aclose;
  unsigned int aconnect;
  unsigned int arecvfrom;
  unsigned int asendv;
};

static ares_socket_t LegacySockAsocket(int domain, int type, int protocol,
                                       void *user_data)
{
  LegacySockCounts *counts = static_cast<LegacySockCounts *>(user_data);
  (void)domain;
  (void)type;
  (void)protocol;
  counts->asocket++;
  return ARES_SOCKET_BAD;
}

static int LegacySockAclose(ares_socket_t sock, void *user_data)
{
  LegacySockCounts *counts = static_cast<LegacySockCounts *>(user_data);
  (void)sock;
  counts->aclose++;
  return 0;
}

static int LegacySockAconnect(ares_socket_t          sock,
                              const struct sockaddr *address,
                              ares_socklen_t address_len, void *user_data)
{
  LegacySockCounts *counts = static_cast<LegacySockCounts *>(user_data);
  (void)sock;
  (void)address;
  (void)address_len;
  counts->aconnect++;
  return 0;
}

static ares_ssize_t LegacySockArecvfrom(ares_socket_t sock, void *buffer,
                                        size_t length, int flags,
                                        struct sockaddr *address,
                                        ares_socklen_t  *address_len,
                                        void            *user_data)
{
  LegacySockCounts *counts = static_cast<LegacySockCounts *>(user_data);
  (void)sock;
  (void)buffer;
  (void)length;
  (void)flags;
  (void)address;
  (void)address_len;
  counts->arecvfrom++;
  FakeSockSetErrno(true);
  return -1;
}

static ares_ssize_t LegacySockAsendv(ares_socket_t       sock,
                                     const struct iovec *data, int len,
                                     void *user_data)
{
  LegacySockCounts *counts = static_cast<LegacySockCounts *>(user_data);
  (void)sock;
  (void)data;
  (void)len;
  counts->asendv++;
  FakeSockSetErrno(true);
  return -1;
}

TEST_F(LibraryTest, LegacySocketFunctionsNoOpWhileInUse)
{
  ares_channel_t              *chan = nullptr;
  FakeSockData                 a;
  struct LegacySockCounts      counts;
  struct ares_socket_functions legacy;

  memset(&a, 0, sizeof(a));
  memset(&counts, 0, sizeof(counts));
  FakeSockInit(&chan, &a, 0, 0);

  memset(&legacy, 0, sizeof(legacy));
  legacy.asocket   = LegacySockAsocket;
  legacy.aclose    = LegacySockAclose;
  legacy.aconnect  = LegacySockAconnect;
  legacy.arecvfrom = LegacySockArecvfrom;
  legacy.asendv    = LegacySockAsendv;

  ares_query_dnsrec(chan, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    FakeSockQueryCallback, &a, NULL);
  EXPECT_FALSE(a.done);

  ares_set_socket_functions(chan, &legacy, &counts);

  ares_cancel(chan);
  EXPECT_TRUE(a.done);
  ares_destroy(chan);

  EXPECT_GT(a.close_calls, (size_t)0);
  EXPECT_EQ(0U, counts.asocket);
  EXPECT_EQ(0U, counts.aclose);
  EXPECT_EQ(0U, counts.aconnect);
  EXPECT_EQ(0U, counts.arecvfrom);
  EXPECT_EQ(0U, counts.asendv);
}

TEST_F(LibraryTest, SocketFunctionsRejectedCallKeepsInstalled)
{
  ares_channel_t                 *chan = nullptr;
  FakeSockData                    a;
  FakeSockData                    b;
  struct ares_socket_functions_ex funcs;

  memset(&a, 0, sizeof(a));
  memset(&b, 0, sizeof(b));
  b.next_fd = 100;
  FakeSockInit(&chan, &a, 0, 0);

  /* Missing required callback: validation must fail before touching state. */
  FakeSockMakeFuncs(&funcs, 0);
  funcs.asocket = NULL;
  EXPECT_EQ(ARES_EFORMERR, ares_set_socket_functions_ex(chan, &funcs, &b));

  ares_query_dnsrec(chan, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    FakeSockQueryCallback, &a, NULL);
  EXPECT_FALSE(a.done);
  EXPECT_GT(a.next_fd, (ares_socket_t)100);
  EXPECT_EQ((ares_socket_t)100, b.next_fd);

  ares_cancel(chan);
  EXPECT_TRUE(a.done);
  ares_destroy(chan);

  EXPECT_GT(a.close_calls, (size_t)0);
  EXPECT_EQ((size_t)0, b.close_calls);
}

// The getsockname function runs for every new connection, after the checks
// that follow the socket-configure and socket-create callbacks.  Reconfiguring
// from it must not leave the connection registered on the removed server.
TEST_F(LibraryTest, ReconfigureInGetsocknameNoUseAfterFree) {
  ares_channel_t *chan = nullptr;
  FakeSockData    data;

  memset(&data, 0, sizeof(data));
  FakeSockInit(&chan, &data, 0, 0);
  data.getsockname_reconfigure = true;

  ares_query_dnsrec(chan, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    FakeSockQueryCallback, &data, NULL);
  EXPECT_FALSE(data.getsockname_reconfigure);

  // The first connection's descriptor: no longer known to the channel.
  ares_process_fd(chan, 100, ARES_SOCKET_BAD);

  // Moved to the new server.
  EXPECT_FALSE(data.done);
  EXPECT_EQ((size_t)1, ares_queue_active_queries(chan));

  ares_cancel(chan);
  EXPECT_TRUE(data.done);
  EXPECT_EQ(ARES_ECANCELLED, data.status);
  EXPECT_EQ((size_t)0, data.bad_fd_calls);
  EXPECT_EQ((size_t)0, data.sock_state_bad);
  ares_destroy(chan);
}

// With TCP Fast Open the first getsockname may fail, and is retried after the
// first write -- from inside ares_conn_write(), after the send function has
// returned.  Reconfiguring from that retry closes the connection the query was
// just written on.
TEST_F(LibraryTest, ReconfigureInFastOpenGetsocknameNoUseAfterFree) {
  ares_channel_t *chan = nullptr;
  FakeSockData    data;

  memset(&data, 0, sizeof(data));
  FakeSockInit(&chan, &data, ARES_FLAG_USEVC, 0);
  data.tfo                     = true;
  data.getsockname_fail_first  = true;
  data.getsockname_reconfigure = true;

  ares_query_dnsrec(chan, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    FakeSockQueryCallback, &data, NULL);
  EXPECT_FALSE(data.getsockname_reconfigure);

  // Moved to the new server.
  EXPECT_FALSE(data.done);
  EXPECT_EQ((size_t)1, ares_queue_active_queries(chan));
  EXPECT_EQ((size_t)0, data.sock_state_bad);

  ares_cancel(chan);
  EXPECT_TRUE(data.done);
  EXPECT_EQ(ARES_ECANCELLED, data.status);
  EXPECT_EQ((size_t)0, data.bad_fd_calls);
  ares_destroy(chan);
}

// A UDP send that reports EAGAIN leaves the datagram queued on the connection.
// The caller must be told to watch the socket for writability so the datagram
// can be flushed once the socket is writable again.
TEST_F(LibraryTest, UdpWouldBlockKeepsWriteInterest)
{
  ares_channel_t *chan = nullptr;
  FakeSockData    data;
  ares_socket_t   socks[ARES_GETSOCK_MAXNUM];
  int             bitmask;

  memset(&data, 0, sizeof(data));
  FakeSockInit(&chan, &data, 0, 0);
  data.send_wouldblock_once = true;

  ares_query_dnsrec(chan, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    FakeSockQueryCallback, &data, NULL);

  bitmask = ares_getsock(chan, socks, ARES_GETSOCK_MAXNUM);
  ASSERT_NE(0, bitmask);
  EXPECT_NE(0, ARES_GETSOCK_WRITABLE(bitmask, 0));

  // Report the socket writable; the queued datagram is finally written and
  // write interest is cleared.
  ares_process_fd(chan, ARES_SOCKET_BAD, socks[0]);
  EXPECT_NE((size_t)0, data.query_len);

  bitmask = ares_getsock(chan, socks, ARES_GETSOCK_MAXNUM);
  ASSERT_NE(0, bitmask);
  EXPECT_EQ(0, ARES_GETSOCK_WRITABLE(bitmask, 0));

  ares_cancel(chan);
  EXPECT_TRUE(data.done);
  EXPECT_EQ(ARES_ECANCELLED, data.status);
  ares_destroy(chan);
}

// A non-blocking receive function that reconfigures the servers and returns
// an answer.  The connection it read from is closed, so the answer must be
// dropped -- the query has already moved to the new server -- and the
// receive function must not be called again on the closed connection.
TEST_F(LibraryTest, ReconfigureInRecvDropsStaleAnswer) {
  ares_channel_t *chan = nullptr;
  FakeSockData    data;

  memset(&data, 0, sizeof(data));
  FakeSockInit(&chan, &data, 0, ARES_SOCKFUNC_FLAG_NONBLOCKING);

  ares_query_dnsrec(chan, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    FakeSockQueryCallback, &data, NULL);
  ASSERT_NE((size_t)0, data.query_len);

  data.recv_reconfigure = true;
  ares_process_fd(chan, 100, ARES_SOCKET_BAD);
  EXPECT_FALSE(data.recv_reconfigure);

  EXPECT_EQ((size_t)1, data.recv_calls);
  EXPECT_EQ((size_t)0, data.bad_fd_calls);
  // Still in flight on the new server.
  EXPECT_FALSE(data.done);
  EXPECT_EQ((size_t)1, ares_queue_active_queries(chan));

  ares_cancel(chan);
  EXPECT_TRUE(data.done);
  EXPECT_EQ(ARES_ECANCELLED, data.status);
  ares_destroy(chan);
}

// As above, but the answer comes from an earlier receive call, and a later
// call -- which has nothing more to read -- reconfigures the servers.  The
// answer is already buffered on the connection that call tore down, and must
// be dropped with it.
TEST_F(LibraryTest, ReconfigureInRecvDropsBufferedAnswer) {
  ares_channel_t *chan = nullptr;
  FakeSockData    data;

  memset(&data, 0, sizeof(data));
  FakeSockInit(&chan, &data, 0, ARES_SOCKFUNC_FLAG_NONBLOCKING);

  ares_query_dnsrec(chan, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    FakeSockQueryCallback, &data, NULL);
  ASSERT_NE((size_t)0, data.query_len);

  data.recv_answer_then_reconfigure = true;
  ares_process_fd(chan, 100, ARES_SOCKET_BAD);
  EXPECT_FALSE(data.recv_answer_then_reconfigure);

  EXPECT_EQ((size_t)2, data.recv_calls);
  EXPECT_EQ((size_t)0, data.bad_fd_calls);
  // Still in flight on the new server.
  EXPECT_FALSE(data.done);
  EXPECT_EQ((size_t)1, ares_queue_active_queries(chan));

  ares_cancel(chan);
  EXPECT_TRUE(data.done);
  EXPECT_EQ(ARES_ECANCELLED, data.status);
  ares_destroy(chan);
}

// A UDP datagram that does not carry the id of a query in flight on the
// connection it arrived on is dropped without being parsed, however expensive
// its records would be.  The query is still answered by a later reply.
TEST_F(LibraryTest, UDPReplyWithUnknownQueryIdNotParsed)
{
  ares_channel_t   *chan = nullptr;
  FakeSockData      data;
  unsigned short    qid = 0;
  const std::string txt(201, 'x');
  DNSPacket         reply;
  std::vector<byte> bytes;

  memset(&data, 0, sizeof(data));
  FakeSockInit(&chan, &data, 0, ARES_SOCKFUNC_FLAG_NONBLOCKING);
  ares_query_dnsrec(chan, "www.example.com", ARES_CLASS_IN, ARES_REC_TYPE_TXT,
                    FakeSockQueryCallback, &data, &qid);

  reply.set_response()
    .set_aa()
    .set_qid(qid ^ 1)
    .add_question(new DNSQuestion("www.example.com", T_TXT))
    .add_answer(new DNSTxtRR("www.example.com", 100, { txt }));
  bytes = reply.data();
  ASSERT_LE(bytes.size(), sizeof(data.query));
  memcpy(data.query, bytes.data(), bytes.size());
  data.query_len   = bytes.size();
  data.recv_answer = true;

  /* Parsing the TXT record would copy its string and add a NUL terminator */
  SetAllocSizeFail(txt.size() + 1);
  ares_process_fd(chan, 100, ARES_SOCKET_BAD);
  EXPECT_FALSE(data.recv_answer);
  EXPECT_TRUE(AllocSizeFailPending(txt.size() + 1));
  EXPECT_FALSE(data.done);
  ClearFails();

  /* The same message with the right id is accepted, on the same connection */
  reply.set_qid(qid);
  bytes = reply.data();
  memcpy(data.query, bytes.data(), bytes.size());
  data.recv_answer = true;
  ares_process_fd(chan, 100, ARES_SOCKET_BAD);
  EXPECT_TRUE(data.done);
  EXPECT_EQ(ARES_SUCCESS, data.status);

  ares_destroy(chan);
}

// A read pass that delivers an answer and then reports ECONNREFUSED on the
// same connection must apply the deferred error after the answer callback
// runs: the connection is closed and the other query is resent.  Before the
// fix, read_answers() returned the buffer helpers' "bad response" status on
// the normal drained exit and process_read() returned before the deferred
// error could be applied, leaving the connection open.
TEST_F(LibraryTest, UDPDeferredErrorAfterAnswerClosesConnection)
{
  ares_channel_t *chan = nullptr;
  FakeSockData    data;

  memset(&data, 0, sizeof(data));
  FakeSockInit(&chan, &data, 0, ARES_SOCKFUNC_FLAG_NONBLOCKING);
  data.recv_refuse_after_answer = true;
  data.recv_answer              = true;

  ares_query_dnsrec(chan, "one.example.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    FakeSockQueryCallback, &data, NULL);
  ares_query_dnsrec(chan, "two.example.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    FakeSockQueryCallback, &data, NULL);
  ASSERT_EQ((size_t)2, ares_queue_active_queries(chan));

  ares_process_fd(chan, 100, ARES_SOCKET_BAD);

  // The answer arrived, then the refusal: the connection must be gone and
  // the remaining query must have been sent again on a new one.
  EXPECT_GE(data.close_calls, (size_t)1);
  EXPECT_GE(data.send_calls, (size_t)3);

  ares_cancel(chan);
  EXPECT_EQ((size_t)0, data.bad_fd_calls);
  EXPECT_EQ((size_t)0, data.sock_state_bad);
  ares_destroy(chan);
}

// A read pass delivers an answer and then reports ECONNREFUSED on the same
// connection, so the error is deferred until the answer has been delivered.
// The first query's callback reconfigures the servers twice, tearing down
// both the connection that reported the deferred error and the connection
// the first move created; the socket layer hands the surviving connection
// the original descriptor number.  The deferred error belongs to the first
// connection and must not be applied to the one now using its descriptor:
// it stays open, and the remaining query stays in flight on it.
TEST_F(LibraryTest, DeferredErrorNotAppliedToReusedFd)
{
  ares_channel_t *chan = nullptr;
  FakeSockData    data;

  memset(&data, 0, sizeof(data));
  // No socket-state callback: a torn-down connection's descriptor is closed
  // inline, so it can be handed to the next connection right away.
  FakeSockInit(&chan, &data, 0, ARES_SOCKFUNC_FLAG_NONBLOCKING, false);
  data.reuse_closed_fd          = true;
  data.recv_answer              = true;
  data.recv_refuse_after_answer = true;
  data.cb_reconfigure_twice     = true;

  ares_query_dnsrec(chan, "one.example.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    FakeSockReconfigureCallback, &data, NULL);
  ares_query_dnsrec(chan, "two.example.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    FakeSockReconfigureCallback, &data, NULL);
  ASSERT_EQ((size_t)2, ares_queue_active_queries(chan));

  ares_process_fd(chan, 100, ARES_SOCKET_BAD);

  // Only the answered query's callback ran; the other query is still in
  // flight, and only the two torn-down connections were closed.
  EXPECT_EQ((size_t)1, data.cb_calls);
  EXPECT_FALSE(data.done);
  EXPECT_EQ((size_t)1, ares_queue_active_queries(chan));
  EXPECT_EQ((size_t)2, data.close_calls);

  ares_cancel(chan);
  EXPECT_EQ((size_t)0, data.bad_fd_calls);
  EXPECT_EQ((size_t)0, data.sock_state_bad);
  ares_destroy(chan);
}

// A TCP peer sends one complete answer and the first bytes of a second,
// then closes the connection.  The close reaches process_read() as a
// deferred connection error with the partial frame still buffered, and
// read_answers() stops at that partial frame; before the fix its "bad
// response" status made process_read() return first, the error was
// dropped, and the second query hung on the dead connection until it
// timed out.  The connection must be closed once the close is seen.
TEST_F(LibraryTest, TCPDeferredErrorAfterPartialAnswerClosesConnection)
{
  ares_channel_t *chan = nullptr;
  FakeSockData    data;

  memset(&data, 0, sizeof(data));
  FakeSockInit(&chan, &data, ARES_FLAG_USEVC, ARES_SOCKFUNC_FLAG_NONBLOCKING);
  data.recv_tcp_partial_then_close = true;

  ares_query_dnsrec(chan, "one.example.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    FakeSockQueryCallback, &data, NULL);
  ares_query_dnsrec(chan, "two.example.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    FakeSockQueryCallback, &data, NULL);
  ASSERT_EQ((size_t)2, ares_queue_active_queries(chan));

  // Drive the writes: both queries go out on the one TCP connection.
  ares_process_fd(chan, ARES_SOCKET_BAD, 100);
  ASSERT_NE((size_t)0, data.query_len);

  // First pass: the complete answer is delivered.  The read did not fill
  // the buffer, so the close is not seen yet and the connection stays up.
  ares_process_fd(chan, 100, ARES_SOCKET_BAD);
  EXPECT_EQ((size_t)1, data.query_callbacks);
  EXPECT_EQ((size_t)0, data.close_calls);
  EXPECT_EQ((size_t)1, ares_queue_active_queries(chan));

  // Second pass: the read reports the close, the deferred error is
  // applied, and the connection is torn down; the query is not completed
  // with the error but resent on a new connection.
  ares_process_fd(chan, 100, ARES_SOCKET_BAD);
  EXPECT_GE(data.close_calls, (size_t)1);
  EXPECT_EQ((size_t)1, data.query_callbacks);
  EXPECT_EQ((size_t)1, ares_queue_active_queries(chan));

  ares_cancel(chan);
  EXPECT_EQ((size_t)0, data.bad_fd_calls);
  EXPECT_EQ((size_t)0, data.sock_state_bad);
  ares_destroy(chan);
}

// Socket functions need not filter on connect(), so ares_conn_read() checks
// a UDP datagram's source itself.  An answer reported from the server's
// address but another port (here port 53 for a server on
// ARES_TEST_DEAD_PORT) must be dropped, so that one server cannot answer for
// another on the same address.  The same answer from the right port is then
// accepted.
TEST_F(LibraryTest, UDPAnswerFromWrongPortDropped) {
  ares_channel_t *chan = nullptr;
  FakeSockData    data;

  memset(&data, 0, sizeof(data));
  FakeSockInit(&chan, &data, 0, ARES_SOCKFUNC_FLAG_NONBLOCKING);

  ares_query_dnsrec(chan, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    FakeSockQueryCallback, &data, NULL);
  ASSERT_NE((size_t)0, data.query_len);
  ASSERT_EQ(htons(ARES_TEST_DEAD_PORT), data.peer.sin_port);

  data.recv_port   = htons(53);
  data.recv_answer = true;
  ares_process_fd(chan, 100, ARES_SOCKET_BAD);
  EXPECT_FALSE(data.recv_answer);
  EXPECT_FALSE(data.done);
  EXPECT_EQ((size_t)1, ares_queue_active_queries(chan));

  data.recv_port   = 0;
  data.recv_answer = true;
  ares_process_fd(chan, 100, ARES_SOCKET_BAD);
  EXPECT_FALSE(data.recv_answer);
  EXPECT_TRUE(data.done);
  // The fake answer carries no records.
  EXPECT_EQ(ARES_ENODATA, data.status);
  EXPECT_EQ((size_t)0, ares_queue_active_queries(chan));
  ares_destroy(chan);
}

// Socket functions written before the port check may fill in the source
// address but leave the port 0.  The address is still checked, but the answer
// must not be dropped for its port.
TEST_F(LibraryTest, UDPAnswerWithoutPortAccepted)
{
  ares_channel_t *chan = nullptr;
  FakeSockData    data;

  memset(&data, 0, sizeof(data));
  FakeSockInit(&chan, &data, 0, ARES_SOCKFUNC_FLAG_NONBLOCKING);

  ares_query_dnsrec(chan, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    FakeSockQueryCallback, &data, NULL);
  ASSERT_NE((size_t)0, data.query_len);
  ASSERT_EQ(htons(ARES_TEST_DEAD_PORT), data.peer.sin_port);

  data.recv_no_port = true;
  data.recv_answer  = true;
  ares_process_fd(chan, 100, ARES_SOCKET_BAD);
  EXPECT_FALSE(data.recv_answer);
  EXPECT_TRUE(data.done);
  // The fake answer carries no records.
  EXPECT_EQ(ARES_ENODATA, data.status);
  EXPECT_EQ((size_t)0, ares_queue_active_queries(chan));
  ares_destroy(chan);
}

// The close function is application code too.  With no socket-state callback
// to carry the descriptor, it runs inline while ares_check_cleanup_conns()
// walks the server list and each server's connections, closing idle ones.
// Reconfiguring from it frees the list nodes that walk holds.
TEST_F(LibraryTest, ReconfigureInCloseNoUseAfterFree) {
  ares_channel_t *chan = nullptr;
  FakeSockData    data;

  memset(&data, 0, sizeof(data));
  FakeSockInit(&chan, &data, 0, 0, false);

  ares_query_dnsrec(chan, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    FakeSockQueryCallback, &data, NULL);
  ASSERT_NE((size_t)0, data.query_len);

  // Answer it; the now idle connection is then closed.
  data.recv_answer       = true;
  data.close_reconfigure = true;
  ares_process_fd(chan, 100, ARES_SOCKET_BAD);
  EXPECT_FALSE(data.recv_answer);
  EXPECT_FALSE(data.close_reconfigure);

  EXPECT_TRUE(data.done);
  // The fake answer carries no records.
  EXPECT_EQ(ARES_ENODATA, data.status);
  EXPECT_EQ((size_t)0, ares_queue_active_queries(chan));
  EXPECT_EQ((size_t)0, data.bad_fd_calls);
  ares_destroy(chan);
}

// State of one DNS-over-TCP framing test: the fake socket functions above,
// in stream mode.
struct TcpFrameData {
  FakeSockData   sock;
  FakeSockStream stream;
};

static void TcpFrameCallback(void *arg, ares_status_t status, size_t timeouts,
                             const ares_dns_record_t *dnsrec)
{
  FakeSockStream *s = static_cast<FakeSockStream *>(arg);
  (void)timeouts;
  (void)dnsrec;
  s->statuses.push_back(static_cast<int>(status));
}

// Opens a TCP channel on the fake socket functions, sends nqueries queries and
// flushes them, then answers every query (the query echoed back with QR set,
// in its own 2-byte length frame) by filling d->stream.pending with the frames,
// in order.  The caller queues the chunks.
static void TcpFrameSetup(ares_channel_t **chan, TcpFrameData *d,
                          size_t nqueries)
{
  FakeSockStream *s   = &d->stream;
  size_t          pos = 0;
  size_t          i;

  memset(&d->sock, 0, sizeof(d->sock));
  d->sock.stream = s;
  FakeSockInit(chan, &d->sock, ARES_FLAG_USEVC, 0, false);
  ASSERT_NE(nullptr, *chan);
  /* Every query must go on the wire as its own frame: identical queries would
   * otherwise share one. */
  ASSERT_EQ(ARES_SUCCESS,
            ares_set_query_queue_options(*chan, 0, 0, ARES_FALSE));

  for (i = 0; i < nqueries; i++) {
    ares_query_dnsrec(*chan, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                      TcpFrameCallback, s, NULL);
  }

  // Signal the connection writable and readable in one call: the write side
  // flushes the queries, then the read side finds nothing yet.
  ares_process_fd(*chan, 100, 100);
  EXPECT_EQ((size_t)1, d->sock.recv_calls);
  EXPECT_TRUE(s->statuses.empty());

  // Answer each framed query with itself, QR bit set.
  for (i = 0; i < nqueries; i++) {
    size_t len;
    ASSERT_LE(pos + 2, s->sent.size());
    len = ((size_t)s->sent[pos] << 8) | (size_t)s->sent[pos + 1];
    ASSERT_LE(pos + 2 + len, s->sent.size());
    ASSERT_LE((size_t)12, len);
    s->pending.insert(
      s->pending.end(), s->sent.begin() + static_cast<std::ptrdiff_t>(pos),
      s->sent.begin() + static_cast<std::ptrdiff_t>(pos + 2 + len));
    // Set QR in the header flags, 2 bytes into the message
    s->pending[s->pending.size() - len + 2] |= 0x80;

    pos += 2 + len;
  }
  EXPECT_EQ(pos, s->sent.size());
}

// A DNS-over-TCP answer (RFC 1035 section 4.2.2) may arrive split anywhere,
// even inside its 2-byte length.  The reader must hold the partial frame until
// the rest arrives, deliver it exactly once, and then deliver a second answer
// that arrived in the same read as the end of the first.
TEST_F(LibraryTest, TcpAnswersSplitAcrossReads)
{
  TcpFrameData data;
  size_t       total;
  size_t       first_len;
  size_t       cut;

  {
    ares_channel_t *chan = nullptr;
    TcpFrameSetup(&chan, &data, 2);
    total     = data.stream.pending.size();
    first_len = 2 + (((size_t)data.stream.pending[0] << 8) |
                     (size_t)data.stream.pending[1]);
    ares_destroy(chan);
  }

  // Every way to split the two answers into two reads.
  for (cut = 1; cut < total; cut++) {
    TcpFrameData    d;
    ares_channel_t *chan = nullptr;

    SCOPED_TRACE("cut " + std::to_string(cut));
    TcpFrameSetup(&chan, &d, 2);
    ASSERT_EQ(total, d.stream.pending.size());

    d.stream.chunks.push_back(cut);
    ares_process_fd(chan, 100, ARES_SOCKET_BAD);
    EXPECT_EQ(cut >= first_len ? (size_t)1 : (size_t)0,
              d.stream.statuses.size());

    d.stream.chunks.push_back(total - cut);
    ares_process_fd(chan, 100, ARES_SOCKET_BAD);
    ASSERT_EQ((size_t)2, d.stream.statuses.size());
    EXPECT_EQ(ARES_ENODATA, d.stream.statuses[0]);
    EXPECT_EQ(ARES_ENODATA, d.stream.statuses[1]);
    EXPECT_EQ((size_t)0, ares_queue_active_queries(chan));
    ares_destroy(chan);
  }
}

// The same stream handed out one byte per read: each answer is delivered on
// the read that completes it, and not before.  Also covers the other ways
// ares_process_fd() is called: write only, and a read with a different write
// descriptor (101, which c-ares does not know and ignores).
TEST_F(LibraryTest, TcpAnswersOneByteReads)
{
  TcpFrameData    d;
  ares_channel_t *chan = nullptr;
  size_t          first_len;
  size_t          total;
  size_t          i;

  TcpFrameSetup(&chan, &d, 2);
  total = d.stream.pending.size();
  first_len =
    2 + (((size_t)d.stream.pending[0] << 8) | (size_t)d.stream.pending[1]);

  // Write only: nothing is read.
  ares_process_fd(chan, ARES_SOCKET_BAD, 100);
  EXPECT_EQ((size_t)1, d.sock.recv_calls);

  for (i = 1; i <= total; i++) {
    d.stream.chunks.push_back(1);
    if (i % 2) {
      ares_process_fd(chan, 100, ARES_SOCKET_BAD);
    } else {
      ares_process_fd(chan, 100, 101);
    }
    EXPECT_EQ(1 + i, d.sock.recv_calls);
    EXPECT_EQ((i >= first_len ? (size_t)1 : (size_t)0) +
                (i == total ? (size_t)1 : (size_t)0),
              d.stream.statuses.size());
  }
  ASSERT_EQ((size_t)2, d.stream.statuses.size());
  EXPECT_EQ(ARES_ENODATA, d.stream.statuses[0]);
  EXPECT_EQ(ARES_ENODATA, d.stream.statuses[1]);
  EXPECT_EQ((size_t)0, ares_queue_active_queries(chan));
  ares_destroy(chan);
}

// The second route to the same freed connection, and the one that drove the
// change from suppressing the idle sweep to deferring the notification:
// reconfiguring the servers from the socket-state callback destroys the server
// and with it the connection ares_open_connection() is still using.  Nothing
// covered this route, so a regression in it would have gone unnoticed.
struct SockStateReconfigureData {
  ares_channel_t *channel;
  size_t          calls;
};

static void SockStateReconfigureCallback(void *data, ares_socket_t socket_fd,
                                         int readable, int writable)
{
  SockStateReconfigureData *d =
    static_cast<SockStateReconfigureData *>(data);
  (void)socket_fd;
  (void)readable;
  (void)writable;
  d->calls++;
  if (d->channel != nullptr) {
    // Destroys the server, and with it the connection being opened.
    ares_set_servers_csv(d->channel, ARES_TEST_DEAD_SERVER2);
  }
}

TEST_F(LibraryTest, ReconfigureInSockStateCallbackNoUseAfterFree) {
  SockStateReconfigureData data;
  ares_channel_t          *chan = nullptr;
  struct ares_options      opts;

  data.channel = nullptr;
  data.calls   = 0;

  memset(&opts, 0, sizeof(opts));
  opts.sock_state_cb      = SockStateReconfigureCallback;
  opts.sock_state_cb_data = &data;

  EXPECT_EQ(ARES_SUCCESS,
            ares_init_options(&chan, &opts, ARES_OPT_SOCK_STATE_CB));
  ASSERT_NE(nullptr, chan);
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(chan, ARES_TEST_DEAD_SERVER));

  /* Armed only now, so channel setup itself does not reconfigure. */
  data.channel = chan;

  QueryResult result;
  ares_query_dnsrec(chan, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &result, NULL);

  EXPECT_GT(data.calls, (size_t)0);

  data.channel = nullptr; /* don't reconfigure from teardown notifications */
  ares_destroy(chan);
}

// Server-state notifications raised while a public call is issuing its first
// request must not be delivered until that whole call has unwound.  A
// failover handler that reconfigures the servers ends the in-flight request,
// and with it the state the issuing call still has to finish with.  The IPv6
// server cannot get a socket, so the first send fails over to the IPv4 one
// and queues a failure notification for the handler below.
static ares_socket_t FailoverNoIPv6Socket(int af, int type, int protocol,
                                          void *user_data)
{
  (void)user_data;
  if (af == AF_INET6) {
    return ARES_SOCKET_BAD;
  }
  return socket(af, type, protocol);
}

static void FailoverOnServerDown(const char *server_string, ares_bool_t success,
                                 int flags, void *data)
{
  (void)server_string;
  (void)flags;
  if (!success) {
    ares_set_servers_csv(static_cast<ares_channel_t *>(data),
                         ARES_TEST_DEAD_SERVER3);
  }
}

static ares_channel_t *FailoverChannel(ares_socket_functions *funcs)
{
  ares_channel_t     *chan = nullptr;
  struct ares_options opts;

  memset(&opts, 0, sizeof(opts));
  opts.tries = 1;
  opts.flags = ARES_FLAG_NOSEARCH;
  EXPECT_EQ(ARES_SUCCESS,
            ares_init_options(&chan, &opts, ARES_OPT_TRIES | ARES_OPT_FLAGS));
  if (chan == nullptr) {
    return nullptr;
  }
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(chan, ARES_TEST_DEAD_SERVER6
                                               "," ARES_TEST_DEAD_SERVER2));
  ares_set_server_state_callback(chan, FailoverOnServerDown, chan);

  memset(funcs, 0, sizeof(*funcs));
  funcs->asocket = FailoverNoIPv6Socket;
  ares_set_socket_functions(chan, funcs, NULL);
  return chan;
}

TEST_F(LibraryTest, ServerFailoverDuringGetAddrInfo) {
  ares_socket_functions      funcs;
  struct ares_addrinfo_hints hints;
  AddrInfoResult             result;
  ares_channel_t            *chan = FailoverChannel(&funcs);
  ASSERT_NE(nullptr, chan);

  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  ares_getaddrinfo(chan, "www.google.com", NULL, &hints, AddrInfoCallback,
                   &result);

  ares_cancel(chan);
  EXPECT_TRUE(result.done_);
  ares_destroy(chan);
}

// Same, through ares_query_dnsrec(): the query id must already have been
// reported to the caller by the time the query can complete.
struct FailoverQueryData {
  unsigned short qid;
  unsigned short qid_at_callback;
  bool           done;
};

static void FailoverQueryCallback(void *data, ares_status_t status,
                                  size_t                   timeouts,
                                  const ares_dns_record_t *dnsrec)
{
  FailoverQueryData *d = static_cast<FailoverQueryData *>(data);
  (void)status;
  (void)timeouts;
  (void)dnsrec;
  d->qid_at_callback = d->qid;
  d->done            = true;
}

TEST_F(LibraryTest, ServerFailoverDuringQuery) {
  ares_socket_functions funcs;
  FailoverQueryData     data;
  ares_channel_t       *chan = FailoverChannel(&funcs);
  ASSERT_NE(nullptr, chan);

  data.qid             = 0;
  data.qid_at_callback = 0;
  data.done            = false;
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(chan, "www.google.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, FailoverQueryCallback, &data,
                              &data.qid));

  EXPECT_TRUE(data.done);
  EXPECT_EQ(data.qid, data.qid_at_callback);
  ares_destroy(chan);
}

// Deferring the notifications must not lose them: every public entry point
// that closes a socket still has to tell the application about it before it
// returns, or an event loop is left polling a descriptor that c-ares closed.
struct SockStateRecordData {
  std::vector<std::pair<ares_socket_t, bool>> events; /* fd, still-armed */
};

static void SockStateRecordCallback(void *data, ares_socket_t socket_fd,
                                    int readable, int writable)
{
  SockStateRecordData *d = static_cast<SockStateRecordData *>(data);
  d->events.push_back(std::make_pair(socket_fd, readable || writable));
}

static bool SawClose(const SockStateRecordData &d)
{
  for (size_t i = 0; i < d.events.size(); i++) {
    if (!d.events[i].second) {
      return true;
    }
  }
  return false;
}

class SockStateDeliveryTest : public LibraryTest {
protected:
  void OpenConnection(ares_channel_t **chan, SockStateRecordData *data,
                      QueryResult *result)
  {
    struct ares_options opts;
    memset(&opts, 0, sizeof(opts));
    opts.sock_state_cb      = SockStateRecordCallback;
    opts.sock_state_cb_data = data;

    ASSERT_EQ(ARES_SUCCESS,
              ares_init_options(chan, &opts, ARES_OPT_SOCK_STATE_CB));
    ASSERT_NE(nullptr, *chan);
    /* Dead server on loopback, guaranteed not to answer, so the socket is still
     * open when the call under test runs. */
    ASSERT_EQ(ARES_SUCCESS, ares_set_servers_csv(*chan, ARES_TEST_DEAD_SERVER));

    ares_query_dnsrec(*chan, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                      QueryCallback, result, NULL);
    ASSERT_FALSE(result->done_);
    ASSERT_FALSE(data->events.empty());
    ASSERT_TRUE(data->events.back().second); /* opened, armed for read */
    data->events.clear();
  }
};

TEST_F(SockStateDeliveryTest, CancelReportsSocketClose) {
  ares_channel_t     *chan = nullptr;
  SockStateRecordData data;
  QueryResult         result;

  OpenConnection(&chan, &data, &result);
  ares_cancel(chan);
  EXPECT_TRUE(SawClose(data)) << "ares_cancel() closed the socket without "
                                 "telling the application";
  ares_destroy(chan);
}

TEST_F(SockStateDeliveryTest, SetServersReportsSocketClose) {
  ares_channel_t     *chan = nullptr;
  SockStateRecordData data;
  QueryResult         result;

  OpenConnection(&chan, &data, &result);
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(chan, ARES_TEST_DEAD_SERVER2));
  EXPECT_TRUE(SawClose(data)) << "ares_set_servers_csv() closed the socket "
                                 "without telling the application";
  ares_destroy(chan);
}

TEST_F(SockStateDeliveryTest, DestroyReportsSocketClose) {
  ares_channel_t     *chan = nullptr;
  SockStateRecordData data;
  QueryResult         result;

  OpenConnection(&chan, &data, &result);
  ares_destroy(chan);
  EXPECT_TRUE(SawClose(data)) << "ares_destroy() closed the socket without "
                                 "telling the application";
}

// The server-state callback is dispatched from the middle of processing, and
// every caller keeps using its query afterwards.  Nothing documents the
// callback as non-reentrant, and the channel lock is recursive precisely so
// API calls from callbacks are allowed -- so an application that cancels from
// it left the library using a freed query.
//
// No hostile input is needed: an ordinary timeout reaches the same place.  A
// SERVFAIL is used here because it is deterministic in the harness.
struct ServerStateCancelData {
  ares_channel_t *channel;
  int             server_cb_calls;
  bool            query_done;
};

static void ServerStateCancelCallback(const char *server_string,
                                      ares_bool_t success, int flags,
                                      void *data) {
  ServerStateCancelData *d = static_cast<ServerStateCancelData *>(data);
  (void)server_string;
  (void)success;
  (void)flags;
  d->server_cb_calls++;
  // Reentrant cancel from the notification.
  ares_cancel(d->channel);
}

static void ServerStateQueryCallback(void *arg, ares_status_t status,
                                     size_t timeouts,
                                     const ares_dns_record_t *dnsrec) {
  ServerStateCancelData *d = static_cast<ServerStateCancelData *>(arg);
  (void)status;
  (void)timeouts;
  (void)dnsrec;
  d->query_done = true;
}

// The advisory's headline claim is that no hostile input is needed, because an
// ordinary timeout reaches the same place.  The SERVFAIL test below does not
// show that; this one does.
class ServerStateTimeoutCancelTest
  : public MockChannelOptsTest,
    public ::testing::WithParamInterface<int> {
 public:
  ServerStateTimeoutCancelTest()
    : MockChannelOptsTest(1, GetParam(), false, false, FillOptions(&opts_),
                          ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES) {}
  static struct ares_options *FillOptions(struct ares_options *opts) {
    memset(opts, 0, sizeof(struct ares_options));
    opts->timeout = 100;
    opts->tries   = 3;
    return opts;
  }

 private:
  struct ares_options opts_;
};

TEST_P(ServerStateTimeoutCancelTest, CancelInServerStateCallbackOnTimeout) {
  ServerStateCancelData data;
  data.channel         = channel_;
  data.server_cb_calls = 0;
  data.query_done      = false;

  ares_set_server_state_callback(channel_, ServerStateCancelCallback, &data);

  // No reply configured, so the query times out and the notification comes
  // from process_timeouts() rather than from a response.
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, ServerStateQueryCallback, &data,
                              NULL));
  Process();

  EXPECT_GT(data.server_cb_calls, 0);
  EXPECT_TRUE(data.query_done);
}

INSTANTIATE_TEST_SUITE_P(AddressFamilies, ServerStateTimeoutCancelTest,
                         ::testing::ValuesIn(ares::test::families),
                         PrintFamily);

// Unregistering with a NULL callback discards whatever is still queued -- the
// documented behaviour of deferring delivery, and the only way an application
// can opt back out once notifications are in flight.
struct ServerStateUnregisterData {
  ares_channel_t *channel;
  size_t          server_cb_calls;
  bool            query_done;
};

static void ServerStateUnregisterCallback(const char *server_string,
                                          ares_bool_t success,
                                          int flags, void *user_data)
{
  ServerStateUnregisterData *d =
    static_cast<ServerStateUnregisterData *>(user_data);
  (void)server_string;
  (void)success;
  (void)flags;
  d->server_cb_calls++;
  // Clear ourselves from inside the first notification.  Any notification
  // still queued behind this one must be dropped rather than delivered.
  ares_set_server_state_callback(d->channel, NULL, NULL);
}

static void ServerStateUnregisterQueryCallback(void *arg, ares_status_t status,
                                               size_t timeouts,
                                               const ares_dns_record_t *dnsrec)
{
  ServerStateUnregisterData *d =
    static_cast<ServerStateUnregisterData *>(arg);
  (void)status;
  (void)timeouts;
  (void)dnsrec;
  d->query_done = true;
}

TEST_P(ServerStateTimeoutCancelTest, UnregisterInCallbackDiscardsQueued) {
  ServerStateUnregisterData data;
  data.channel         = channel_;
  data.server_cb_calls = 0;
  data.query_done      = false;

  ares_set_server_state_callback(channel_, ServerStateUnregisterCallback,
                                 &data);

  // No reply configured: the query times out on every try, so more than one
  // notification is queued before the flush point is reached.
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A,
                              ServerStateUnregisterQueryCallback, &data, NULL));
  Process();

  EXPECT_EQ((size_t)1, data.server_cb_calls);
  EXPECT_TRUE(data.query_done);
}

TEST_P(MockUDPChannelTest, CancelInServerStateCallbackNoUseAfterFree) {
  DNSPacket servfail;
  servfail.set_response().set_aa().set_rcode(SERVFAIL)
    .add_question(new DNSQuestion("www.google.com", T_A));
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &servfail));

  ServerStateCancelData data;
  data.channel         = channel_;
  data.server_cb_calls = 0;
  data.query_done      = false;

  ares_set_server_state_callback(channel_, ServerStateCancelCallback, &data);

  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    ServerStateQueryCallback, &data, NULL);
  Process();

  EXPECT_GT(data.server_cb_calls, 0);
  EXPECT_TRUE(data.query_done);
}

// The deferred requeue list records the target server as a raw pointer, and
// the drain never revalidated it -- although it does revalidate the query, by
// qid, for exactly the same reason.  Application callbacks run from inside that
// drain, and a callback may legally reconfigure the servers, which frees the
// ones no longer in the list.  A later entry in the same drain then dispatches
// through a freed ares_server_t.
//
// Two replies must be read in one batch: an ordinary answer whose callback
// reconfigures, and a FORMERR carrying no OPT record, which is what makes
// process_answer() queue a retry *to the same server* (the EDNS fallback --
// the only site that records a server pointer at all).
struct ReconfigureInCbData {
  ares_channel_t *channel;
  bool            done;
};

static void ReconfigureChannelCallback(void *arg, ares_status_t status,
                                       size_t timeouts,
                                       const ares_dns_record_t *dnsrec) {
  ReconfigureInCbData *data = static_cast<ReconfigureInCbData *>(arg);
  (void)status;
  (void)timeouts;
  (void)dnsrec;
  data->done = true;
  /* Frees every server absent from the new configuration. */
  ares_set_servers_csv(data->channel, ARES_TEST_DEAD_SERVER);
}

TEST_P(MockUDPChannelTest, ReconfigureInCallbackStaleRequeueServer) {
  DNSPacket okrsp;
  okrsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 100, {1, 2, 3, 4}));
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &okrsp));

  /* FORMERR with no OPT record: the server looks like it does not understand
   * EDNS, so the query is queued for retry to this same server. */
  DNSPacket formerr;
  formerr.set_response().set_aa().set_rcode(FORMERR)
    .add_question(new DNSQuestion("www.example.com", T_A));
  ON_CALL(server_, OnRequest("www.example.com", T_A))
    .WillByDefault(SetReply(&server_, &formerr));

  ReconfigureInCbData data;
  data.channel = channel_;
  data.done    = false;

  QueryResult second;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    ReconfigureChannelCallback, &data, NULL);
  ares_query_dnsrec(channel_, "www.example.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &second, NULL);

  /* Both replies have to be consumed in a single pass so they share one
   * deferred-requeue scope -- that is what puts the ENDQUERY entry whose
   * callback reconfigures ahead of the REQUEUE entry holding a server
   * pointer.  The usual Process() loop lets c-ares read between the two, so
   * they never share a batch; answer both first, then read once. */
  for (int i = 0; i < 4; i++) {
    std::set<ares_socket_t> server_fds = fds();
    fd_set                  r;
    struct timeval          tv   = {0, 20000};
    int                     nfds = 0;
    FD_ZERO(&r);
    for (ares_socket_t fd : server_fds) {
      FD_SET(fd, &r);
      if ((int)fd >= nfds) {
        nfds = (int)fd + 1;
      }
    }
    if (select(nfds, &r, nullptr, nullptr, &tv) <= 0) {
      break;
    }
    for (ares_socket_t fd : server_fds) {
      if (FD_ISSET(fd, &r)) {
        ProcessFD(fd);
      }
    }
  }
  {
    fd_set         readers;
    fd_set         writers;
    struct timeval tv = {0, 0};
    int            nfds;
    FD_ZERO(&readers);
    FD_ZERO(&writers);
    nfds = ares_fds(channel_, &readers, &writers);
    select(nfds, &readers, &writers, nullptr, &tv);
    ares_process(channel_, &readers, &writers);
  }

  EXPECT_TRUE(data.done);

  /* With the fix the FORMERR query is correctly re-dispatched (to the newly
   * configured, unreachable server) rather than going through a freed one, so
   * it is still outstanding here.  Cancel it so its callback runs while its
   * result object is still in scope. */
  ares_cancel(channel_);
  EXPECT_TRUE(second.done_);
}

// ares_servers_remove_stale() destroys each stale server in turn, and that
// reaches application callbacks (ares_destroy_server() -> ares_close_sockets()
// -> ares_requeue_queries() -> end_query()).  A callback that reconfigures the
// servers again destroys the servers the outer loop has not visited yet, so a
// cached "next" node points at freed memory.
struct NestedReconfigureData {
  ares_channel_t *channel;
  bool            nested;
};

static void NestedReconfigureCallback(void *arg, ares_status_t status,
                                      size_t                   timeouts,
                                      const ares_dns_record_t *dnsrec) {
  NestedReconfigureData *data = static_cast<NestedReconfigureData *>(arg);
  (void)status;
  (void)timeouts;
  (void)dnsrec;
  if (data->nested) {
    return;
  }
  data->nested = true;
  // Destroys the stale servers the outer removal loop has not reached yet.
  ares_set_servers_csv(data->channel, "");
}

TEST_F(LibraryTest, NestedReconfigureInCallbackRemoveStale) {
  ares_channel_t     *channel = nullptr;
  struct ares_options opts;
  int                 optmask = 0;

  memset(&opts, 0, sizeof(opts));
  /* One try per server, so tearing them down exhausts the query's retries and
   * runs its callback from inside the removal loop. */
  opts.tries  = 1;
  optmask    |= ARES_OPT_TRIES;
  opts.flags  = ARES_FLAG_NOSEARCH;
  optmask    |= ARES_OPT_FLAGS;

  EXPECT_EQ(ARES_SUCCESS, ares_init_options(&channel, &opts, optmask));
  /* Three servers, so the loop still has entries after destroying the first.
   * Nothing listens on these ports; no traffic is needed. */
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel, ARES_TEST_DEAD_SERVER
                                               "," ARES_TEST_DEAD_SERVER2
                                               "," ARES_TEST_DEAD_SERVER3));

  NestedReconfigureData data;
  data.channel = channel;
  data.nested  = false;

  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel, "www.example.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, NestedReconfigureCallback,
                              &data, NULL));

  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel, ""));
  EXPECT_TRUE(data.nested);

  ares_destroy(channel);
}

// The same nesting, but the nested reconfiguration *installs* a server rather
// than clearing the list.  Restarting the removal walk from the head then
// re-judges that server against the outer call's list, decides it is stale and
// deletes it -- so ares_set_servers_csv() returns success and leaves the
// channel with no servers at all.  Memory-safe and still wrong.
static void NestedReplaceCallback(void *arg, ares_status_t status,
                                  size_t                   timeouts,
                                  const ares_dns_record_t *dnsrec) {
  NestedReconfigureData *data = static_cast<NestedReconfigureData *>(arg);
  (void)status;
  (void)timeouts;
  (void)dnsrec;
  if (data->nested) {
    return;
  }
  data->nested = true;
  // Installs a server the outer loop has never seen.
  ares_set_servers_csv(data->channel, ARES_TEST_DEAD_SERVER2);
}

TEST_F(LibraryTest, NestedReconfigureInCallbackKeepsNestedServers) {
  ares_channel_t     *channel = nullptr;
  struct ares_options opts;
  int                 optmask = 0;

  memset(&opts, 0, sizeof(opts));
  opts.tries  = 1;
  optmask    |= ARES_OPT_TRIES;
  opts.flags  = ARES_FLAG_NOSEARCH;
  optmask    |= ARES_OPT_FLAGS;

  EXPECT_EQ(ARES_SUCCESS, ares_init_options(&channel, &opts, optmask));
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel, ARES_TEST_DEAD_SERVER));

  NestedReconfigureData data;
  data.channel = channel;
  data.nested  = false;

  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel, "www.example.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, NestedReplaceCallback, &data,
                              NULL));

  EXPECT_EQ(ARES_SUCCESS,
            ares_set_servers_csv(channel, ARES_TEST_DEAD_SERVER3));
  EXPECT_TRUE(data.nested);

  // The nested call reconciled the whole list; what it installed must survive.
  char *csv = ares_get_servers_csv(channel);
  ASSERT_NE(nullptr, csv);
  EXPECT_STREQ(ARES_TEST_DEAD_SERVER2, csv);
  ares_free_string(csv);

  ares_destroy(channel);
}

TEST_P(MockUDPChannelTest, CancelInCallbackNoDoubleFree) {
  DNSPacket reply;
  reply.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}));
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &reply));

  CancelInCbData data;
  data.channel = channel_;
  data.done    = false;
  data.cbs     = 0;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    CancelChannelCallback, &data, NULL);
  Process();
  EXPECT_TRUE(data.done);
}

TEST_P(MockUDPChannelTest, GetSock) {
  DNSPacket reply;
  reply.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}));
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &reply));

  ares_socket_t socks[3] = {ARES_SOCKET_BAD, ARES_SOCKET_BAD, ARES_SOCKET_BAD};
  int bitmask;

  bitmask = ares_getsock(channel_, socks, 3);
  EXPECT_EQ(0, bitmask);
  bitmask = ares_getsock(channel_, nullptr, 0);
  EXPECT_EQ(0, bitmask);

  // Ask again with a pending query.
  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  bitmask = ares_getsock(channel_, socks, 3);
  EXPECT_NE(0, bitmask);

  size_t sock_cnt = 0;
  for (size_t i=0; i<3; i++) {
    if (ARES_GETSOCK_READABLE(bitmask, i) || ARES_GETSOCK_WRITABLE(bitmask, i)) {
      EXPECT_NE(ARES_SOCKET_BAD, socks[i]);
      if (socks[i] != ARES_SOCKET_BAD)
        sock_cnt++;
    }
  }
  EXPECT_NE((size_t)0, sock_cnt);

  Process();

  bitmask = ares_getsock(channel_, nullptr, 0);
  EXPECT_EQ(0, bitmask);
}

TEST_P(MockTCPChannelTest, GetSock) {
  DNSPacket reply;
  reply.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}));
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &reply));

  ares_socket_t socks[3] = {ARES_SOCKET_BAD, ARES_SOCKET_BAD, ARES_SOCKET_BAD};
  int bitmask;

  bitmask = ares_getsock(channel_, socks, 3);
  EXPECT_EQ(0, bitmask);
  bitmask = ares_getsock(channel_, nullptr, 0);
  EXPECT_EQ(0, bitmask);

  // Ask again with a pending query.
  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  bitmask = ares_getsock(channel_, socks, 3);
  EXPECT_NE(0, bitmask);

  size_t sock_cnt = 0;
  for (size_t i=0; i<3; i++) {
    if (ARES_GETSOCK_READABLE(bitmask, i) || ARES_GETSOCK_WRITABLE(bitmask, i)) {
      EXPECT_NE(ARES_SOCKET_BAD, socks[i]);
      if (socks[i] != ARES_SOCKET_BAD)
        sock_cnt++;
    }
  }
  EXPECT_NE((size_t)0, sock_cnt);

  Process();

  bitmask = ares_getsock(channel_, nullptr, 0);
  EXPECT_EQ(0, bitmask);
}


TEST_P(MockChannelTest, VerifySocketFunctionCallback) {
  ares_socket_functions sock_funcs;
  memset(&sock_funcs, 0, sizeof(sock_funcs));

  DNSPacket reply;
  reply.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}));
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &reply));

  size_t count = 0;

  sock_funcs.asocket = [](int af, int type, int protocol, void * p) -> ares_socket_t {
    EXPECT_NE(nullptr, p);
    (*reinterpret_cast<size_t *>(p))++;
    return ::socket(af, type, protocol);
  };

  ares_set_socket_functions(channel_, &sock_funcs, &count);

  {
    count = 0;
    HostResult result;
    ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
    Process();

    EXPECT_TRUE(result.done_);
    EXPECT_EQ(ARES_SUCCESS, result.status_);
    EXPECT_EQ(0, result.timeouts_);
    EXPECT_NE((size_t)0, count);
  }

  {
    count = 0;
    ares_channel_t *copy;
    EXPECT_EQ(ARES_SUCCESS, ares_dup(&copy, channel_));

    HostResult result;
    ares_gethostbyname(copy, "www.google.com.", AF_INET, HostCallback, &result);

    ProcessAltChannel(copy);

    EXPECT_TRUE(result.done_);
    ares_destroy(copy);
    EXPECT_NE((size_t)0, count);
    EXPECT_EQ(ARES_SUCCESS, result.status_);
    EXPECT_EQ(0, result.timeouts_);
  }

}

TEST_P(MockChannelTest, DupSocketFunctionCallbackDestroySource) {
  ares_socket_functions sock_funcs;
  memset(&sock_funcs, 0, sizeof(sock_funcs));

  DNSPacket reply;
  reply.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}));
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &reply));

  size_t count = 0;

  sock_funcs.asocket = [](int af, int type, int protocol, void * p) -> ares_socket_t {
    EXPECT_NE(nullptr, p);
    (*reinterpret_cast<size_t *>(p))++;
    return ::socket(af, type, protocol);
  };

  ares_set_socket_functions(channel_, &sock_funcs, &count);

  /* The copy must keep using the socket functions once the channel it was
   * duplicated from is gone. */
  ares_channel_t *copy = nullptr;
  ASSERT_EQ(ARES_SUCCESS, ares_dup(&copy, channel_));
  ares_destroy(channel_);
  channel_ = copy;

  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  Process();

  EXPECT_TRUE(result.done_);
  EXPECT_NE((size_t)0, count);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_EQ(0, result.timeouts_);
}

static const unsigned char *
  fetch_server_cookie(const ares_dns_record_t *dnsrec, size_t *len)
{
  const ares_dns_rr_t *rr  = fetch_rr_opt(dnsrec);
  const unsigned char *val = NULL;
  *len                     = 0;

  if (rr == NULL) {
    return NULL;
  }

  if (!ares_dns_rr_get_opt_byid(rr, ARES_RR_OPT_OPTIONS, ARES_OPT_PARAM_COOKIE,
                                &val, len)) {
    return NULL;
  }

  if (*len <= 8) {
    *len = 0;
    return NULL;
  }

  *len -= 8;
  val  += 8;
  return val;
}

static const unsigned char *
  fetch_client_cookie(const ares_dns_record_t *dnsrec, size_t *len)
{
  const ares_dns_rr_t *rr  = fetch_rr_opt(dnsrec);
  const unsigned char *val = NULL;
  *len                     = 0;

  if (rr == NULL) {
    return NULL;
  }

  if (!ares_dns_rr_get_opt_byid(rr, ARES_RR_OPT_OPTIONS, ARES_OPT_PARAM_COOKIE,
                                &val, len)) {
    return NULL;
  }

  if (*len < 8) {
    *len = 0;
    return NULL;
  }

  *len = 8;
  return val;
}

TEST_P(MockUDPChannelTest, DNSCookieSingle) {
  DNSPacket reply;
  std::vector<byte> server_cookie = { 1, 2, 3, 4, 5, 6, 7, 8 };
  reply.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}))
    .add_additional(new DNSOptRR(0, 0, 0, 1280, { }, server_cookie, false));
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(SetReply(&server_, &reply));

  QueryResult result;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A, QueryCallback, &result, NULL);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(0, result.timeouts_);

  size_t len;
  const unsigned char *returned_cookie = fetch_server_cookie(result.dnsrec_.dnsrec_, &len);
  EXPECT_EQ(len, server_cookie.size());
  EXPECT_TRUE(memcmp(server_cookie.data(), returned_cookie, len) == 0);
}

// Once the server has established DNS Cookies, a reply that does not parse
// cannot have its Cookie checked, so it is dropped even when its header and
// question match the query (RFC 7873 section 5.3).  It neither fails the query
// nor counts against the server; the query times out and the retry succeeds.
TEST_P(MockUDPChannelTest, DNSCookieMalformedReplyDropped)
{
  std::vector<byte> server_cookie = { 1, 2, 3, 4, 5, 6, 7, 8 };
  DNSPacket         reply;
  reply.set_response()
    .set_aa()
    .add_question(new DNSQuestion("0-0.1-1", T_A))
    .add_answer(new DNSARR("0-0.1-1", 0x0100, { 0x01, 0x02, 0x03, 0x04 }))
    .add_additional(new DNSOptRR(0, 0, 0, 1280, {}, server_cookie, false));
  DNSPacket reply_ensurecookie;
  reply_ensurecookie.set_response()
    .set_aa()
    .add_question(new DNSQuestion("0-0.1-1", T_A))
    .add_answer(new DNSARR("0-0.1-1", 0x0100, { 0x01, 0x02, 0x03, 0x04 }))
    .add_additional(new DNSOptRR(0, 0, 0, 1280, {}, server_cookie, true));
  std::vector<byte> truncated = UnparsableReply(0x81);

  EXPECT_CALL(server_, OnRequest("0-0.1-1", T_A))
    .WillOnce(SetReply(&server_, &reply))
    .WillOnce(SetReplyData(&server_, truncated))
    .WillOnce(SetReply(&server_, &reply_ensurecookie));

  /* Establish that the server supports cookies */
  QueryResult result1;
  ares_query_dnsrec(channel_, "0-0.1-1", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &result1, NULL);
  Process();
  EXPECT_TRUE(result1.done_);
  EXPECT_EQ(0, result1.timeouts_);

  QueryResult result2;
  ares_query_dnsrec(channel_, "0-0.1-1", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &result2, NULL);
  Process();
  EXPECT_TRUE(result2.done_);
  EXPECT_EQ(ARES_SUCCESS, result2.status_);
  /* The malformed reply was dropped, not taken as a failure */
  EXPECT_EQ(1, result2.timeouts_);
}

// Whether a reply needs a Cookie is decided per query, as in
// ares_cookie_validate(): a request sent without an OPT RR carries no Cookie,
// so a matching reply that does not parse still fails that query right away,
// even though the server supports Cookies.
TEST_P(MockUDPChannelTest, DNSCookieMalformedReplyNoCookieRequest)
{
  std::vector<byte> server_cookie = { 1, 2, 3, 4, 5, 6, 7, 8 };
  DNSPacket         reply;
  reply.set_response()
    .set_aa()
    .add_question(new DNSQuestion("0-0.1-1", T_A))
    .add_answer(new DNSARR("0-0.1-1", 0x0100, { 0x01, 0x02, 0x03, 0x04 }))
    .add_additional(new DNSOptRR(0, 0, 0, 1280, {}, server_cookie, false));
  std::vector<byte> truncated = UnparsableReply(0x81);

  EXPECT_CALL(server_, OnRequest("0-0.1-1", T_A))
    .WillOnce(SetReply(&server_, &reply))
    .WillRepeatedly(SetReplyData(&server_, truncated));

  /* Establish that the server supports cookies */
  QueryResult result1;
  ares_query_dnsrec(channel_, "0-0.1-1", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &result1, NULL);
  Process();
  EXPECT_TRUE(result1.done_);
  EXPECT_EQ(0, result1.timeouts_);

  /* A request without an OPT RR, so without a Cookie */
  ares_dns_record_t *dnsrec = NULL;
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&dnsrec, 0, ARES_FLAG_RD, ARES_OPCODE_QUERY,
                                   ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_record_query_add(
                            dnsrec, "0-0.1-1", ARES_REC_TYPE_A, ARES_CLASS_IN));
  QueryResult result2;
  EXPECT_EQ(ARES_SUCCESS,
            ares_send_dnsrec(channel_, dnsrec, QueryCallback, &result2, NULL));
  ares_dns_record_destroy(dnsrec);
  Process();
  EXPECT_TRUE(result2.done_);
  EXPECT_EQ(ARES_EBADRESP, result2.status_);
  EXPECT_EQ(0, result2.timeouts_);
}

TEST_P(MockUDPChannelTest, DNSCookieMissingAfterGood) {
  std::vector<byte> server_cookie = { 1, 2, 3, 4, 5, 6, 7, 8 };
  DNSPacket reply;
  reply.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}))
    .add_additional(new DNSOptRR(0, 0, 0, 1280, { }, server_cookie, false));
  DNSPacket reply_nocookie;
  reply_nocookie.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}))
    .add_additional(new DNSOptRR(0, 0, 0, 1280, { }, { }, false));
  DNSPacket reply_ensurecookie;
  reply_ensurecookie.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}))
    .add_additional(new DNSOptRR(0, 0, 0, 1280, { }, server_cookie, true));

  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(SetReply(&server_, &reply))
    .WillOnce(SetReply(&server_, &reply_nocookie))
    .WillOnce(SetReply(&server_, &reply_nocookie))
    .WillOnce(SetReply(&server_, &reply_ensurecookie));

  /* This test will establish the server supports cookies, then the next reply
   * will be missing the server cookie and therefore be rejected.  The query is
   * immediately retried over TCP, where the same reply is accepted.  The query
   * after that goes over UDP again, and it will be verified a server cookie was
   * actually present that matches the server cookie. */
  QueryResult result1;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A, QueryCallback, &result1, NULL);
  Process();
  EXPECT_TRUE(result1.done_);
  EXPECT_EQ(0, result1.timeouts_);

  QueryResult result2;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A, QueryCallback, &result2, NULL);
  Process();
  EXPECT_TRUE(result2.done_);
  EXPECT_EQ(ARES_SUCCESS, result2.status_);
  EXPECT_EQ(0, result2.timeouts_);
  EXPECT_TRUE(server_.LastRequestTCP());

  QueryResult result3;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A, QueryCallback, &result3, NULL);
  Process();
  EXPECT_TRUE(result3.done_);
  EXPECT_EQ(ARES_SUCCESS, result3.status_);
  EXPECT_EQ(0, result3.timeouts_);
  EXPECT_FALSE(server_.LastRequestTCP());

  /* Client cookie should NOT have rotated */
  size_t len1;
  const unsigned char *client_cookie_1 = fetch_client_cookie(result1.dnsrec_.dnsrec_, &len1);
  size_t len3;
  const unsigned char *client_cookie_3 = fetch_client_cookie(result3.dnsrec_.dnsrec_, &len3);
  EXPECT_EQ(len1, 8);
  EXPECT_EQ(len1, len3);
  EXPECT_TRUE(memcmp(client_cookie_1, client_cookie_3, len1) == 0);
}


TEST_P(MockUDPChannelTest, DNSCookieMissingTCPFails) {
  std::vector<byte> server_cookie = { 1, 2, 3, 4, 5, 6, 7, 8 };
  DNSPacket reply;
  reply.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}))
    .add_additional(new DNSOptRR(0, 0, 0, 1280, { }, server_cookie, false));
  DNSPacket reply_nocookie;
  reply_nocookie.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}))
    .add_additional(new DNSOptRR(0, 0, 0, 1280, { }, { }, false));

  bool tcp_attempted = false;
  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(SetReply(&server_, &reply))
    .WillOnce(SetReply(&server_, &reply_nocookie))
    .WillOnce(DoAll(InvokeWithoutArgs([&]() { tcp_attempted = server_.LastRequestTCP(); }),
                    Disconnect(&server_)))
    .WillOnce(SetReply(&server_, &reply_nocookie));

  /* Same as DNSCookieMissingAfterGood, but the server drops the connection when
   * the query is retried over TCP.  The next try must stay on TCP, where the
   * reply is accepted without a cookie. */
  QueryResult result1;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A, QueryCallback, &result1, NULL);
  Process();
  EXPECT_TRUE(result1.done_);

  QueryResult result2;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A, QueryCallback, &result2, NULL);
  Process();
  EXPECT_TRUE(result2.done_);
  EXPECT_EQ(ARES_SUCCESS, result2.status_);
  EXPECT_EQ(0, result2.timeouts_);
  EXPECT_TRUE(tcp_attempted);
  EXPECT_TRUE(server_.LastRequestTCP());
}

TEST_P(MockUDPChannelTest, DNSCookieResetAfterRestore) {
  std::vector<byte> server_cookie = { 1, 2, 3, 4, 5, 6, 7, 8 };
  DNSPacket reply;
  reply.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}))
    .add_additional(new DNSOptRR(0, 0, 0, 1280, { }, server_cookie, false));

  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillRepeatedly(SetReply(&server_, &reply));

  /* Establish cookie support, then reset as after a restore: the next query
   * must carry a new client cookie, and still be answered. */
  QueryResult result1;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A, QueryCallback, &result1, NULL);
  Process();
  EXPECT_TRUE(result1.done_);
  EXPECT_EQ(0, result1.timeouts_);

  EXPECT_EQ(ARES_SUCCESS, ares_reinit_after_restore(channel_));

  QueryResult result2;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A, QueryCallback, &result2, NULL);
  Process();
  EXPECT_TRUE(result2.done_);
  EXPECT_EQ(0, result2.timeouts_);

  size_t len1;
  const unsigned char *client_cookie_1 = fetch_client_cookie(result1.dnsrec_.dnsrec_, &len1);
  size_t len2;
  const unsigned char *client_cookie_2 = fetch_client_cookie(result2.dnsrec_.dnsrec_, &len2);
  EXPECT_EQ(len1, 8);
  EXPECT_EQ(len1, len2);
  EXPECT_TRUE(client_cookie_1 != nullptr && client_cookie_2 != nullptr);
  if (client_cookie_1 != nullptr && client_cookie_2 != nullptr) {
    EXPECT_TRUE(memcmp(client_cookie_1, client_cookie_2, len1) != 0);
  }
}


TEST_P(MockUDPChannelTest, DNSCookieBadLen) {
  std::vector<byte> server_cookie = { 1, 2, 3, 4, 5, 6, 7, 8 };
  std::vector<byte> server_cookie_bad = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xA, 0xB, 0xC, 0xD, 0xE, 0xF, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xA, 0xB, 0xC, 0xD, 0xE, 0xF, 0 };
  DNSPacket reply;
  reply.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}))
    .add_additional(new DNSOptRR(0, 0, 0, 1280, { }, server_cookie, false));
  DNSPacket reply_badcookielen;
  reply_badcookielen.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}))
    .add_additional(new DNSOptRR(0, 0, 0, 1280, { }, server_cookie_bad, false));

  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(SetReply(&server_, &reply_badcookielen))
    .WillOnce(SetReply(&server_, &reply));

  /* This test will send back a malformed cookie len, then when it times out and retry occurs will send back a valid cookie. */
  QueryResult result1;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A, QueryCallback, &result1, NULL);
  Process();
  EXPECT_TRUE(result1.done_);
  EXPECT_EQ(1, result1.timeouts_);
}


TEST_P(MockUDPChannelTest, DNSCookieServerRotate) {
  std::vector<byte> server_cookie = { 1, 2, 3, 4, 5, 6, 7, 8 };
  std::vector<byte> server_cookie_rotate = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0xA, 0xB, 0xC, 0xD, 0xE, 0xF };

  DNSPacket reply_cookie1;
  reply_cookie1.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}))
    .add_additional(new DNSOptRR(0, 0, 0, 1280, {}, server_cookie, false));
  DNSPacket reply_cookie2_badcookie;
  reply_cookie2_badcookie.set_response().set_aa().set_rcode(ARES_RCODE_BADCOOKIE & 0xF)
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}))
    .add_additional(new DNSOptRR((ARES_RCODE_BADCOOKIE >> 4) & 0xFF, 0, 0, 1280, { }, server_cookie_rotate, false));
  DNSPacket reply_cookie2;
  reply_cookie2.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}))
    .add_additional(new DNSOptRR(0, 0, 0, 1280, { }, server_cookie_rotate, true));

  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(SetReply(&server_, &reply_cookie1))
    .WillOnce(SetReply(&server_, &reply_cookie2_badcookie))
    .WillOnce(SetReply(&server_, &reply_cookie2));

  /* This test will establish the server supports cookies, then the next reply
   * the server returns BADCOOKIE indicating the cookie has rotated and
   * returns a new cookie. Then the query will be automatically retried with
   * the newly returned cookie. No timeouts should be indicated, and the
   * client cookie should not rotate. */
  QueryResult result1;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A, QueryCallback, &result1, NULL);
  Process();
  EXPECT_TRUE(result1.done_);
  EXPECT_EQ(0, result1.timeouts_);

  QueryResult result2;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A, QueryCallback, &result2, NULL);
  Process();
  EXPECT_TRUE(result2.done_);
  EXPECT_EQ(0, result2.timeouts_);

  /* Client cookie should NOT have rotated */
  size_t len1;
  const unsigned char *client_cookie_1 = fetch_client_cookie(result1.dnsrec_.dnsrec_, &len1);
  size_t len2;
  const unsigned char *client_cookie_2 = fetch_client_cookie(result2.dnsrec_.dnsrec_, &len2);
  EXPECT_EQ(len1, 8);
  EXPECT_EQ(len1, len2);
  EXPECT_TRUE(memcmp(client_cookie_1, client_cookie_2, len1) == 0);
}

TEST_P(MockUDPChannelTest, DNSCookieUnknownSelfIP) {
  /* The classic ares_set_socket_functions() API installs socket callbacks with
   * no getsockname, so the connection source IP is unknown (AF_UNSPEC).  Per
   * the cookie design that is still expected to work.  Both the learned server
   * cookie and the client cookie must remain stable across queries; a source IP
   * that never changes must not be treated as having changed. */
  ares_socket_functions sock_funcs;
  memset(&sock_funcs, 0, sizeof(sock_funcs));
  ares_set_socket_functions(channel_, &sock_funcs, NULL);

  std::vector<byte> server_cookie = { 1, 2, 3, 4, 5, 6, 7, 8 };

  DNSPacket reply1;
  reply1.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}))
    .add_additional(new DNSOptRR(0, 0, 0, 1280, { }, server_cookie, false));
  /* Second reply requires the client to have echoed back the learned server
   * cookie, proving the anti-spoofing round-trip still functions. */
  DNSPacket reply2;
  reply2.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}))
    .add_additional(new DNSOptRR(0, 0, 0, 1280, { }, server_cookie, true));

  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(SetReply(&server_, &reply1))
    .WillOnce(SetReply(&server_, &reply2));

  QueryResult result1;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A, QueryCallback, &result1, NULL);
  Process();
  EXPECT_TRUE(result1.done_);
  EXPECT_EQ(0, result1.timeouts_);

  QueryResult result2;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A, QueryCallback, &result2, NULL);
  Process();
  EXPECT_TRUE(result2.done_);
  EXPECT_EQ(0, result2.timeouts_);

  /* Client cookie should NOT have rotated */
  size_t len1;
  const unsigned char *client_cookie_1 = fetch_client_cookie(result1.dnsrec_.dnsrec_, &len1);
  size_t len2;
  const unsigned char *client_cookie_2 = fetch_client_cookie(result2.dnsrec_.dnsrec_, &len2);
  EXPECT_EQ(len1, 8);
  EXPECT_EQ(len1, len2);
  EXPECT_TRUE(client_cookie_1 != nullptr && client_cookie_2 != nullptr);
  if (client_cookie_1 != nullptr && client_cookie_2 != nullptr) {
    EXPECT_TRUE(memcmp(client_cookie_1, client_cookie_2, len1) == 0);
  }
}

TEST_P(MockUDPChannelTest, DNSCookieSpoof) {
  std::vector<byte> client_cookie = { 1, 2, 3, 4, 5, 6, 7, 8 };
  std::vector<byte> server_cookie = { 1, 2, 3, 4, 5, 6, 7, 8 };

  DNSPacket reply_spoof;
  reply_spoof.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x05, 0x06, 0x07, 0x08}))
    .add_additional(new DNSOptRR(0, 0, 0, 1280, client_cookie, server_cookie, false));
  DNSPacket reply;
  reply.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}))
    .add_additional(new DNSOptRR(0, 0, 0, 1280, { }, server_cookie, false));

  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(SetReply(&server_, &reply_spoof))
    .WillOnce(SetReply(&server_, &reply))
    .WillOnce(SetReply(&server_, &reply_spoof))
    .WillOnce(SetReply(&server_, &reply));

  /* This test will return a reply that doesn't have the same client cookie as
   * was sent, as a forwarder does that caches replies with their cookie.  The
   * reply must be dropped and the query immediately retried over TCP.  The
   * second query does the same, and starts over UDP again. */
  for (size_t i = 0; i < 2; i++) {
    HostResult result;
    ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
    Process();
    EXPECT_TRUE(result.done_);
    EXPECT_EQ(ARES_SUCCESS, result.status_);
    EXPECT_EQ(0, result.timeouts_);
    EXPECT_TRUE(server_.LastRequestTCP());
    std::stringstream ss;
    ss << result.host_;
    EXPECT_EQ("{'www.google.com' aliases=[] addrs=[1.2.3.4]}", ss.str());
  }
}

TEST_P(MockUDPChannelTest, DNSCookieTCPUpgrade) {
  std::vector<byte> server_cookie = { 1, 2, 3, 4, 5, 6, 7, 8 };

  DNSPacket reply_badcookie;
  reply_badcookie.set_response().set_aa().set_rcode(ARES_RCODE_BADCOOKIE & 0xF)
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}))
    .add_additional(new DNSOptRR((ARES_RCODE_BADCOOKIE >> 4) & 0xFF, 0, 0, 1280, { }, server_cookie, false));
  DNSPacket reply;
  reply.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}))
    .add_additional(new DNSOptRR(0, 0, 0, 1280, { }, { }, false));

  EXPECT_CALL(server_, OnRequest("www.google.com", T_A))
    .WillOnce(SetReply(&server_, &reply_badcookie))
    .WillOnce(SetReply(&server_, &reply_badcookie))
    .WillOnce(SetReply(&server_, &reply_badcookie))
    .WillOnce(SetReply(&server_, &reply));

  /* This test will establish the server supports cookies, but continuously
   * returns BADCOOKIE which is an indicator that there is some form of
   * AnyCast issue across servers, so it upgrades to TCP afterwards.  No
   * timeouts are recorded as the queries are sent back-to-back as immediate
   * reattempts after the response. */
  QueryResult result;
  ares_query_dnsrec(channel_, "www.google.com", ARES_CLASS_IN, ARES_REC_TYPE_A, QueryCallback, &result, NULL);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(0, result.timeouts_);
}


#ifndef WIN32
TEST_P(MockChannelTest, HostAlias) {
  DNSPacket reply;
  reply.set_response().set_aa()
    .add_question(new DNSQuestion("www.google.com", T_A))
    .add_answer(new DNSARR("www.google.com", 0x0100, {0x01, 0x02, 0x03, 0x04}));
  ON_CALL(server_, OnRequest("www.google.com", T_A))
    .WillByDefault(SetReply(&server_, &reply));

  TempFile aliases("\n\n# www commentedout\nwww www.google.com\n");
  EnvValue with_env("HOSTALIASES", aliases.filename());

  HostResult result;
  ares_gethostbyname(channel_, "www", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'www.google.com' aliases=[] addrs=[1.2.3.4]}", ss.str());
}

TEST_P(MockChannelTest, HostAliasMissing) {
  DNSPacket yesfirst;
  yesfirst.set_response().set_aa()
    .add_question(new DNSQuestion("www.first.com", T_A))
    .add_answer(new DNSARR("www.first.com", 0x0200, {2, 3, 4, 5}));
  ON_CALL(server_, OnRequest("www.first.com", T_A))
    .WillByDefault(SetReply(&server_, &yesfirst));

  TempFile aliases("\n\n# www commentedout\nww www.google.com\n");
  EnvValue with_env("HOSTALIASES", aliases.filename());
  HostResult result;
  ares_gethostbyname(channel_, "www", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'www.first.com' aliases=[] addrs=[2.3.4.5]}", ss.str());
}

TEST_P(MockChannelTest, HostAliasMissingFile) {
  DNSPacket yesfirst;
  yesfirst.set_response().set_aa()
    .add_question(new DNSQuestion("www.first.com", T_A))
    .add_answer(new DNSARR("www.first.com", 0x0200, {2, 3, 4, 5}));
  ON_CALL(server_, OnRequest("www.first.com", T_A))
    .WillByDefault(SetReply(&server_, &yesfirst));

  EnvValue with_env("HOSTALIASES", "bogus.mcfile");
  HostResult result;
  ares_gethostbyname(channel_, "www", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'www.first.com' aliases=[] addrs=[2.3.4.5]}", ss.str());
}

TEST_P(MockChannelTest, HostAliasUnreadable) {
  TempFile aliases("www www.google.com\n");
  EXPECT_EQ(chmod(aliases.filename(), 0), 0);

  /* Perform OS sanity checks.  We are observing on Debian after the chmod(fn, 0)
   * that we are still able to fopen() the file which is unexpected.  Skip the
   * test if we observe this behavior */
  struct stat st;
  EXPECT_EQ(stat(aliases.filename(), &st), 0);
  EXPECT_EQ(st.st_mode & (S_IRWXU|S_IRWXG|S_IRWXO), 0);
  FILE *fp = fopen(aliases.filename(), "r");
  if (fp != NULL) {
    if (verbose) std::cerr << "Skipping Test due to OS incompatibility (open file caching)" << std::endl;
    fclose(fp);
    return;
  }

  EnvValue with_env("HOSTALIASES", aliases.filename());

  HostResult result;
  ares_gethostbyname(channel_, "www", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_EFILE, result.status_);
  chmod(aliases.filename(), 0777);
}
#endif

class MockMultiServerChannelTest
  : public MockChannelOptsTest,
    public ::testing::WithParamInterface< std::pair<int, bool> > {
 public:
  MockMultiServerChannelTest(ares_options *opts, int optmask)
    : MockChannelOptsTest(3, GetParam().first, GetParam().second, false, opts, optmask) {}
  void CheckExample() {
    HostResult result;
    ares_gethostbyname(channel_, "www.example.com.", AF_INET, HostCallback, &result);
    Process();
    EXPECT_TRUE(result.done_);
    std::stringstream ss;
    ss << result.host_;
    EXPECT_EQ("{'www.example.com' aliases=[] addrs=[2.3.4.5]}", ss.str());
  }
};

class NoRotateMultiMockTest : public MockMultiServerChannelTest {
 public:
  NoRotateMultiMockTest() : MockMultiServerChannelTest(nullptr, ARES_OPT_NOROTATE) {}
};


TEST_P(NoRotateMultiMockTest, ThirdServer) {
  struct ares_options opts;
  int optmask = 0;
  memset(&opts, 0, sizeof(opts));
  EXPECT_EQ(ARES_SUCCESS, ares_save_options(channel_, &opts, &optmask));
  EXPECT_EQ(ARES_OPT_NOROTATE, (optmask & ARES_OPT_NOROTATE));
  ares_destroy_options(&opts);

  DNSPacket servfailrsp;
  servfailrsp.set_response().set_aa().set_rcode(SERVFAIL)
    .add_question(new DNSQuestion("www.example.com", T_A));
  DNSPacket notimplrsp;
  notimplrsp.set_response().set_aa().set_rcode(NOTIMP)
    .add_question(new DNSQuestion("www.example.com", T_A));
  DNSPacket okrsp;
  okrsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.example.com", T_A))
    .add_answer(new DNSARR("www.example.com", 100, {2,3,4,5}));

  EXPECT_CALL(*servers_[0], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[0].get(), &servfailrsp));
  EXPECT_CALL(*servers_[1], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[1].get(), &notimplrsp));
  EXPECT_CALL(*servers_[2], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[2].get(), &okrsp));
  CheckExample();

  // Second time around, still starts from server [2], as [0] and [1] both
  // recorded failures
  EXPECT_CALL(*servers_[2], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[2].get(), &servfailrsp));
  EXPECT_CALL(*servers_[0], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[0].get(), &notimplrsp));
  EXPECT_CALL(*servers_[1], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[1].get(), &okrsp));
  CheckExample();

  // Third time around, server order is [1] (f0), [2] (f1), [0] (f2), which
  // means [1] will get called twice in a row as after the first call
  // order will be  [1] (f1), [2] (f1), [0] (f2) since sort order is
  // (failure count, index)
  EXPECT_CALL(*servers_[1], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[1].get(), &servfailrsp))
    .WillOnce(SetReply(servers_[1].get(), &notimplrsp));
  EXPECT_CALL(*servers_[2], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[2].get(), &notimplrsp));
  EXPECT_CALL(*servers_[0], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[0].get(), &okrsp));
  CheckExample();
}

TEST_P(NoRotateMultiMockTest, ServerNoResponseFailover) {
  std::vector<byte> nothing;
  DNSPacket okrsp;
  okrsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.example.com", T_A))
    .add_answer(new DNSARR("www.example.com", 100, {2,3,4,5}));

  /* Server #1 works fine on first attempt, then acts like its offline on
   * second, then backonline on the third. */
  EXPECT_CALL(*servers_[0], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[0].get(), &okrsp))
    .WillOnce(SetReplyData(servers_[0].get(), nothing))
    .WillOnce(SetReply(servers_[0].get(), &okrsp));

  /* Server #2 always acts like its offline */
  ON_CALL(*servers_[1], OnRequest("www.example.com", T_A))
    .WillByDefault(SetReplyData(servers_[1].get(), nothing));

  /* Server #3 works fine on first and second request, then no reply on 3rd */
  EXPECT_CALL(*servers_[2], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[2].get(), &okrsp))
    .WillOnce(SetReply(servers_[2].get(), &okrsp))
    .WillOnce(SetReplyData(servers_[2].get(), nothing));

  HostResult result;

  /* 1. First server returns a response on the first request immediately, normal
   *    operation on channel. */
  ares_gethostbyname(channel_, "www.example.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(0, result.timeouts_);
  std::stringstream ss1;
  ss1 << result.host_;
  EXPECT_EQ("{'www.example.com' aliases=[] addrs=[2.3.4.5]}", ss1.str());

  /* 2. On the second request, simulate the first and second servers not
   *    returning a response at all, but the 3rd server works, so should have
   *    2 timeouts. */
  ares_gethostbyname(channel_, "www.example.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(2, result.timeouts_);
  std::stringstream ss2;
  ss2 << result.host_;
  EXPECT_EQ("{'www.example.com' aliases=[] addrs=[2.3.4.5]}", ss2.str());

  /* 3. On the third request, the active server should be #3, so should respond
   *    immediately with no timeouts */
  ares_gethostbyname(channel_, "www.example.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(0, result.timeouts_);
  std::stringstream ss3;
  ss3 << result.host_;
  EXPECT_EQ("{'www.example.com' aliases=[] addrs=[2.3.4.5]}", ss3.str());

  /* 4. On the fourth request, the active server should be #3, but will timeout,
   *    and the first server should then respond */
  ares_gethostbyname(channel_, "www.example.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(1, result.timeouts_);
  std::stringstream ss4;
  ss4 << result.host_;
  EXPECT_EQ("{'www.example.com' aliases=[] addrs=[2.3.4.5]}", ss4.str());
}

#if defined(_WIN32)
#  define SERVER_FAILOVER_RETRY_DELAY 500
#else
#  define SERVER_FAILOVER_RETRY_DELAY 330
#endif

class ServerFailoverOptsMultiMockTest
  : public MockChannelOptsTest,
    public ::testing::WithParamInterface< std::pair<int, bool> > {
 public:
  ServerFailoverOptsMultiMockTest()
    : MockChannelOptsTest(4, GetParam().first, GetParam().second, false,
                          FillOptions(&opts_),
                          ARES_OPT_SERVER_FAILOVER | ARES_OPT_NOROTATE) {}
  void CheckExample() {
    HostResult result;
    ares_gethostbyname(channel_, "www.example.com.", AF_INET, HostCallback, &result);
    Process();
    EXPECT_TRUE(result.done_);
    std::stringstream ss;
    ss << result.host_;
    EXPECT_EQ("{'www.example.com' aliases=[] addrs=[2.3.4.5]}", ss.str());
  }

  static struct ares_options* FillOptions(struct ares_options *opts) {
    memset(opts, 0, sizeof(struct ares_options));
    opts->server_failover_opts.retry_chance = 1;
    opts->server_failover_opts.retry_delay = SERVER_FAILOVER_RETRY_DELAY;
    return opts;
  }
 private:
  struct ares_options opts_;
};

// Test case to trigger server failover behavior. We use a retry chance of
// 100% and a retry delay so that we can test behavior reliably.
TEST_P(ServerFailoverOptsMultiMockTest, ServerFailoverOpts) {
 DNSPacket servfailrsp;
  servfailrsp.set_response().set_aa().set_rcode(SERVFAIL)
    .add_question(new DNSQuestion("www.example.com", T_A));
  DNSPacket okrsp;
  okrsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.example.com", T_A))
    .add_answer(new DNSARR("www.example.com", 100, {2,3,4,5}));

  auto tv_begin = std::chrono::high_resolution_clock::now();
  auto tv_now   = std::chrono::high_resolution_clock::now();
  unsigned int delay_ms;

  // At start all servers are healthy, first server should be selected
  if (verbose) std::cerr << std::chrono::duration_cast<std::chrono::milliseconds>(tv_now - tv_begin).count() << "ms: First server should be selected" << std::endl;
  EXPECT_CALL(*servers_[0], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[0].get(), &okrsp));
  CheckExample();

  // Fail server #0 but leave server #1 as healthy.  This results in server
  // order:
  //  #1 (failures: 0), #2 (failures: 0), #3 (failures: 0), #0 (failures: 1)
  tv_now = std::chrono::high_resolution_clock::now();
  if (verbose) std::cerr << std::chrono::duration_cast<std::chrono::milliseconds>(tv_now - tv_begin).count() << "ms: Server0 will fail but leave Server1 as healthy" << std::endl;
  EXPECT_CALL(*servers_[0], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[0].get(), &servfailrsp));
  EXPECT_CALL(*servers_[1], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[1].get(), &okrsp));
  CheckExample();

  // Sleep for the retry delay (actually a little more than the retry delay to account
  // for unreliable timing, e.g. NTP slew) and send in another query. The real
  // query will be sent to Server #1 (which will succeed) and Server #0 will
  // be probed and return a successful result.  This leaves the server order
  // of:
  //   #0 (failures: 0), #1 (failures: 0), #2 (failures: 0), #3 (failures: 0)
  tv_now = std::chrono::high_resolution_clock::now();
  delay_ms = SERVER_FAILOVER_RETRY_DELAY + (SERVER_FAILOVER_RETRY_DELAY / 10);
  if (verbose) std::cerr << std::chrono::duration_cast<std::chrono::milliseconds>(tv_now - tv_begin).count() << "ms: sleep " << delay_ms << "ms" << std::endl;
  ares_sleep_time(delay_ms);
  tv_now = std::chrono::high_resolution_clock::now();
  if (verbose) std::cerr << std::chrono::duration_cast<std::chrono::milliseconds>(tv_now - tv_begin).count() << "ms: Server0 should be past retry delay and should be probed (successful), server 1 will respond successful for real query" << std::endl;
  EXPECT_CALL(*servers_[0], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[0].get(), &okrsp));
  EXPECT_CALL(*servers_[1], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[1].get(), &okrsp));
  CheckExample();


  // Fail all servers for the first round of tries. On the second round, #0
  // responds successfully. This should leave server order of:
  //   #1 (failures: 0), #2 (failures: 1), #3 (failures: 1), #0 (failures: 2)
  // NOTE: A single query being retried won't spawn probes to downed servers,
  //       only an initial query attempt is eligible to spawn probes.  So
  //       no probes are sent for this test.
  tv_now = std::chrono::high_resolution_clock::now();
  if (verbose) std::cerr << std::chrono::duration_cast<std::chrono::milliseconds>(tv_now - tv_begin).count() << "ms: All 4 servers will fail on the first attempt, server 0 will fail on second. Server 1 will succeed on second." << std::endl;
  EXPECT_CALL(*servers_[0], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[0].get(), &servfailrsp))
    .WillOnce(SetReply(servers_[0].get(), &servfailrsp));
  EXPECT_CALL(*servers_[1], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[1].get(), &servfailrsp))
    .WillOnce(SetReply(servers_[1].get(), &okrsp));
  EXPECT_CALL(*servers_[2], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[2].get(), &servfailrsp));
  EXPECT_CALL(*servers_[3], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[3].get(), &servfailrsp));
  CheckExample();


  // Sleep for the retry delay and send in another query. Server #1 is the
  // highest priority server and will respond with success, however a probe
  // will be sent for Server #2 which will succeed:
  //  #1 (failures: 0), #2 (failures: 0), #3 (failures: 1 - expired), #0 (failures: 2 - expired)
  tv_now = std::chrono::high_resolution_clock::now();
  delay_ms = SERVER_FAILOVER_RETRY_DELAY + (SERVER_FAILOVER_RETRY_DELAY / 10);
  if (verbose) std::cerr << std::chrono::duration_cast<std::chrono::milliseconds>(tv_now - tv_begin).count() << "ms: sleep " << delay_ms << "ms" << std::endl;
  ares_sleep_time(delay_ms);
  tv_now = std::chrono::high_resolution_clock::now();
  if (verbose) std::cerr << std::chrono::duration_cast<std::chrono::milliseconds>(tv_now - tv_begin).count() << "ms: Past retry delay, will query Server 1 and probe Server 2, both will succeed." << std::endl;
  EXPECT_CALL(*servers_[1], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[1].get(), &okrsp));
  EXPECT_CALL(*servers_[2], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[2].get(), &okrsp));
  CheckExample();

  // Cause another server to fail so we have at least one non-expired failed
  // server and one expired failed server.  #1 is highest priority, which we
  // will fail, #2 will succeed, and #3 will be probed and succeed:
  //  #2 (failures: 0), #3 (failures: 0), #1 (failures: 1 not expired), #0 (failures: 2 expired)
  tv_now = std::chrono::high_resolution_clock::now();
  if (verbose) std::cerr << std::chrono::duration_cast<std::chrono::milliseconds>(tv_now - tv_begin).count() << "ms: Will query Server 1 and fail, Server 2 will answer successfully. Server 3 will be probed and succeed." << std::endl;
  EXPECT_CALL(*servers_[1], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[1].get(), &servfailrsp));
  EXPECT_CALL(*servers_[2], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[2].get(), &okrsp));
  EXPECT_CALL(*servers_[3], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[3].get(), &okrsp));
  // #1's retry delay starts when its failure is processed, somewhere between
  // these two points.  The monotonic clock matches the one c-ares uses.
  auto s1_fail_earliest = std::chrono::steady_clock::now();
  CheckExample();
  auto s1_fail_latest = std::chrono::steady_clock::now();

  // We need to make sure that if there is a failed server that is higher
  // priority but not yet expired that it will probe the next failed server
  // instead. In this case #2 is the server that the query will go to and
  // succeed, and then a probe will be sent for #0 (since #1 is not expired) and
  // succeed. This will leave the servers in this state:
  //   #0 (failures: 0), #2 (failures: 0), #3 (failures: 0),
  //   #1 (failures: 1 not expired)
  //
  // The probe target is chosen while ares_gethostbyname() runs, so once it
  // returns we know whether #1 was certainly still inside its retry delay
  // (less 10% for clock differences, as the sleeps above add 10%).
  // A runner stall (seen on macOS CI) can push us past that point; #1 may
  // then legitimately be probed instead of #0, so accept a probe of either,
  // and only in that case.
  tv_now = std::chrono::high_resolution_clock::now();
  if (verbose) std::cerr << std::chrono::duration_cast<std::chrono::milliseconds>(tv_now - tv_begin).count() << "ms: Retry delay has not been hit yet. Server2 will be queried and succeed. Server 0 (not server 1 due to non-expired retry delay) will be probed and succeed." << std::endl;
  HostResult result;
  ares_gethostbyname(channel_, "www.example.com.", AF_INET, HostCallback,
                     &result);
  auto   s1_failed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::steady_clock::now() - s1_fail_earliest)
                          .count();
  size_t probed       = 0;  // Server that received the probe
  int    probes       = 0;
  EXPECT_CALL(*servers_[2], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[2].get(), &okrsp));
  if (s1_failed_ms <
      SERVER_FAILOVER_RETRY_DELAY - (SERVER_FAILOVER_RETRY_DELAY / 10)) {
    EXPECT_CALL(*servers_[0], OnRequest("www.example.com", T_A))
      .WillOnce(SetReply(servers_[0].get(), &okrsp));
    probes = 1;
  } else {
    if (verbose) {
      std::cerr << s1_failed_ms
                << "ms since Server1 failed, its retry delay may have expired, "
                   "accepting a probe of Server 0 or Server 1"
                << std::endl;
    }
    for (size_t i = 0; i < 2; i++) {
      EXPECT_CALL(*servers_[i], OnRequest("www.example.com", T_A))
        .Times(::testing::AtMost(1))
        .WillRepeatedly(DoAll(InvokeWithoutArgs([&probed, &probes, i]() {
                                probed = i;
                                probes++;
                              }),
                              SetReply(servers_[i].get(), &okrsp)));
    }
  }
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(1, probes);
  std::stringstream ss;
  ss << result.host_;
  EXPECT_EQ("{'www.example.com' aliases=[] addrs=[2.3.4.5]}", ss.str());

  // Finally we sleep until the retry delay of Server #1 has certainly expired,
  // send another query, which should succeed on Server #0, and also probe
  // Server #1 which will also succeed.  (If Server #1 was the one probed
  // above, the roles are swapped: the query goes to #1 and #0 is probed.)
  tv_now = std::chrono::high_resolution_clock::now();

  unsigned int elapsed_time =
    (unsigned int)std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::steady_clock::now() - s1_fail_latest)
      .count();
  delay_ms = (SERVER_FAILOVER_RETRY_DELAY) + (SERVER_FAILOVER_RETRY_DELAY / 10);
  if (elapsed_time > delay_ms) {
    if (verbose) std::cerr << "elapsed duration " << elapsed_time << "ms greater than desired delay of " << delay_ms << "ms, not sleeping" << std::endl;
  } else {
    delay_ms -= elapsed_time; // subtract already elapsed time
    if (verbose) std::cerr << std::chrono::duration_cast<std::chrono::milliseconds>(tv_now - tv_begin).count() << "ms: sleep " << delay_ms << "ms" << std::endl;
    ares_sleep_time(delay_ms);
  }
  tv_now = std::chrono::high_resolution_clock::now();
  if (verbose) std::cerr << std::chrono::duration_cast<std::chrono::milliseconds>(tv_now - tv_begin).count() << "ms: Retry delay has expired on Server1, Server 0 will be queried and succeed, Server 1 will be probed and succeed." << std::endl;
  EXPECT_CALL(*servers_[probed], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[probed].get(), &okrsp));
  EXPECT_CALL(*servers_[1 - probed], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[1 - probed].get(), &okrsp));
  CheckExample();
};


// Test that probe_pending flag is properly cleared when a probe times out,
// by testing a scenario where a server is probed, the probe times out, and
// then the server is probed again.
TEST_P(ServerFailoverOptsMultiMockTest, ProbeAfterProbeTimeout) {
  std::vector<byte> nothing;
  DNSPacket okrsp;
  okrsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.example.com", T_A))
    .add_answer(new DNSARR("www.example.com", 100, {2,3,4,5}));

  auto tv_begin = std::chrono::high_resolution_clock::now();
  auto tv_now   = std::chrono::high_resolution_clock::now();
  unsigned int delay_ms;

  // First, fail server #0 so it becomes marked as failed
  if (verbose) std::cerr << std::chrono::duration_cast<std::chrono::milliseconds>(tv_now - tv_begin).count() << "ms: Failing Server0 with timeout" << std::endl;
  EXPECT_CALL(*servers_[0], OnRequest("www.example.com", T_A))
    .WillOnce(SetReplyData(servers_[0].get(), nothing));
  EXPECT_CALL(*servers_[1], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[1].get(), &okrsp));
  HostResult result1;
  ares_gethostbyname(channel_, "www.example.com.", AF_INET, HostCallback, &result1);
  Process();
  EXPECT_TRUE(result1.done_);

  // Sleep past the retry delay and send another query
  // This should trigger a probe to server #0, which will timeout
  tv_now = std::chrono::high_resolution_clock::now();
  delay_ms = SERVER_FAILOVER_RETRY_DELAY + (SERVER_FAILOVER_RETRY_DELAY / 10);
  if (verbose) std::cerr << std::chrono::duration_cast<std::chrono::milliseconds>(tv_now - tv_begin).count() << "ms: sleep " << delay_ms << "ms" << std::endl;
  ares_sleep_time(delay_ms);
  tv_now = std::chrono::high_resolution_clock::now();

  if (verbose) std::cerr << std::chrono::duration_cast<std::chrono::milliseconds>(tv_now - tv_begin).count() << "ms: Sending query that triggers probe to Server0, probe will timeout" << std::endl;
  // Server #1 will handle the real query, Server #0 will be probed and timeout
  EXPECT_CALL(*servers_[1], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[1].get(), &okrsp));
  EXPECT_CALL(*servers_[0], OnRequest("www.example.com", T_A))
    .WillOnce(SetReplyData(servers_[0].get(), nothing));  // Probe times out
  HostResult result2;
  ares_gethostbyname(channel_, "www.example.com.", AF_INET, HostCallback, &result2);
  Process();
  EXPECT_TRUE(result2.done_);

  // Sleep past the retry delay again
  // The next query will trigger another probe to server #0
  tv_now = std::chrono::high_resolution_clock::now();
  delay_ms = SERVER_FAILOVER_RETRY_DELAY + (SERVER_FAILOVER_RETRY_DELAY / 10);
  if (verbose) std::cerr << std::chrono::duration_cast<std::chrono::milliseconds>(tv_now - tv_begin).count() << "ms: sleep " << delay_ms << "ms again" << std::endl;
  ares_sleep_time(delay_ms);
  tv_now = std::chrono::high_resolution_clock::now();

  if (verbose) std::cerr << std::chrono::duration_cast<std::chrono::milliseconds>(tv_now - tv_begin).count() << "ms: Sending another query - should trigger another probe to Server0" << std::endl;
  // Server #1 will handle the real query
  // Server #0 should be probed again
  EXPECT_CALL(*servers_[1], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[1].get(), &okrsp));
  EXPECT_CALL(*servers_[0], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[0].get(), &okrsp));
  HostResult result3;
  ares_gethostbyname(channel_, "www.example.com.", AF_INET, HostCallback, &result3);
  Process();
  EXPECT_TRUE(result3.done_);
}

struct CancelProbeCallbackArg {
  ares_channel_t *channel;
  HostResult     *result;
  bool            probe_received;
};

static void CancelProbeCallback(void *arg, int status, int timeouts,
                                struct hostent *hostent)
{
  CancelProbeCallbackArg *data = static_cast<CancelProbeCallbackArg *>(arg);

  HostCallback(data->result, status, timeouts, hostent);
  /* Only cancel once the probe is known to be outstanding on server #0,
   * otherwise the mock server's request handler cancels when it sees it. */
  if (status == ARES_SUCCESS && data->probe_received) {
    ares_cancel(data->channel);
  }
}

// A probe is an ordinary internal query, but its completion also clears the
// server's probe_pending flag.  Verify that cancelling an outstanding probe
// performs that completion bookkeeping and permits a later probe.
TEST_P(ServerFailoverOptsMultiMockTest, ProbeAfterCancel)
{
  std::vector<byte> nothing;
  DNSPacket         failoverrsp;
  failoverrsp.set_response()
    .set_aa()
    .add_question(new DNSQuestion("fail.example.com", T_A))
    .add_answer(new DNSARR("fail.example.com", 100, { 2, 3, 4, 5 }));
  DNSPacket cancelrsp;
  cancelrsp.set_response()
    .set_aa()
    .add_question(new DNSQuestion("cancel-probe.example.com", T_A))
    .add_answer(new DNSARR("cancel-probe.example.com", 100, { 2, 3, 4, 5 }));
  DNSPacket reprobersp;
  reprobersp.set_response()
    .set_aa()
    .add_question(new DNSQuestion("reprobe.example.com", T_A))
    .add_answer(new DNSARR("reprobe.example.com", 100, { 2, 3, 4, 5 }));

  // Mark server #0 failed while allowing the request to complete on #1.
  EXPECT_CALL(*servers_[0], OnRequest("fail.example.com", T_A))
    .WillOnce(SetReplyData(servers_[0].get(), nothing));
  EXPECT_CALL(*servers_[1], OnRequest("fail.example.com", T_A))
    .WillOnce(SetReply(servers_[1].get(), &failoverrsp));
  HostResult failover_result;
  ares_gethostbyname(channel_, "fail.example.com.", AF_INET, HostCallback,
                     &failover_result);
  Process();
  EXPECT_TRUE(failover_result.done_);

  ares_sleep_time(SERVER_FAILOVER_RETRY_DELAY +
                  (SERVER_FAILOVER_RETRY_DELAY / 10));

  // The request succeeds on #1 while an unanswered probe is sent to #0.
  // Cancel once both the request has completed and #0 has received the probe,
  // so only that probe is left to cancel.  Which happens first depends on the
  // transport: a UDP probe (or a TCP one sent with TCP Fast Open) is written
  // immediately, but without TFO the probe waits for its TCP connect to
  // complete and #1 may answer the request before #0 sees the probe.
  HostResult             cancel_result;
  CancelProbeCallbackArg cancel_arg = { channel_, &cancel_result, false };
  EXPECT_CALL(*servers_[1], OnRequest("cancel-probe.example.com", T_A))
    .WillOnce(SetReply(servers_[1].get(), &cancelrsp));
  EXPECT_CALL(*servers_[0], OnRequest("cancel-probe.example.com", T_A))
    .WillOnce(
      DoAll(SetReplyData(servers_[0].get(), nothing), InvokeWithoutArgs([&]() {
              cancel_arg.probe_received = true;
              if (cancel_result.done_) {
                ares_cancel(channel_);
              }
            })));
  ares_gethostbyname(channel_, "cancel-probe.example.com.", AF_INET,
                     CancelProbeCallback, &cancel_arg);
  Process();
  EXPECT_TRUE(cancel_result.done_);
  EXPECT_EQ(ARES_SUCCESS, cancel_result.status_);

  // Server #0 is still failed and eligible for probing.  It should receive a
  // new probe if cancellation cleared probe_pending for the previous one.
  EXPECT_CALL(*servers_[1], OnRequest("reprobe.example.com", T_A))
    .WillOnce(SetReply(servers_[1].get(), &reprobersp));
  EXPECT_CALL(*servers_[0], OnRequest("reprobe.example.com", T_A))
    .WillOnce(SetReply(servers_[0].get(), &reprobersp));
  HostResult reprobe_result;
  ares_gethostbyname(channel_, "reprobe.example.com.", AF_INET, HostCallback,
                     &reprobe_result);
  Process();
  EXPECT_TRUE(reprobe_result.done_);
}

// Refuses the next TCP connection if the bool passed as data is set, clears it
static int RefuseTCPConfigureCallback(ares_socket_t fd, int type, void *data) {
  bool *refuse_tcp = reinterpret_cast<bool *>(data);
  (void)fd;
  if (type != SOCK_STREAM || !*refuse_tcp) {
    return 0;
  }
  *refuse_tcp = false;
  return -1;
}

// Same as ProbeAfterProbeTimeout, but the reply to the probe is missing the DNS
// Cookie the server is known to support, and connecting to it over TCP fails.
TEST_P(ServerFailoverOptsMultiMockTest, ProbeAfterProbeMissingDNSCookie) {
  if (GetParam().second) {
    return; /* DNS Cookies are only used over UDP */
  }
  std::vector<byte> server_cookie = { 1, 2, 3, 4, 5, 6, 7, 8 };
  DNSPacket cookiersp;
  cookiersp.set_response().set_aa()
    .add_question(new DNSQuestion("www.example.com", T_A))
    .add_answer(new DNSARR("www.example.com", 100, {2,3,4,5}))
    .add_additional(new DNSOptRR(0, 0, 0, 1280, { }, server_cookie, false));
  DNSPacket nocookiersp;
  nocookiersp.set_response().set_aa()
    .add_question(new DNSQuestion("www.example.com", T_A))
    .add_answer(new DNSARR("www.example.com", 100, {2,3,4,5}));
  unsigned int delay_ms = SERVER_FAILOVER_RETRY_DELAY + (SERVER_FAILOVER_RETRY_DELAY / 10);

  bool refuse_tcp = true;
  ares_set_socket_configure_callback(channel_, RefuseTCPConfigureCallback, &refuse_tcp);

  // Server #0 supports cookies, then fails as it doesn't return one.  The query
  // stays on TCP when it moves on to server #1.
  EXPECT_CALL(*servers_[0], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[0].get(), &cookiersp))
    .WillOnce(SetReply(servers_[0].get(), &nocookiersp));
  EXPECT_CALL(*servers_[1], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[1].get(), &nocookiersp));
  CheckExample();
  CheckExample();
  EXPECT_FALSE(refuse_tcp);
  EXPECT_TRUE(servers_[1]->LastRequestTCP());

  // Past the retry delay server #0 is probed, which fails the same way
  refuse_tcp = true;
  ares_sleep_time(delay_ms);
  EXPECT_CALL(*servers_[0], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[0].get(), &nocookiersp));
  EXPECT_CALL(*servers_[1], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[1].get(), &nocookiersp));
  CheckExample();
  EXPECT_FALSE(refuse_tcp);

  // Past the retry delay again, server #0 must be probed again and recover
  ares_sleep_time(delay_ms);
  EXPECT_CALL(*servers_[0], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[0].get(), &cookiersp));
  EXPECT_CALL(*servers_[1], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[1].get(), &nocookiersp));
  CheckExample();
}

class ServerRecoveryMultiMockTest
  : public MockChannelOptsTest,
    public ::testing::WithParamInterface< std::pair<int, bool> > {
 public:
  ServerRecoveryMultiMockTest()
    : MockChannelOptsTest(2, GetParam().first, GetParam().second, false,
                          FillOptions(&opts_),
                          ARES_OPT_SERVER_FAILOVER | ARES_OPT_NOROTATE) {}

  static struct ares_options* FillOptions(struct ares_options *opts) {
    memset(opts, 0, sizeof(struct ares_options));
    opts->server_failover_opts.retry_chance = 1;
    opts->server_failover_opts.retry_delay = SERVER_FAILOVER_RETRY_DELAY;
    return opts;
  }
 private:
  struct ares_options opts_;
};

TEST_P(ServerRecoveryMultiMockTest, ProbeAfterQueryIdExhaustion)
{
  if (GetParam().second) {
    GTEST_SKIP() << "Saturation relies on the UDP send override.";
  }

  /* Every query must hold a query ID of its own: identical queries would
   * otherwise share one. */
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_query_queue_options(channel_, 0, 0, ARES_FALSE));

  const size_t             max_queries = 65536;
  std::vector<QueryResult> pending(max_queries);
  bool                     fail_send  = false;
  ares_socket_functions    sock_funcs = {};
  sock_funcs.asendv                   = QueryIdExhaustionSendv;
  ares_set_socket_functions(channel_, &sock_funcs, &fail_send);

  for (size_t i = 0; i < 2; i++) {
    EXPECT_CALL(*servers_[i], OnRequest("pending.example", T_A)).Times(0);
  }

  /* Fill while all servers are healthy so no earlier probe can be pending. */
  for (size_t i = 0; i < max_queries - 2; i++) {
    EXPECT_EQ(ARES_SUCCESS,
              ares_query_dnsrec(channel_, "pending.example", ARES_CLASS_IN,
                                ARES_REC_TYPE_A, QueryCallback, &pending[i],
                                nullptr));
  }

  /* Fail #0 and requeue onto #1 without running the event loop or timeouts.
   * Retries do not probe, leaving one query ID free. */
  fail_send = true;
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "pending.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, QueryCallback,
                              &pending[max_queries - 2], nullptr));
  EXPECT_FALSE(fail_send);
  EXPECT_EQ(max_queries - 1, ares_queue_active_queries(channel_));
  ares_sleep_time(SERVER_FAILOVER_RETRY_DELAY +
                  (SERVER_FAILOVER_RETRY_DELAY / 10));

  /* The last ordinary query fits, but its probe of #0 must be rejected. */
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "pending.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, QueryCallback, &pending.back(),
                              nullptr));
  EXPECT_EQ(max_queries, ares_queue_active_queries(channel_));

  ares_cancel(channel_);
  ares_set_socket_functions(channel_, nullptr, nullptr);
  EXPECT_EQ(0, ares_queue_active_queries(channel_));
  for (size_t i = 0; i < max_queries; i++) {
    EXPECT_TRUE(pending[i].done_);
    EXPECT_EQ(ARES_ECANCELLED, pending[i].status_);
  }

  DNSPacket reply;
  reply.set_response()
    .set_aa()
    .add_question(new DNSQuestion("recovered.example", T_A))
    .add_answer(new DNSARR("recovered.example", 100, { 1, 2, 3, 4 }));
  EXPECT_CALL(*servers_[1], OnRequest("recovered.example", T_A))
    .Times(testing::AtLeast(1))
    .WillRepeatedly(SetReply(servers_[1].get(), &reply));
  EXPECT_CALL(*servers_[0], OnRequest("recovered.example", T_A))
    .Times(testing::AtLeast(1))
    .WillRepeatedly(SetReply(servers_[0].get(), &reply));

  QueryResult recovered;
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "recovered.example", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, QueryCallback, &recovered,
                              nullptr));
  /* The probe of #0 is not counted, but #0 must get it, as expected above. */
  EXPECT_EQ(1, ares_queue_active_queries(channel_));
  Process();
  EXPECT_TRUE(recovered.done_);
  EXPECT_EQ(ARES_SUCCESS, recovered.status_);
}

// Test that when every server has failures, a query sent to a failed server
// still spawns a probe of another failed server.  Without this, a server
// that recovers from an extended outage while another (better-sorted) server
// is still failing is never noticed until the failure counts catch up
// ("sticky recovery").
TEST_P(ServerRecoveryMultiMockTest, StickyRecoveryProbe) {
  DNSPacket servfailrsp;
  servfailrsp.set_response().set_aa().set_rcode(SERVFAIL)
    .add_question(new DNSQuestion("www.example.com", T_A));
  DNSPacket okrsp;
  okrsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.example.com", T_A))
    .add_answer(new DNSARR("www.example.com", 100, {2,3,4,5}));
  unsigned int delay_ms = SERVER_FAILOVER_RETRY_DELAY +
                          (SERVER_FAILOVER_RETRY_DELAY / 10);

  // Fail all attempts of the first query so both servers end up failed.
  // Attempts alternate between the servers as each failure re-sorts the
  // list, so each server sees 3 requests (2 servers x 3 tries).  No probes
  // are spawned: retries never probe, and the initial attempt is sent while
  // all servers are still healthy.
  EXPECT_CALL(*servers_[0], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[0].get(), &servfailrsp))
    .WillOnce(SetReply(servers_[0].get(), &servfailrsp))
    .WillOnce(SetReply(servers_[0].get(), &servfailrsp));
  EXPECT_CALL(*servers_[1], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[1].get(), &servfailrsp))
    .WillOnce(SetReply(servers_[1].get(), &servfailrsp))
    .WillOnce(SetReply(servers_[1].get(), &servfailrsp));
  HostResult result1;
  ares_gethostbyname(channel_, "www.example.com.", AF_INET, HostCallback,
                     &result1);
  Process();
  EXPECT_TRUE(result1.done_);
  EXPECT_EQ(ARES_ESERVFAIL, result1.status_);

  // Sleep past the retry delay so both servers are eligible for probing.
  ares_sleep_time(delay_ms);

  // Server #0 recovers.  The query is sent to server #0 (both servers have
  // equal failure counts and #0 failed least recently).  Even though the
  // chosen server has failures, a probe must be spawned to the other failed
  // server (#1), which is still down.
  EXPECT_CALL(*servers_[0], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[0].get(), &okrsp));
  EXPECT_CALL(*servers_[1], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[1].get(), &servfailrsp));
  HostResult result2;
  ares_gethostbyname(channel_, "www.example.com.", AF_INET, HostCallback,
                     &result2);
  Process();
  EXPECT_TRUE(result2.done_);
  EXPECT_EQ(ARES_SUCCESS, result2.status_);

  // Sleep past the retry delay again so server #1 is once more eligible for
  // probing.
  ares_sleep_time(delay_ms);

  // Server #1 has now recovered.  The query goes to healthy server #0 and a
  // probe is spawned to server #1 which succeeds, marking it healthy again.
  EXPECT_CALL(*servers_[0], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[0].get(), &okrsp));
  EXPECT_CALL(*servers_[1], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[1].get(), &okrsp));
  HostResult result3;
  ares_gethostbyname(channel_, "www.example.com.", AF_INET, HostCallback,
                     &result3);
  Process();
  EXPECT_TRUE(result3.done_);
  EXPECT_EQ(ARES_SUCCESS, result3.status_);
}

// Issue 1430: a probe resends the triggering request to a failed server.  For
// an UPDATE that would apply the change to a second server, so only QUERY
// requests may trigger probes.
TEST_P(ServerRecoveryMultiMockTest, UpdateDoesNotProbe)
{
  DNSPacket servfailrsp;
  servfailrsp.set_response().set_aa().set_rcode(SERVFAIL).add_question(
    new DNSQuestion("www.example.com", T_A));
  DNSPacket okrsp;
  okrsp.set_response()
    .set_aa()
    .add_question(new DNSQuestion("www.example.com", T_A))
    .add_answer(new DNSARR("www.example.com", 100, { 2, 3, 4, 5 }));
  DNSPacket updatersp;
  updatersp.opcode_ = O_UPDATE;
  updatersp.set_response().set_aa().add_question(
    new DNSQuestion("example.com", T_SOA));

  // Fail server #0 so it becomes eligible for probing.
  EXPECT_CALL(*servers_[0], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[0].get(), &servfailrsp));
  EXPECT_CALL(*servers_[1], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[1].get(), &okrsp));
  HostResult result;
  ares_gethostbyname(channel_, "www.example.com.", AF_INET, HostCallback,
                     &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);

  ares_sleep_time(SERVER_FAILOVER_RETRY_DELAY +
                  (SERVER_FAILOVER_RETRY_DELAY / 10));

  // The UPDATE goes to healthy server #1 only; failed server #0 must not
  // receive a probe copy of it.
  EXPECT_CALL(*servers_[0], OnRequest("example.com", T_SOA)).Times(0);
  EXPECT_CALL(*servers_[1], OnRequest("example.com", T_SOA))
    .WillOnce(SetReply(servers_[1].get(), &updatersp));

  ares_dns_record_t *req = nullptr;
  EXPECT_EQ(ARES_SUCCESS, ares_dns_record_create(&req, 0, 0, ARES_OPCODE_UPDATE,
                                                 ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(req, "example.com", ARES_REC_TYPE_SOA,
                                      ARES_CLASS_IN));
  QueryResult qr;
  EXPECT_EQ(ARES_SUCCESS,
            ares_send_dnsrec(channel_, req, QueryCallback, &qr, nullptr));
  Process();
  EXPECT_TRUE(qr.done_);
  EXPECT_EQ(ARES_SUCCESS, qr.status_);
  ares_dns_record_destroy(req);
}

class ServerRecoveryNoProbeMultiMockTest
  : public MockChannelOptsTest,
    public ::testing::WithParamInterface< std::pair<int, bool> > {
 public:
  ServerRecoveryNoProbeMultiMockTest()
    : MockChannelOptsTest(2, GetParam().first, GetParam().second, false,
                          FillOptions(&opts_),
                          ARES_OPT_SERVER_FAILOVER | ARES_OPT_NOROTATE) {}

  static struct ares_options* FillOptions(struct ares_options *opts) {
    memset(opts, 0, sizeof(struct ares_options));
    // Probing disabled: recovery must come from server selection alone
    opts->server_failover_opts.retry_chance = 0;
    opts->server_failover_opts.retry_delay = SERVER_FAILOVER_RETRY_DELAY;
    return opts;
  }
 private:
  struct ares_options opts_;
};

// Test that with probing disabled, a server whose failure count went stale
// during an outage is still retried once an actively-failing server reaches
// the same count: servers with equal failure counts are tried
// least-recently-failed first rather than in configuration order.
TEST_P(ServerRecoveryNoProbeMultiMockTest, StickyRecoveryTieBreak) {
  DNSPacket servfailrsp;
  servfailrsp.set_response().set_aa().set_rcode(SERVFAIL)
    .add_question(new DNSQuestion("www.example.com", T_A));
  DNSPacket okrsp;
  okrsp.set_response().set_aa()
    .add_question(new DNSQuestion("www.example.com", T_A))
    .add_answer(new DNSARR("www.example.com", 100, {2,3,4,5}));

  // Fail all attempts of the first query so both servers end up failed with
  // a failure count of 3 (2 servers x 3 tries, alternating).
  EXPECT_CALL(*servers_[0], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[0].get(), &servfailrsp))
    .WillOnce(SetReply(servers_[0].get(), &servfailrsp))
    .WillOnce(SetReply(servers_[0].get(), &servfailrsp));
  EXPECT_CALL(*servers_[1], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[1].get(), &servfailrsp))
    .WillOnce(SetReply(servers_[1].get(), &servfailrsp))
    .WillOnce(SetReply(servers_[1].get(), &servfailrsp));
  HostResult result1;
  ares_gethostbyname(channel_, "www.example.com.", AF_INET, HostCallback,
                     &result1);
  Process();
  EXPECT_TRUE(result1.done_);
  EXPECT_EQ(ARES_ESERVFAIL, result1.status_);

  // Server #0 recovers briefly: the next query succeeds and resets its
  // failure count, while server #1 stays failed with its count frozen at 3.
  EXPECT_CALL(*servers_[0], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[0].get(), &okrsp));
  HostResult result2;
  ares_gethostbyname(channel_, "www.example.com.", AF_INET, HostCallback,
                     &result2);
  Process();
  EXPECT_TRUE(result2.done_);
  EXPECT_EQ(ARES_SUCCESS, result2.status_);

  // Server #0 starts failing again while server #1 has (unnoticed)
  // recovered.  The query retries server #0 until its failure count catches
  // up to server #1's stale count of 3.  At that point server #1 must sort
  // first (it failed least recently) and answer successfully.  Without the
  // tie-break the remaining attempts would all go to server #0 and the query
  // would fail without server #1 ever being tried.
  EXPECT_CALL(*servers_[0], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[0].get(), &servfailrsp))
    .WillOnce(SetReply(servers_[0].get(), &servfailrsp))
    .WillOnce(SetReply(servers_[0].get(), &servfailrsp));
  EXPECT_CALL(*servers_[1], OnRequest("www.example.com", T_A))
    .WillOnce(SetReply(servers_[1].get(), &okrsp));
  HostResult result3;
  ares_gethostbyname(channel_, "www.example.com.", AF_INET, HostCallback,
                     &result3);
  Process();
  EXPECT_TRUE(result3.done_);
  EXPECT_EQ(ARES_SUCCESS, result3.status_);
}

const char *af_tostr(int af)
{
  switch (af) {
    case AF_INET:
      return "ipv4";
    case AF_INET6:
      return "ipv6";
  }
  return "ipunknown";
}

const char *mode_tostr(bool mode)
{
  return mode?"ForceTCP":"DefaultUDP";
}

std::string PrintFamilyMode(const testing::TestParamInfo<std::pair<int, bool>> &info)
{
  std::string name;

  name += af_tostr(std::get<0>(info.param));
  name += "_";
  name += mode_tostr(std::get<1>(info.param));
  return name;
}

std::string PrintFamily(const testing::TestParamInfo<int> &info)
{
  std::string name;

  name += af_tostr(info.param);
  return name;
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

#ifndef CARES_SYMBOL_HIDING
// Every lookup entry point creates one request.  A composite lookup
// (getaddrinfo, search, gethostbyname, gethostbyaddr, getnameinfo) is one
// request that owns its wire queries for the life of the lookup, and a lookup
// answered without the network creates a request too, completed through the
// deferred path like any other.  The exception is a getnameinfo result that
// needs no DNS, which at the top level is delivered without a request.

struct EntryResult {
  explicit EntryResult(ares_channel_t *chan)
    : channel(chan), calls(0), status(-1), requests(0), queries(0),
      events(nullptr), restart(nullptr)
  {
  }

  ares_channel_t           *channel;
  int                       calls;
  int                       status;
  // Name or address the callback reported, if any.
  std::string               node;
  // Service getnameinfo reported, if any.
  std::string               service;
  // Channel state as the callback saw it: registered requests, and wire
  // queries still outstanding or waiting for their continuation.
  size_t                    requests;
  size_t                    queries;
  // When set, the callback logs itself here.
  std::vector<std::string> *events;
  // When set, the callback calls it on every call, to start a lookup again.
  void (*restart)(EntryResult *r);
};

static void EntryRecord(EntryResult *r, int status, const char *node)
{
  r->calls++;
  r->status   = status;
  r->node     = node ? node : "";
  r->requests = ares_htable_u64vp_num_keys(r->channel->requests_by_id);
  r->queries =
    ares_llist_len(r->channel->all_queries) + ares_llist_len(r->channel->steps);
  if (r->events != nullptr) {
    r->events->push_back(std::string("inner:") + ares_strerror(status));
  }
  if (r->restart != nullptr) {
    r->restart(r);
  }
}

static void EntryAddrInfoCallback(void *arg, int status, int timeouts,
                                  struct ares_addrinfo *ai)
{
  (void)timeouts;
  EntryRecord(static_cast<EntryResult *>(arg), status,
              (ai != nullptr && ai->nodes != nullptr) ? "addrinfo" : nullptr);
  ares_freeaddrinfo(ai);
}

static void EntryHostCallback(void *arg, int status, int timeouts,
                              struct hostent *host)
{
  std::string name;
  (void)timeouts;
  if (host != nullptr) {
    name = HostEnt(host).name_;
  }
  EntryRecord(static_cast<EntryResult *>(arg), status,
              host != nullptr ? name.c_str() : nullptr);
}

static void EntryNameInfoCallback(void *arg, int status, int timeouts,
                                  char *node, char *service)
{
  EntryResult *r = static_cast<EntryResult *>(arg);
  (void)timeouts;
  r->service = service ? service : "";
  EntryRecord(r, status, node);
}

static void EntrySearchCallback(void *arg, int status, int timeouts,
                                unsigned char *abuf, int alen)
{
  (void)timeouts;
  (void)abuf;
  (void)alen;
  EntryRecord(static_cast<EntryResult *>(arg), status, nullptr);
}

static void EntrySearchDnsrecCallback(void *arg, ares_status_t status,
                                      size_t                   timeouts,
                                      const ares_dns_record_t *dnsrec)
{
  (void)timeouts;
  (void)dnsrec;
  EntryRecord(static_cast<EntryResult *>(arg), (int)status, nullptr);
}

static void EntrySockaddr(const char *addr, unsigned short port,
                          struct sockaddr_in *sin)
{
  memset(sin, 0, sizeof(*sin));
  sin->sin_family = AF_INET;
  sin->sin_port   = htons(port);
  EXPECT_EQ(1, ares_inet_pton(AF_INET, addr, &sin->sin_addr));
}

static void EntryAddrInfo(EntryResult *r, const char *name, const char *service,
                          int family)
{
  struct ares_addrinfo_hints hints;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = family;
  ares_getaddrinfo(r->channel, name, service, &hints, EntryAddrInfoCallback, r);
}

static void EntryHostByAddr(EntryResult *r, const char *addr)
{
  struct in_addr in;
  EXPECT_EQ(1, ares_inet_pton(AF_INET, addr, &in));
  ares_gethostbyaddr(r->channel, &in, (int)sizeof(in), AF_INET,
                     EntryHostCallback, r);
}

static void EntryNameInfo(EntryResult *r, const char *addr, unsigned short port,
                          int flags)
{
  struct sockaddr_in sin;
  EntrySockaddr(addr, port, &sin);
  ares_getnameinfo(r->channel, (const struct sockaddr *)&sin,
                   (ares_socklen_t)sizeof(sin), flags, EntryNameInfoCallback,
                   r);
}

// Lookups that need the network.  The names are answered by
// MockEntryRequestTest::Answer().
static void StartNetAddrInfo(EntryResult *r)
{
  EntryAddrInfo(r, "www", nullptr, AF_UNSPEC);
}

static void StartNetHostByName(EntryResult *r)
{
  ares_gethostbyname(r->channel, "www", AF_INET, EntryHostCallback, r);
}

static void StartNetSearch(EntryResult *r)
{
  ares_search(r->channel, "www", ARES_CLASS_IN, ARES_REC_TYPE_A,
              EntrySearchCallback, r);
}

static void StartNetSearchDnsrec(EntryResult *r)
{
  ares_dns_record_t *dnsrec = nullptr;
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_create_query(&dnsrec, "www", ARES_CLASS_IN,
                                         ARES_REC_TYPE_A, 0, ARES_FLAG_RD, 0));
  ares_search_dnsrec(r->channel, dnsrec, EntrySearchDnsrecCallback, r);
  ares_dns_record_destroy(dnsrec);
}

static void StartNetHostByAddr(EntryResult *r)
{
  EntryHostByAddr(r, "10.0.0.3");
}

static void StartNetNameInfo(EntryResult *r)
{
  EntryNameInfo(r, "10.0.0.3", 0, ARES_NI_NAMEREQD);
}

// Lookups answered without the network: numeric addresses, the hosts file
// (EntryHostsFile, which has 10.0.0.1 hosts.example.com) and input errors.
static void StartNumericAddrInfo(EntryResult *r)
{
  EntryAddrInfo(r, "10.1.2.3", nullptr, AF_INET);
}

static void StartHostsAddrInfo(EntryResult *r)
{
  EntryAddrInfo(r, "hosts.example.com", nullptr, AF_INET);
}

static void StartServiceAddrInfo(EntryResult *r)
{
  EntryAddrInfo(r, nullptr, "80", AF_INET);
}

static void StartBadFamilyAddrInfo(EntryResult *r)
{
  EntryAddrInfo(r, "www", nullptr, 12345);
}

static void StartNumericHostByName(EntryResult *r)
{
  ares_gethostbyname(r->channel, "10.1.2.3", AF_INET, EntryHostCallback, r);
}

static void StartHostsHostByName(EntryResult *r)
{
  ares_gethostbyname(r->channel, "hosts.example.com", AF_INET,
                     EntryHostCallback, r);
}

static void StartHostsHostByAddr(EntryResult *r)
{
  EntryHostByAddr(r, "10.0.0.1");
}

static void StartBadFamilyHostByAddr(EntryResult *r)
{
  struct in_addr in;
  memset(&in, 0, sizeof(in));
  ares_gethostbyaddr(r->channel, &in, (int)sizeof(in), 12345, EntryHostCallback,
                     r);
}

static void StartNumericNameInfo(EntryResult *r)
{
  EntryNameInfo(r, "10.1.2.3", 8080,
                ARES_NI_LOOKUPHOST | ARES_NI_NUMERICHOST |
                  ARES_NI_LOOKUPSERVICE | ARES_NI_NUMERICSERV);
}

static void StartHostsNameInfo(EntryResult *r)
{
  EntryNameInfo(r, "10.0.0.1", 0, ARES_NI_NAMEREQD);
}

static void StartServiceNameInfo(EntryResult *r)
{
  EntryNameInfo(r, "10.0.0.1", 53, ARES_NI_LOOKUPSERVICE | ARES_NI_NUMERICSERV);
}

static void StartBadSockaddrNameInfo(EntryResult *r)
{
  struct sockaddr_in sin;
  EntrySockaddr("10.0.0.1", 0, &sin);
  ares_getnameinfo(r->channel, (const struct sockaddr *)&sin, 1, 0,
                   EntryNameInfoCallback, r);
}

static void StartBadFlagsNameInfo(EntryResult *r)
{
  EntryNameInfo(r, "10.0.0.1", 0, ARES_NI_NUMERICHOST | ARES_NI_NAMEREQD);
}

static void StartOnionSearch(EntryResult *r)
{
  ares_search(r->channel, "x.onion", ARES_CLASS_IN, ARES_REC_TYPE_A,
              EntrySearchCallback, r);
}

struct EntryKind {
  const char *name;
  void (*start)(EntryResult *r);
  int         status;
  const char *node;
};

static const EntryKind entry_net_kinds[] = {
  { "getaddrinfo",   StartNetAddrInfo,     ARES_SUCCESS, "addrinfo"        },
  { "gethostbyname", StartNetHostByName,   ARES_SUCCESS, "www.second.org"  },
  { "search",        StartNetSearch,       ARES_SUCCESS, ""                },
  { "search_dnsrec", StartNetSearchDnsrec, ARES_SUCCESS, ""                },
  { "gethostbyaddr", StartNetHostByAddr,   ARES_SUCCESS, "ptr.example.com" },
  { "getnameinfo",   StartNetNameInfo,     ARES_SUCCESS, "ptr.example.com" },
};

static const EntryKind entry_sync_kinds[] = {
  { "getaddrinfo-numeric",     StartNumericAddrInfo,     ARES_SUCCESS,   "addrinfo" },
  { "getaddrinfo-hosts",       StartHostsAddrInfo,       ARES_SUCCESS,   "addrinfo" },
  { "getaddrinfo-service",     StartServiceAddrInfo,     ARES_SUCCESS,   "addrinfo" },
  { "getaddrinfo-badfamily",   StartBadFamilyAddrInfo,   ARES_ENOTIMP,   ""         },
  { "gethostbyname-numeric",   StartNumericHostByName,   ARES_SUCCESS,   "10.1.2.3" },
  { "gethostbyname-hosts",     StartHostsHostByName,     ARES_SUCCESS,
   "hosts.example.com"                                                              },
  { "gethostbyaddr-hosts",     StartHostsHostByAddr,     ARES_SUCCESS,
   "hosts.example.com"                                                              },
  { "gethostbyaddr-badfamily", StartBadFamilyHostByAddr, ARES_ENOTIMP,   ""         },
  { "getnameinfo-numeric",     StartNumericNameInfo,     ARES_SUCCESS,   "10.1.2.3" },
  { "getnameinfo-hosts",       StartHostsNameInfo,       ARES_SUCCESS,
   "hosts.example.com"                                                              },
  { "getnameinfo-service",     StartServiceNameInfo,     ARES_SUCCESS,   ""         },
  { "getnameinfo-badsockaddr", StartBadSockaddrNameInfo, ARES_ENOTIMP,   ""         },
  { "search-onion",            StartOnionSearch,         ARES_ENOTFOUND, ""         },
  { "getnameinfo-badflags",    StartBadFlagsNameInfo,    ARES_EBADFLAGS, ""         },
};

// getnameinfo results that need no DNS.  At the top level they use no request
// ID: they are delivered before the call returns without a request.
static bool EntryAnsweredWithoutRequest(const EntryKind *kind)
{
  return kind->start == StartNumericNameInfo ||
         kind->start == StartServiceNameInfo ||
         kind->start == StartBadSockaddrNameInfo ||
         kind->start == StartBadFlagsNameInfo;
}

// The service getnameinfo reports for a kind, "" for every other entry point.
static const char *EntryExpectedService(const EntryKind *kind)
{
  if (kind->start == StartNumericNameInfo) {
    return "8080";
  }
  if (kind->start == StartServiceNameInfo) {
    return "53";
  }
  return "";
}

// Server actions for MockEntryRequestTest
ACTION_P(SampleRequests, test)
{
  test->TakeSample();
}

ACTION_P(StartCanceller, test)
{
  test->StartCancellerQuery();
}

// Creates the hosts file before the channel that reads it.
class EntryHostsFile {
public:
  EntryHostsFile() : hosts_("10.0.0.1 hosts.example.com\n10.0.0.2 foo\n")
  {
  }

protected:
  TempFile hosts_;
};

class MockEntryRequestTest
  : public EntryHostsFile,
    public MockChannelOptsTest,
    public ::testing::WithParamInterface<std::pair<int, bool>> {
public:
  explicit MockEntryRequestTest(const char *lookups = "fb")
    : MockChannelOptsTest(1, GetParam().first, GetParam().second, false,
                          FillOptions(&opts_, hosts_.filename(), lookups),
                          ARES_OPT_HOSTS_FILE | ARES_OPT_LOOKUPS),
      sample_id_(0), canceller_(nullptr), canceller_result_(false)
  {
  }

  static struct ares_options *FillOptions(struct ares_options *opts,
                                          const char          *hosts,
                                          const char          *lookups)
  {
    memset(opts, 0, sizeof(*opts));
    opts->hosts_path = const_cast<char *>(hosts);
    opts->lookups    = const_cast<char *>(lookups);
    return opts;
  }

  // Answers for the lookups that need the network.  "www" is tried as
  // www.first.com, which does not exist, then as www.second.org.
  void Answer()
  {
    DNSPacket *pkt;

    pkt = Reply("www.first.com", T_A);
    pkt->set_rcode(NXDOMAIN);
    pkt = Reply("www.first.com", T_AAAA);
    pkt->set_rcode(NXDOMAIN);
    pkt = Reply("www.second.org", T_A);
    pkt->add_answer(new DNSARR("www.second.org", 100, { 2, 3, 4, 5 }));
    Reply("www.second.org", T_AAAA);
    pkt = Reply("3.0.0.10.in-addr.arpa", T_PTR);
    pkt->add_answer(
      new DNSPtrRR("3.0.0.10.in-addr.arpa", 100, "ptr.example.com"));
    pkt = Reply("cancel.example.com", T_A);
    pkt->add_answer(new DNSARR("cancel.example.com", 100, { 1, 2, 3, 4 }));
  }

  // An answer the server sends for name and type
  DNSPacket *Reply(const std::string &name, int type)
  {
    DNSPacket *reply = new DNSPacket();
    reply->set_response().set_aa().add_question(new DNSQuestion(name, type));
    replies_.push_back(std::unique_ptr<DNSPacket>(reply));
    ON_CALL(server_, OnRequest(name, type))
      .WillByDefault(DoAll(SampleRequests(this), SetReply(&server_, reply)));
    return reply;
  }

  // Requests as the channel holds them, recorded each time the server gets a
  // query, while the lookup is between two of its steps.
  struct Sample {
    size_t requests;
    bool   found;
  };

  void TakeSample()
  {
    Sample s;
    s.requests = ares_htable_u64vp_num_keys(channel_->requests_by_id);
    s.found    = ares_request_find(channel_, sample_id_) != NULL;
    samples_.push_back(s);
  }

  // The server gets the query for name and type, but does not answer it.
  // Instead it starts a query whose callback calls ares_cancel().
  void CancelOn(const std::string &name, int type)
  {
    ON_CALL(server_, OnRequest(name, type)).WillByDefault(StartCanceller(this));
  }

  static void CancellingCallback(void *arg, ares_status_t status,
                                 size_t                   timeouts,
                                 const ares_dns_record_t *dnsrec)
  {
    MockEntryRequestTest *test = static_cast<MockEntryRequestTest *>(arg);
    (void)timeouts;
    (void)dnsrec;
    test->canceller_result_ = (status == ARES_SUCCESS);
    ares_cancel(test->channel_);
  }

  void StartCancellerQuery()
  {
    if (canceller_ != nullptr) {
      return;
    }
    canceller_ = channel_;
    ares_query_dnsrec(channel_, "cancel.example.com", ARES_CLASS_IN,
                      ARES_REC_TYPE_A, CancellingCallback, this, NULL);
  }

  std::vector<std::unique_ptr<DNSPacket>> replies_;
  std::vector<Sample>                     samples_;
  ares_uint64_t                           sample_id_;
  ares_channel_t                         *canceller_;
  bool                                    canceller_result_;

private:
  struct ares_options opts_;
};

// The same, with DNS tried before the hosts file, so a gethostbyaddr lookup
// has the hosts file left to try while its query is outstanding.
class MockEntryRequestDnsFirstTest : public MockEntryRequestTest {
public:
  MockEntryRequestDnsFirstTest() : MockEntryRequestTest("bf")
  {
  }
};

// AC: each entry point registers exactly one request for the whole lookup,
// however many queries the lookup sends, and the request leaves the table
// before the callback runs.  No query of the lookup is left by then.
TEST_P(MockEntryRequestTest, EachEntryPointRegistersOneRequest)
{
  Answer();

  for (size_t i = 0; i < sizeof(entry_net_kinds) / sizeof(*entry_net_kinds);
       i++) {
    const EntryKind *kind = &entry_net_kinds[i];
    SCOPED_TRACE(kind->name);

    EntryResult r(channel_);
    samples_.clear();
    sample_id_ = channel_->next_request_id;
    kind->start(&r);
    EXPECT_EQ(sample_id_ + 1, channel_->next_request_id);
    EXPECT_NE((void *)NULL, ares_request_find(channel_, sample_id_));
    EXPECT_EQ((size_t)1, ares_htable_u64vp_num_keys(channel_->requests_by_id));

    Process();
    EXPECT_EQ(1, r.calls);
    EXPECT_EQ(kind->status, r.status);
    EXPECT_EQ(std::string(kind->node), r.node);
    /* No request for any step of the lookup */
    EXPECT_EQ(sample_id_ + 1, channel_->next_request_id);
    EXPECT_EQ((size_t)0, r.requests);
    EXPECT_EQ((size_t)0, r.queries);
    EXPECT_EQ((void *)NULL, ares_request_find(channel_, sample_id_));

    EXPECT_FALSE(samples_.empty());
    for (size_t j = 0; j < samples_.size(); j++) {
      EXPECT_EQ((size_t)1, samples_[j].requests) << "query " << j;
      EXPECT_TRUE(samples_[j].found) << "query " << j;
    }
  }
}

// AC: lookups answered without the network create a request too, except
// getnameinfo results that need no DNS.  At the top level the callback runs
// before the call returns.
TEST_P(MockEntryRequestTest, SyncResultsCreateRequest)
{
  EXPECT_CALL(server_, OnRequest(testing::_, testing::_)).Times(0);

  for (size_t i = 0; i < sizeof(entry_sync_kinds) / sizeof(*entry_sync_kinds);
       i++) {
    const EntryKind *kind = &entry_sync_kinds[i];
    SCOPED_TRACE(kind->name);

    EntryResult   r(channel_);
    ares_uint64_t id = channel_->next_request_id;
    kind->start(&r);
    EXPECT_EQ(1, r.calls);
    EXPECT_EQ(kind->status, r.status);
    EXPECT_EQ(std::string(kind->node), r.node);
    EXPECT_EQ(std::string(EntryExpectedService(kind)), r.service);
    EXPECT_EQ(id + (EntryAnsweredWithoutRequest(kind) ? 0 : 1),
              channel_->next_request_id);
    EXPECT_EQ((size_t)0, r.requests);
    EXPECT_EQ((size_t)0, ares_htable_u64vp_num_keys(channel_->requests_by_id));
  }
}

struct EntryOuterArg {
  EntryResult     *inner;
  const EntryKind *kind;
  ares_uint64_t    ids_used;
};

static void EntryOuterCallback(void *arg, ares_status_t status, size_t timeouts,
                               const ares_dns_record_t *dnsrec)
{
  EntryOuterArg *outer = static_cast<EntryOuterArg *>(arg);
  EntryResult   *inner = outer->inner;
  ares_uint64_t  id    = inner->channel->next_request_id;
  (void)timeouts;
  (void)dnsrec;
  EXPECT_EQ(ARES_SUCCESS, status);
  inner->events->push_back("outer-begin");
  outer->kind->start(inner);
  outer->ids_used = inner->channel->next_request_id - id;
  inner->events->push_back(inner->calls ? "returned-after-inner" : "returned");
  inner->events->push_back("outer-end");
}

// AC: a lookup answered without the network, started from inside a callback,
// has its callback run after that callback returns, not inline from inside
// the call that started it.
TEST_P(MockEntryRequestTest, SyncResultsFromCallbackRunAfterIt)
{
  Answer();

  for (size_t i = 0; i < sizeof(entry_sync_kinds) / sizeof(*entry_sync_kinds);
       i++) {
    const EntryKind *kind = &entry_sync_kinds[i];
    SCOPED_TRACE(kind->name);

    std::vector<std::string> events;
    EntryResult              inner(channel_);
    EntryOuterArg            outer = { &inner, kind, 0 };
    inner.events                   = &events;
    ares_query_dnsrec(channel_, "cancel.example.com", ARES_CLASS_IN,
                      ARES_REC_TYPE_A, EntryOuterCallback, &outer, NULL);
    Process();

    std::vector<std::string> expected;
    expected.push_back("outer-begin");
    expected.push_back("returned");
    expected.push_back("outer-end");
    expected.push_back(std::string("inner:") + ares_strerror(kind->status));
    EXPECT_EQ(expected, events);
    EXPECT_EQ(1, inner.calls);
    EXPECT_EQ(std::string(kind->node), inner.node);
    EXPECT_EQ(std::string(EntryExpectedService(kind)), inner.service);
    EXPECT_EQ((ares_uint64_t)1, outer.ids_used);
  }
}

// AC: ares_cancel() from a callback while a composite lookup is part-way
// through, with steps still to come, ends the lookup exactly once with
// ARES_ECANCELLED.  None of its remaining steps runs: the search name after
// the one in flight is never queried, and gethostbyaddr does not fall back to
// the hosts file, which has an entry for the address.
TEST_P(MockEntryRequestDnsFirstTest, CancelFromCallbackMidLookup)
{
  struct Case {
    const char *name;
    void (*start)(EntryResult *r);
    const char *cancel_name;
    int         cancel_type;
  };

  static const Case cases[] = {
    /* AAAA is outstanding, A is answered */
    { "getaddrinfo",   StartNetAddrInfo,     "www.first.com",         T_AAAA },
    /* The first name is answered NXDOMAIN, more names follow the second */
    { "gethostbyname", StartNetHostByName,   "www.second.org",        T_A    },
    { "search",        StartNetSearch,       "www.second.org",        T_A    },
    /* The hosts file comes after DNS */
    { "gethostbyaddr", StartHostsHostByAddr, "1.0.0.10.in-addr.arpa", T_PTR  },
    { "getnameinfo",   StartHostsNameInfo,   "1.0.0.10.in-addr.arpa", T_PTR  },
  };

  Answer();
  EXPECT_CALL(server_, OnRequest(testing::_, testing::_))
    .Times(testing::AnyNumber());
  EXPECT_CALL(server_, OnRequest("www.third.gov", testing::_)).Times(0);

  for (size_t i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
    SCOPED_TRACE(cases[i].name);
    canceller_        = nullptr;
    canceller_result_ = false;
    CancelOn(cases[i].cancel_name, cases[i].cancel_type);

    EntryResult r(channel_);
    cases[i].start(&r);
    Process();

    EXPECT_TRUE(canceller_result_);
    EXPECT_EQ(1, r.calls);
    EXPECT_EQ(ARES_ECANCELLED, r.status);
    EXPECT_EQ(std::string(""), r.node);
    EXPECT_EQ((size_t)0, r.requests);
    EXPECT_EQ((size_t)0, r.queries);

    /* Restore the answer for the next case */
    Answer();
  }
}

// AC: ares_cancel() ends composite lookups whose later steps have not been
// started yet.  Each callback runs once, and the lookup leaves no query
// behind.
TEST_P(MockEntryRequestDnsFirstTest, CancelEndsLookupsWithStepsToCome)
{
  Answer();
  EXPECT_CALL(server_, OnRequest(testing::_, testing::_))
    .Times(testing::AnyNumber());
  EXPECT_CALL(server_, OnRequest("www.second.org", testing::_)).Times(0);
  EXPECT_CALL(server_, OnRequest("www.third.gov", testing::_)).Times(0);

  std::vector<std::unique_ptr<EntryResult>> results;
  for (size_t i = 0; i < sizeof(entry_net_kinds) / sizeof(*entry_net_kinds);
       i++) {
    results.push_back(std::unique_ptr<EntryResult>(new EntryResult(channel_)));
    entry_net_kinds[i].start(results.back().get());
  }
  ares_cancel(channel_);

  EXPECT_EQ((size_t)0, ares_llist_len(channel_->all_queries));
  EXPECT_EQ((size_t)0, ares_llist_len(channel_->steps));
  EXPECT_EQ((size_t)0, ares_htable_szvp_num_keys(channel_->queries_by_qid));
  for (size_t i = 0; i < results.size(); i++) {
    SCOPED_TRACE(entry_net_kinds[i].name);
    EXPECT_EQ(1, results[i]->calls);
    EXPECT_EQ(ARES_ECANCELLED, results[i]->status);
    EXPECT_EQ((size_t)0, results[i]->queries);
  }
  Process();
}

// AC: ares_destroy() ends composite lookups whose later steps have not been
// started yet, each exactly once.  A callback that starts its lookup again on
// every call is refused once; the lookup it starts from that refusal is
// refused without a callback, and leaves nothing behind (checked by the leak
// checkers).
TEST_P(MockEntryRequestDnsFirstTest, DestroyEndsLookupsWithStepsToCome)
{
  const size_t nkinds = sizeof(entry_net_kinds) / sizeof(*entry_net_kinds);

  std::vector<std::unique_ptr<EntryResult>> results;
  for (size_t i = 0; i < nkinds; i++) {
    results.push_back(std::unique_ptr<EntryResult>(new EntryResult(channel_)));
    entry_net_kinds[i].start(results.back().get());
    results.back()->restart = entry_net_kinds[i].start;
  }

  ares_destroy(channel_);
  channel_ = nullptr; /* destroyed here, don't let the fixture repeat it */

  for (size_t i = 0; i < nkinds; i++) {
    SCOPED_TRACE(entry_net_kinds[i].name);
    /* The lookup, then the refusal of the one started again */
    EXPECT_EQ(2, results[i]->calls);
    EXPECT_EQ(ARES_EDESTRUCTION, results[i]->status);
  }
}

// Socket functions that call ares_cancel() when a socket is connected to port
// 0.  The queries go to the mock server's port; only sorting the addresses of
// a getaddrinfo result (RFC 6724) connects to the port of the result, 0 when
// no service is given.
struct EntrySortCanceller {
  ares_channel_t                 *channel;
  struct ares_socket_functions_ex defaults;
  int                             cancels;
};

static int EntrySortCancelConnect(ares_socket_t          sock,
                                  const struct sockaddr *address,
                                  ares_socklen_t         address_len,
                                  unsigned int flags, void *user_data)
{
  EntrySortCanceller *c = static_cast<EntrySortCanceller *>(user_data);
  unsigned short      port =
    (address->sa_family == AF_INET)
      ? ((const struct sockaddr_in *)(const void *)address)->sin_port
      : ((const struct sockaddr_in6 *)(const void *)address)->sin6_port;

  if (port == 0) {
    c->cancels++;
    ares_cancel(c->channel);
  }
  /* The default functions take no user data */
  return c->defaults.aconnect(sock, address, address_len, flags, NULL);
}

// The application's socket functions run while getaddrinfo sorts its result,
// after the lookup is answered.  The answer is no longer pending, so an
// ares_cancel() from there leaves it its result, see ares_cancel(3): exactly
// one callback, with the addresses.
TEST_P(MockEntryRequestTest, CancelFromSocketFunctionsWhileSorting)
{
  static const EntryKind *kinds[] = {
    &entry_sync_kinds[1], /* getaddrinfo, hosts file */
    &entry_net_kinds[0],  /* getaddrinfo, DNS */
    &entry_sync_kinds[5], /* gethostbyname, hosts file */
    &entry_net_kinds[1],  /* gethostbyname, DNS */
  };
  EntrySortCanceller canceller;
  canceller.channel  = channel_;
  canceller.defaults = channel_->sock_funcs;
  canceller.cancels  = 0;

  struct ares_socket_functions_ex funcs = channel_->sock_funcs;
  funcs.aconnect                        = EntrySortCancelConnect;
  ares_set_socket_functions_ex(channel_, &funcs, &canceller);

  Answer();

  for (size_t i = 0; i < sizeof(kinds) / sizeof(*kinds); i++) {
    SCOPED_TRACE(kinds[i]->name);
    canceller.cancels = 0;

    EntryResult r(channel_);
    kinds[i]->start(&r);
    Process();

    /* The sort connected to the address of the result */
    EXPECT_EQ(1, canceller.cancels);
    EXPECT_EQ(1, r.calls);
    EXPECT_EQ(ARES_SUCCESS, r.status);
    EXPECT_EQ(std::string(kinds[i]->node), r.node);
    EXPECT_EQ((size_t)0, r.requests);
    EXPECT_EQ((size_t)0, ares_htable_u64vp_num_keys(channel_->requests_by_id));
  }
}

// Records each query the server gets, as name/type
ACTION_P(EntryRecordQuery, seen)
{
  seen->push_back(arg0 + "/" + std::to_string(arg1));
}

// The search domains are "onion" and "example.com", so "foo" is tried as
// "foo.onion" first.  The hosts file comes after DNS and has "foo".
class MockEntryOnionDomainTest
  : public EntryHostsFile,
    public MockChannelOptsTest,
    public ::testing::WithParamInterface<std::pair<int, bool>> {
public:
  MockEntryOnionDomainTest()
    : MockChannelOptsTest(1, GetParam().first, GetParam().second, false,
                          FillOptions(&opts_, hosts_.filename()),
                          ARES_OPT_HOSTS_FILE | ARES_OPT_LOOKUPS |
                            ARES_OPT_DOMAINS)
  {
  }

  static struct ares_options *FillOptions(struct ares_options *opts,
                                          const char          *hosts)
  {
    static const char *domains[] = { "onion", "example.com" };
    memset(opts, 0, sizeof(*opts));
    opts->hosts_path = const_cast<char *>(hosts);
    opts->lookups    = const_cast<char *>("bf");
    opts->domains    = const_cast<char **>(domains);
    opts->ndomains   = 2;
    return opts;
  }

  // The server answers name and type with reply, and records the query
  void Reply(const std::string &name, int type, DNSPacket *reply)
  {
    ON_CALL(server_, OnRequest(name, type))
      .WillByDefault(
        DoAll(EntryRecordQuery(&seen_), SetReply(&server_, reply)));
  }

  // The server answers name and type with NXDOMAIN, and records the query
  void NotFound(const std::string &name, int type)
  {
    DNSPacket *reply = new DNSPacket();
    reply->set_response().set_aa().set_rcode(NXDOMAIN).add_question(
      new DNSQuestion(name, type));
    replies_.push_back(std::unique_ptr<DNSPacket>(reply));
    Reply(name, type, reply);
  }

  std::vector<std::string>                seen_;
  std::vector<std::unique_ptr<DNSPacket>> replies_;

private:
  struct ares_options opts_;
};

// A name the search domains turn into a ".onion" name is never queried
// (RFC 7686); getaddrinfo goes on to the next name, and then to the hosts
// file.
TEST_P(MockEntryOnionDomainTest, GetAddrInfoSkipsOnionName)
{
  NotFound("foo.onion", T_A);
  NotFound("foo.onion", T_AAAA);
  NotFound("foo.example.com", T_A);
  NotFound("foo.example.com", T_AAAA);
  NotFound("foo", T_A);
  NotFound("foo", T_AAAA);

  AddrInfoResult             result;
  struct ares_addrinfo_hints hints;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  ares_getaddrinfo(channel_, "foo", NULL, &hints, AddrInfoCallback, &result);
  Process();

  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  ASSERT_NE(nullptr, result.ai_.get());
  const struct ares_addrinfo_node *node = result.ai_->nodes;
  ASSERT_NE(nullptr, node);
  EXPECT_EQ(nullptr, node->ai_next);
  ASSERT_EQ(AF_INET, node->ai_family);
  char addr[INET_ADDRSTRLEN];
  ares_inet_ntop(
    AF_INET,
    &((const struct sockaddr_in *)(const void *)node->ai_addr)->sin_addr, addr,
    sizeof(addr));
  EXPECT_EQ(std::string("10.0.0.2"), addr);

  std::vector<std::string> expected;
  expected.push_back("foo.example.com/" + std::to_string(T_AAAA));
  expected.push_back("foo.example.com/" + std::to_string(T_A));
  expected.push_back("foo/" + std::to_string(T_AAAA));
  expected.push_back("foo/" + std::to_string(T_A));
  std::sort(expected.begin(), expected.end());
  std::sort(seen_.begin(), seen_.end());
  EXPECT_EQ(expected, seen_);
}

// Characterisation guard: ares_search() goes on past the ".onion" name to the
// next one.  It does not exercise ares_request_fail_query(): search sends
// each name with ares_request_send(), which has no ".onion" check, so the
// server does get the query for "foo.onion", as before lookups had requests.
// This test does not depend on that.
TEST_P(MockEntryOnionDomainTest, SearchGoesOnPastOnionName)
{
  NotFound("foo.onion", T_A);
  DNSPacket found;
  found.set_response()
    .set_aa()
    .add_question(new DNSQuestion("foo.example.com", T_A))
    .add_answer(new DNSARR("foo.example.com", 100, { 1, 2, 3, 4 }));
  Reply("foo.example.com", T_A, &found);
  NotFound("foo", T_A);

  SearchResult result;
  ares_search(channel_, "foo", C_IN, T_A, SearchCallback, &result);
  Process();

  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  ASSERT_FALSE(seen_.empty());
  EXPECT_EQ("foo.example.com/" + std::to_string(T_A), seen_.back());
}

struct EntryNoMemArg {
  const EntryKind                           *kind;
  int                                        inline_nomem;
  std::vector<std::unique_ptr<EntryResult>> *results;
};

// Fails each allocation of a lookup started from inside a callback in turn.
static void EntryNoMemOuterCallback(void *arg, ares_status_t status,
                                    size_t                   timeouts,
                                    const ares_dns_record_t *dnsrec)
{
  EntryNoMemArg  *nomem   = static_cast<EntryNoMemArg *>(arg);
  ares_channel_t *channel = nullptr;
  (void)timeouts;
  (void)dnsrec;
  EXPECT_EQ(ARES_SUCCESS, status);

  for (int ii = 1; ii <= 48; ii++) {
    EntryResult *r;

    channel = (channel != nullptr) ? channel : nomem->results->front()->channel;
    nomem->results->push_back(
      std::unique_ptr<EntryResult>(new EntryResult(channel)));
    r = nomem->results->back().get();

    ares_uint64_t id = channel->next_request_id;
    LibraryTest::ClearFails();
    LibraryTest::SetAllocFail(ii);
    nomem->kind->start(r);
    LibraryTest::ClearFails();

    if (r->calls != 0) {
      // Only a failure to allocate the request runs the callback inline, and
      // then no request was created.
      EXPECT_EQ(ARES_ENOMEM, r->status) << "alloc #" << ii;
      EXPECT_EQ(id, channel->next_request_id) << "alloc #" << ii;
      nomem->inline_nomem++;
    }
  }
}

// AC: out of memory while starting a composite lookup.  Allocating the
// request, and the state the entry point keeps for it, fails inline; any
// later allocation fails through the completion list.  Either way the
// callback runs exactly once and nothing leaks (checked by the leak checkers).
TEST_P(MockEntryRequestTest, CompositeOutOfMemory)
{
  /* Not search_dnsrec: the test's own query record would fail too */
  static const EntryKind *kinds[] = {
    &entry_net_kinds[0],  &entry_net_kinds[1],  &entry_net_kinds[2],
    &entry_net_kinds[4],  &entry_net_kinds[5],  &entry_sync_kinds[0],
    &entry_sync_kinds[2], &entry_sync_kinds[4], &entry_sync_kinds[8],
  };
  int deferred_nomem = 0;

  Answer();

  for (size_t i = 0; i < sizeof(kinds) / sizeof(*kinds); i++) {
    SCOPED_TRACE(kinds[i]->name);

    std::vector<std::unique_ptr<EntryResult>> results;
    /* Placeholder holding the channel for the outer callback */
    results.push_back(std::unique_ptr<EntryResult>(new EntryResult(channel_)));
    EntryNoMemArg nomem = { kinds[i], 0, &results };
    ares_query_dnsrec(channel_, "cancel.example.com", ARES_CLASS_IN,
                      ARES_REC_TYPE_A, EntryNoMemOuterCallback, &nomem, NULL);
    Process();

    EXPECT_GE(nomem.inline_nomem, 1);
    for (size_t j = 1; j < results.size(); j++) {
      EXPECT_EQ(1, results[j]->calls) << "alloc #" << j;
      if (results[j]->status == ARES_ENOMEM) {
        deferred_nomem++;
      }
    }
    deferred_nomem -= nomem.inline_nomem;
    EXPECT_EQ((size_t)0, ares_htable_u64vp_num_keys(channel_->requests_by_id));
    EXPECT_EQ((size_t)0, ares_llist_len(channel_->all_queries));
  }
  EXPECT_GE(deferred_nomem, 10);
}

INSTANTIATE_TEST_SUITE_P(AddressFamilies, MockEntryRequestTest,
                         ::testing::ValuesIn(ares::test::families_modes),
                         PrintFamilyMode);
INSTANTIATE_TEST_SUITE_P(AddressFamilies, MockEntryRequestDnsFirstTest,
                         ::testing::ValuesIn(ares::test::families_modes),
                         PrintFamilyMode);
INSTANTIATE_TEST_SUITE_P(AddressFamilies, MockEntryOnionDomainTest,
                         ::testing::ValuesIn(ares::test::families_modes),
                         PrintFamilyMode);
#endif /* !CARES_SYMBOL_HIDING */


INSTANTIATE_TEST_SUITE_P(AddressFamilies, NoDNS0x20MockTest, ::testing::ValuesIn(ares::test::families), PrintFamily);

INSTANTIATE_TEST_SUITE_P(AddressFamilies, MockChannelTest, ::testing::ValuesIn(ares::test::families_modes), PrintFamilyMode);

#ifdef HAVE_CONTAINER
INSTANTIATE_TEST_SUITE_P(AddressFamilies, ContainedMockChannelSysConfig, ::testing::ValuesIn(ares::test::families_modes), PrintFamilyMode);
#endif

INSTANTIATE_TEST_SUITE_P(AddressFamilies, MockUDPChannelTest, ::testing::ValuesIn(ares::test::families), PrintFamily);
INSTANTIATE_TEST_SUITE_P(AddressFamilies, MockOnionSearchTest,
                         ::testing::ValuesIn(ares::test::families),
                         PrintFamily);

INSTANTIATE_TEST_SUITE_P(AddressFamilies, MockRetryDepthChannelTest, ::testing::ValuesIn(ares::test::families), PrintFamily);

INSTANTIATE_TEST_SUITE_P(AddressFamilies, MockUDPMaxQueriesTest, ::testing::ValuesIn(ares::test::families), PrintFamily);

INSTANTIATE_TEST_SUITE_P(AddressFamilies, CacheQueriesTest, ::testing::ValuesIn(ares::test::families), PrintFamily);

INSTANTIATE_TEST_SUITE_P(AddressFamilies, MockTCPChannelTest, ::testing::ValuesIn(ares::test::families), PrintFamily);

INSTANTIATE_TEST_SUITE_P(AddressFamilies, MockExtraOptsTest, ::testing::ValuesIn(ares::test::families_modes), PrintFamilyMode);

INSTANTIATE_TEST_SUITE_P(AddressFamilies, MockNoCheckRespChannelTest, ::testing::ValuesIn(ares::test::families_modes), PrintFamilyMode);

INSTANTIATE_TEST_SUITE_P(AddressFamilies, MockEDNSChannelTest, ::testing::ValuesIn(ares::test::families_modes), PrintFamilyMode);

INSTANTIATE_TEST_SUITE_P(TransportModes, NoRotateMultiMockTest, ::testing::ValuesIn(ares::test::families_modes), PrintFamilyMode);

INSTANTIATE_TEST_SUITE_P(TransportModes, ServerFailoverOptsMultiMockTest, ::testing::ValuesIn(ares::test::families_modes), PrintFamilyMode);

INSTANTIATE_TEST_SUITE_P(TransportModes, ServerRecoveryMultiMockTest, ::testing::ValuesIn(ares::test::families_modes), PrintFamilyMode);

INSTANTIATE_TEST_SUITE_P(TransportModes, ServerRecoveryNoProbeMultiMockTest, ::testing::ValuesIn(ares::test::families_modes), PrintFamilyMode);

// An answer is only accepted on the connection its query was sent on
// (RFC 5452 section 9.1).  Two servers: #0 is demoted by a SERVFAIL so a later
// query goes only to #1, while #0's connection stays open (STAYOPEN).  Server
// #0 then answers that query on its own connection.  The answer must be
// dropped without side effects, and the query must then complete normally.
class ReplyConnMultiMockTest
  : public MockChannelOptsTest,
    public ::testing::WithParamInterface< std::pair<int, bool> > {
 public:
  ReplyConnMultiMockTest()
    : MockChannelOptsTest(2, GetParam().first, GetParam().second, false,
                          FillOptions(&opts_),
                          ARES_OPT_FLAGS | ARES_OPT_TRIES |
                          ARES_OPT_SERVER_FAILOVER | ARES_OPT_NOROTATE) {}

  static struct ares_options* FillOptions(struct ares_options *opts) {
    memset(opts, 0, sizeof(struct ares_options));
    /* Keep the demoted server's connection open; no DNS 0x20 so the replies
     * built here match the question exactly */
    opts->flags = ARES_FLAG_STAYOPEN | ARES_FLAG_EDNS;
    /* One try per server: the query goes to #1, then on timeout to #0 */
    opts->tries = 1;
    /* Never probe the demoted server, so the query is sent only to #1 */
    opts->server_failover_opts.retry_chance = 0;
    opts->server_failover_opts.retry_delay  = 10000;
    return opts;
  }
 private:
  struct ares_options opts_;
};

static std::string ReplyConnFirstA(const QueryResult &result)
{
  const ares_dns_rr_t *rr;
  char                 addr[64];

  if (result.dnsrec_.dnsrec_ == nullptr ||
      ares_dns_record_rr_cnt(result.dnsrec_.dnsrec_, ARES_SECTION_ANSWER) == 0) {
    return "";
  }
  rr = ares_dns_record_rr_get_const(result.dnsrec_.dnsrec_,
                                    ARES_SECTION_ANSWER, 0);
  if (ares_dns_rr_get_type(rr) != ARES_REC_TYPE_A ||
      ares_inet_ntop(AF_INET, ares_dns_rr_get_addr(rr, ARES_RR_A_ADDR), addr,
                     sizeof(addr)) == nullptr) {
    return "";
  }
  return addr;
}

TEST_P(ReplyConnMultiMockTest, AnswerOnOtherServerConnectionDropped) {
  DNSPacket warm_servfail;
  warm_servfail.set_response().set_aa().set_rcode(SERVFAIL)
    .add_question(new DNSQuestion("warmup.example", T_A));
  DNSPacket warm_ok;
  warm_ok.set_response().set_aa()
    .add_question(new DNSQuestion("warmup.example", T_A))
    .add_answer(new DNSARR("warmup.example", 100, {1, 1, 1, 1}));
  DNSPacket forged;
  forged.set_response().set_aa()
    .add_question(new DNSQuestion("victim.example", T_A))
    .add_answer(new DNSARR("victim.example", 100, {6, 6, 6, 6}));
  DNSPacket genuine;
  genuine.set_response().set_aa()
    .add_question(new DNSQuestion("victim.example", T_A))
    .add_answer(new DNSARR("victim.example", 100, {1, 2, 3, 4}));
  unsigned short qid = 0;

  /* Demote #0, leaving a connection to it open */
  EXPECT_CALL(*servers_[0], OnRequest("warmup.example", T_A))
    .WillOnce(SetReply(servers_[0].get(), &warm_servfail));
  EXPECT_CALL(*servers_[1], OnRequest("warmup.example", T_A))
    .WillOnce(SetReply(servers_[1].get(), &warm_ok));
  QueryResult warm;
  ares_query_dnsrec(channel_, "warmup.example", ARES_CLASS_IN,
                    ARES_REC_TYPE_A, QueryCallback, &warm, NULL);
  Process();
  ASSERT_TRUE(warm.done_);
  ASSERT_EQ(ARES_SUCCESS, warm.status_);

  /* The query goes only to #1, which does not answer.  Meanwhile #0 answers
   * it on #0's own connection.  That answer must be dropped, so the query
   * times out on #1 and is retried on #0, whose genuine answer is accepted
   * (for TCP, on the same, still in sync, connection). */
  EXPECT_CALL(*servers_[1], OnRequest("victim.example", T_A))
    .WillOnce(InvokeWithoutArgs([&]() {
      servers_[0]->SendUnsolicited(&forged, qid);
      servers_[1]->SetReplyData(std::vector<byte>());
    }));
  EXPECT_CALL(*servers_[0], OnRequest("victim.example", T_A))
    .WillOnce(SetReply(servers_[0].get(), &genuine));
  QueryResult result;
  ares_query_dnsrec(channel_, "victim.example", ARES_CLASS_IN,
                    ARES_REC_TYPE_A, QueryCallback, &result, &qid);
  Process();
  ASSERT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_EQ("1.2.3.4", ReplyConnFirstA(result));
  EXPECT_EQ(1, (int)result.timeouts_);
}

// DNS cookies (RFC 7873) are per-server state, validated against the server
// the query was sent to.  #1 supports cookies, #0 does not.  A cookie-less
// answer arriving on #0's connection for a query sent only to #1 must not be
// accepted: it would otherwise be checked against #0's cookie state and pass.
class ReplyConnCookieMultiMockTest
  : public MockChannelOptsTest,
    public ::testing::WithParamInterface<int> {
 public:
  ReplyConnCookieMultiMockTest()
    : MockChannelOptsTest(2, GetParam(), false, false,
                          ReplyConnMultiMockTest::FillOptions(&opts_),
                          ARES_OPT_FLAGS | ARES_OPT_TRIES |
                          ARES_OPT_SERVER_FAILOVER | ARES_OPT_NOROTATE) {}
 private:
  struct ares_options opts_;
};

TEST_P(ReplyConnCookieMultiMockTest, CookielessAnswerOnOtherServerDropped) {
  std::vector<byte> server_cookie = { 1, 2, 3, 4, 5, 6, 7, 8 };
  DNSPacket warm_servfail;
  warm_servfail.set_response().set_aa().set_rcode(SERVFAIL)
    .add_question(new DNSQuestion("warmup.example", T_A));
  DNSPacket warm_ok;
  warm_ok.set_response().set_aa()
    .add_question(new DNSQuestion("warmup.example", T_A))
    .add_answer(new DNSARR("warmup.example", 100, {1, 1, 1, 1}))
    .add_additional(new DNSOptRR(0, 0, 0, 1280, { }, server_cookie, false));
  DNSPacket forged;
  forged.set_response().set_aa()
    .add_question(new DNSQuestion("victim.example", T_A))
    .add_answer(new DNSARR("victim.example", 100, {6, 6, 6, 6}));
  DNSPacket genuine;
  genuine.set_response().set_aa()
    .add_question(new DNSQuestion("victim.example", T_A))
    .add_answer(new DNSARR("victim.example", 100, {1, 2, 3, 4}));
  unsigned short qid = 0;

  /* #0 answers without a cookie (and is demoted); #1 answers with one, so
   * #1's cookie state becomes SUPPORTED */
  EXPECT_CALL(*servers_[0], OnRequest("warmup.example", T_A))
    .WillOnce(SetReply(servers_[0].get(), &warm_servfail));
  EXPECT_CALL(*servers_[1], OnRequest("warmup.example", T_A))
    .WillOnce(SetReply(servers_[1].get(), &warm_ok));
  QueryResult warm;
  ares_query_dnsrec(channel_, "warmup.example", ARES_CLASS_IN,
                    ARES_REC_TYPE_A, QueryCallback, &warm, NULL);
  Process();
  ASSERT_TRUE(warm.done_);
  ASSERT_EQ(ARES_SUCCESS, warm.status_);
  size_t cookie_len = 0;
  fetch_server_cookie(warm.dnsrec_.dnsrec_, &cookie_len);
  ASSERT_EQ(server_cookie.size(), cookie_len);

  /* The cookie-protected query goes only to #1; a cookie-less answer for it
   * arrives on #0's connection and must be dropped.  The retry to #0 is then
   * legitimately answered by #0, which does not use cookies. */
  EXPECT_CALL(*servers_[1], OnRequest("victim.example", T_A))
    .WillOnce(InvokeWithoutArgs([&]() {
      servers_[0]->SendUnsolicited(&forged, qid);
      servers_[1]->SetReplyData(std::vector<byte>());
    }));
  EXPECT_CALL(*servers_[0], OnRequest("victim.example", T_A))
    .WillOnce(SetReply(servers_[0].get(), &genuine));
  QueryResult result;
  ares_query_dnsrec(channel_, "victim.example", ARES_CLASS_IN,
                    ARES_REC_TYPE_A, QueryCallback, &result, &qid);
  Process();
  ASSERT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_EQ("1.2.3.4", ReplyConnFirstA(result));
  EXPECT_EQ(1, (int)result.timeouts_);
}

INSTANTIATE_TEST_SUITE_P(TransportModes, ReplyConnMultiMockTest, ::testing::ValuesIn(ares::test::families_modes), PrintFamilyMode);

INSTANTIATE_TEST_SUITE_P(AddressFamilies, ReplyConnCookieMultiMockTest, ::testing::ValuesIn(ares::test::families), PrintFamily);

// A UDP connection that received more datagrams than queries sent is retired:
// new queries get a new source port, waiting queries stay.  STAYOPEN keeps an
// idle socket open, so a second socket is only opened when the first one was
// retired.
class MockUDPSurplusAnswersTest : public MockChannelOptsTest,
                                  public ::testing::WithParamInterface<int> {
public:
  explicit MockUDPSurplusAnswersTest(bool force_tcp = false)
    : MockChannelOptsTest(1, GetParam(), force_tcp, false, FillOptions(&opts_),
                          ARES_OPT_FLAGS | ARES_OPT_TIMEOUTMS)
  {
    ares_set_socket_callback(channel_, SocketConnectCallback, &sock_cb_rc_);
    sock_cb_count = 0;
  }

  static struct ares_options *FillOptions(struct ares_options *opts)
  {
    memset(opts, 0, sizeof(struct ares_options));
    /* No DNS 0x20, so the replies built here match the question exactly */
    opts->flags = ARES_FLAG_STAYOPEN | ARES_FLAG_EDNS;
    /* A timeout would also retire the connection, so avoid any on slow hosts */
    opts->timeout = 5000;
    return opts;
  }

  static void FillReply(DNSPacket *reply, const char *name)
  {
    reply->set_response()
      .set_aa()
      .add_question(new DNSQuestion(name, T_A))
      .add_answer(new DNSARR(name, 100, { 1, 2, 3, 4 }));
  }

  // Look up a name.  The server calls before_reply with the query id, then
  // sends the genuine answer, which must complete the query without a retry.
  void Lookup(const char                                *name,
              const std::function<void(unsigned short)> &before_reply)
  {
    DNSPacket      genuine;
    unsigned short qid = 0;
    QueryResult    result;

    FillReply(&genuine, name);
    EXPECT_CALL(server_, OnRequest(name, T_A))
      .WillOnce(InvokeWithoutArgs([&]() {
        before_reply(qid);
        server_.SetReply(&genuine);
      }));
    ares_query_dnsrec(channel_, name, ARES_CLASS_IN, ARES_REC_TYPE_A,
                      QueryCallback, &result, &qid);
    Process();
    ASSERT_TRUE(result.done_);
    EXPECT_EQ(ARES_SUCCESS, result.status_);
    EXPECT_EQ("1.2.3.4", ReplyConnFirstA(result));
    EXPECT_EQ(0, (int)result.timeouts_);
  }

private:
  struct ares_options opts_;
  int                 sock_cb_rc_ = ARES_SUCCESS;
};

// Forged answers retire the connection.  The query already waiting on it is
// not resent and still accepts its genuine answer there.
TEST_P(MockUDPSurplusAnswersTest, ForgedAnswersRetireConnection)
{
  DNSPacket   wrong_id;
  DNSPacket   wrong_question;
  DNSPacket   reply;
  QueryResult other;

  FillReply(&wrong_id, "waiting.example");
  FillReply(&wrong_question, "forged.example");
  FillReply(&reply, "other.example");
  EXPECT_CALL(server_, OnRequest("other.example", T_A))
    .WillOnce(SetReply(&server_, &reply));

  Lookup("waiting.example", [&](unsigned short qid) {
    server_.SendUnsolicited(&wrong_id, (unsigned short)(qid + 1));
    server_.SendUnsolicited(&wrong_question, qid);

    // Have the client read both while its query is still waiting.  They may
    // arrive one by one, so read until nothing more comes.
    while (true) {
      fd_set         readers;
      fd_set         writers;
      struct timeval tv = { 0, 250000 };
      int            nfds;

      FD_ZERO(&readers);
      FD_ZERO(&writers);
      nfds = ares_fds(channel_, &readers, &writers);
      if (select(nfds, &readers, nullptr, nullptr, &tv) <= 0) {
        break;
      }
      ares_process(channel_, &readers, &writers);
    }
    EXPECT_EQ(1, sock_cb_count);

    // A new query does not reuse the source port
    ares_query_dnsrec(channel_, "other.example", ARES_CLASS_IN, ARES_REC_TYPE_A,
                      QueryCallback, &other, NULL);
    EXPECT_EQ(2, sock_cb_count);
  });
  EXPECT_TRUE(other.done_);
  EXPECT_EQ(ARES_SUCCESS, other.status_);
  EXPECT_EQ(2, sock_cb_count);
}

// Answers that arrive after ares_cancel() match no query any more, but there
// are never more of them than queries sent, so the connection stays in use.
TEST_P(MockUDPSurplusAnswersTest, LateAnswersKeepConnection)
{
  /* Counts one answer for each query sent, so every query must go on the
   * wire: identical queries would otherwise share one. */
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_query_queue_options(channel_, 0, 0, ARES_FALSE));
  const size_t   nqueries      = 4;
  size_t         nrequests     = 0;
  unsigned short qid[nqueries] = { 0 };
  QueryResult    cancelled[nqueries];
  DNSPacket      late;

  FillReply(&late, "late.example");
  EXPECT_CALL(server_, OnRequest("late.example", T_A))
    .Times((int)nqueries)
    .WillRepeatedly(InvokeWithoutArgs([&]() {
      server_.SetReplyData(std::vector<byte>());
      if (++nrequests == nqueries) {
        ares_cancel(channel_);
      }
    }));
  for (size_t i = 0; i < nqueries; i++) {
    ares_query_dnsrec(channel_, "late.example", ARES_CLASS_IN, ARES_REC_TYPE_A,
                      QueryCallback, &cancelled[i], &qid[i]);
  }
  Process();
  for (size_t i = 0; i < nqueries; i++) {
    EXPECT_TRUE(cancelled[i].done_);
    EXPECT_EQ(ARES_ECANCELLED, cancelled[i].status_);
  }

  Lookup("next.example", [&](unsigned short) {
    for (size_t i = 0; i < nqueries; i++) {
      server_.SendUnsolicited(&late, qid[i]);
    }
  });
  // Every query now has its one answer.  This one is one too many, which shows
  // that the late answers above did arrive and were counted.
  Lookup("extra.example",
         [&](unsigned short) { server_.SendUnsolicited(&late, qid[0]); });
  EXPECT_EQ(1, sock_cb_count);
  Lookup("fresh.example", [](unsigned short) {});
  EXPECT_EQ(2, sock_cb_count);
}

// An answer duplicated by the network also counts as surplus.  That costs one
// new socket: no query fails, is resent, or waits longer.
TEST_P(MockUDPSurplusAnswersTest, DuplicatedAnswerIsHarmless)
{
  DNSPacket reply;

  FillReply(&reply, "dup.example");
  Lookup("dup.example",
         [&](unsigned short qid) { server_.SendUnsolicited(&reply, qid); });
  EXPECT_EQ(1, sock_cb_count);
  Lookup("one.example", [](unsigned short) {});
  Lookup("two.example", [](unsigned short) {});
  EXPECT_EQ(2, sock_cb_count);
}

// An empty datagram is dropped, but it counts.  Otherwise empty probes could
// find the source port without retiring the connection.
TEST_P(MockUDPSurplusAnswersTest, EmptyDatagramRetiresConnection)
{
  Lookup("probed.example",
         [&](unsigned short) { server_.SendEmptyDatagram(); });
  EXPECT_EQ(1, sock_cb_count);
  Lookup("next.example", [](unsigned short) {});
  EXPECT_EQ(2, sock_cb_count);
}

// Forged datagrams for every query must not make each query hold its own
// socket: only two retired connections may be waiting for answers, then the
// current one stays in use.
TEST_P(MockUDPSurplusAnswersTest, ForgedAnswersOpenFewSockets)
{
  const size_t             queries = 300;
  std::vector<QueryResult> results(queries);

  // Never answer, so every query stays in flight
  EXPECT_CALL(server_, OnRequest(testing::_, T_A))
    .Times((int)queries)
    .WillRepeatedly(InvokeWithoutArgs([&]() {
      server_.SendEmptyDatagram();
      server_.SendEmptyDatagram();
    }));

  for (size_t i = 0; i < queries; i++) {
    std::string    name = "q" + std::to_string(i) + ".example";
    fd_set         readers;
    fd_set         writers;
    struct timeval tv   = { 5, 0 };
    int            nfds = 0;

    ares_query_dnsrec(channel_, name.c_str(), ARES_CLASS_IN, ARES_REC_TYPE_A,
                      QueryCallback, &results[i], NULL);

    // Let the server receive the query and send its datagrams
    FD_ZERO(&readers);
    for (ares_socket_t fd : fds()) {
      FD_SET(fd, &readers);
      if ((int)fd >= nfds) {
        nfds = (int)fd + 1;
      }
    }
    EXPECT_LT(0, select(nfds, &readers, nullptr, nullptr, &tv));
    if (HasFailure()) {
      break;
    }
    for (ares_socket_t fd : fds()) {
      if (FD_ISSET(fd, &readers)) {
        ProcessFD(fd);
      }
    }

    // Let the client read them.  Skip timeouts, as those retire connections
    // too.
    FD_ZERO(&readers);
    FD_ZERO(&writers);
    nfds = ares_fds(channel_, &readers, &writers);
    tv   = { 5, 0 };
    EXPECT_LT(0, select(nfds, &readers, nullptr, nullptr, &tv));
    if (HasFailure()) {
      break;
    }
    for (ares_socket_t fd = 0; fd < (ares_socket_t)nfds; fd++) {
      if (FD_ISSET(fd, &readers)) {
        ares_fd_events_t event = { fd, ARES_FD_EVENT_READ };
        ares_process_fds(channel_, &event, 1, ARES_PROCESS_FLAG_SKIP_NON_FD);
      }
    }
  }

  // No query has finished, so every socket opened is still open
  for (const QueryResult &result : results) {
    EXPECT_FALSE(result.done_);
  }
  EXPECT_EQ(3, sock_cb_count);

  // The retired sockets are closed now, so the current one, which also got more
  // datagrams than queries, is retired with the next answer
  ares_cancel(channel_);
  Lookup("next.example", [](unsigned short) {});
  EXPECT_EQ(3, sock_cb_count);
  Lookup("fresh.example", [](unsigned short) {});
  EXPECT_EQ(4, sock_cb_count);
}

INSTANTIATE_TEST_SUITE_P(AddressFamilies, MockUDPSurplusAnswersTest,
                         ::testing::ValuesIn(ares::test::families),
                         PrintFamily);

class MockTCPSurplusAnswersTest : public MockUDPSurplusAnswersTest {
public:
  MockTCPSurplusAnswersTest() : MockUDPSurplusAnswersTest(true)
  {
  }
};

// Answers are not counted on TCP, so a duplicate does not retire the connection
TEST_P(MockTCPSurplusAnswersTest, DuplicatedAnswerKeepsConnection)
{
  DNSPacket reply;

  FillReply(&reply, "dup.example");
  Lookup("dup.example",
         [&](unsigned short qid) { server_.SendUnsolicited(&reply, qid); });
  Lookup("one.example", [](unsigned short) {});
  Lookup("two.example", [](unsigned short) {});
  EXPECT_EQ(1, sock_cb_count);
}

INSTANTIATE_TEST_SUITE_P(AddressFamilies, MockTCPSurplusAnswersTest,
                         ::testing::ValuesIn(ares::test::families),
                         PrintFamily);

// ares_destroy(3) must not be called from within a callback of the channel
// being destroyed: the library frames the callback returns to still use the
// channel.  Such a call is ignored rather than freeing the channel underneath
// them.  Each test below calls it from a different kind of callback, checks
// the channel still works afterwards, and leaves the real ares_destroy() to
// the fixture or to the test itself.
struct DestroyInCbData {
  DestroyInCbData()
    : channel(nullptr), calls(0), done(false), status(ARES_SUCCESS)
  {
  }

  ares_channel_t *channel;
  size_t          calls;
  bool            done;
  ares_status_t   status;
};

static void DestroyInQueryCallback(void *arg, ares_status_t status,
                                   size_t                   timeouts,
                                   const ares_dns_record_t *dnsrec)
{
  DestroyInCbData *d = static_cast<DestroyInCbData *>(arg);
  (void)timeouts;
  (void)dnsrec;
  d->calls++;
  d->done   = true;
  d->status = status;
  if (d->channel != nullptr) {
    ares_destroy(d->channel);
  }
}

static void DestroyInLegacyCallback(void *arg, int status, int timeouts,
                                    unsigned char *abuf, int alen)
{
  DestroyInCbData *d = static_cast<DestroyInCbData *>(arg);
  (void)timeouts;
  (void)abuf;
  (void)alen;
  d->calls++;
  d->done   = true;
  d->status = (ares_status_t)status;
  if (d->channel != nullptr) {
    ares_destroy(d->channel);
  }
}

static void DestroyInServerStateCallback(const char *server_string,
                                         ares_bool_t success, int flags,
                                         void *data)
{
  DestroyInCbData *d = static_cast<DestroyInCbData *>(data);
  (void)server_string;
  (void)success;
  (void)flags;
  d->calls++;
  if (d->channel != nullptr) {
    ares_destroy(d->channel);
  }
}

static void DestroyInSockStateCallback(void *data, ares_socket_t socket_fd,
                                       int readable, int writable)
{
  DestroyInCbData *d = static_cast<DestroyInCbData *>(data);
  (void)socket_fd;
  (void)readable;
  (void)writable;
  d->calls++;
  if (d->channel != nullptr) {
    ares_destroy(d->channel);
  }
}

static void DestroyInPendingWriteCallback(void *data)
{
  DestroyInCbData *d = static_cast<DestroyInCbData *>(data);
  d->calls++;
  if (d->channel != nullptr) {
    ares_destroy(d->channel);
  }
}

static int DestroyInSockCreateCallback(ares_socket_t fd, int type, void *data)
{
  DestroyInCbData *d = static_cast<DestroyInCbData *>(data);
  (void)fd;
  (void)type;
  d->calls++;
  if (d->channel != nullptr) {
    ares_destroy(d->channel);
  }
  return ARES_SUCCESS;
}

static void ExpectChannelStillWorks(ares_channel_t *channel,
                                    void (*process)(void *), void *ctx)
{
  QueryResult result;
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel, "www.example.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, QueryCallback, &result, NULL));
  process(ctx);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
}

static void ProcessMockChannel(void *ctx)
{
  static_cast<MockChannelOptsTest *>(ctx)->Process();
}

static void SetExampleReply(MockServer &server, DNSPacket *rsp)
{
  rsp->set_response()
    .set_aa()
    .add_question(new DNSQuestion("www.example.com", T_A))
    .add_answer(new DNSARR("www.example.com", 100, { 1, 2, 3, 4 }));
  ON_CALL(server, OnRequest("www.example.com", T_A))
    .WillByDefault(SetReply(&server, rsp));
}

TEST_P(MockChannelTest, DestroyInQueryCallbackIgnored)
{
  DNSPacket rsp;
  SetExampleReply(server_, &rsp);

  DestroyInCbData data;
  data.channel = channel_;
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "www.example.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, DestroyInQueryCallback, &data,
                              NULL));
  Process();
  EXPECT_TRUE(data.done);
  EXPECT_EQ(ARES_SUCCESS, data.status);
  EXPECT_EQ((size_t)1, data.calls);

  ExpectChannelStillWorks(channel_, ProcessMockChannel, this);
}

// The callback of a legacy entry point that rejects its arguments runs before
// any lookup starts; it is a callback all the same.
TEST_P(MockChannelTest, DestroyInSynchronousCallbackIgnored)
{
  DNSPacket rsp;
  SetExampleReply(server_, &rsp);

  DestroyInCbData     data;
  const unsigned char short_query[4] = { 0, 0, 0, 0 };
  data.channel                       = channel_;
  ares_send(channel_, short_query, (int)sizeof(short_query),
            DestroyInLegacyCallback, &data);
  EXPECT_TRUE(data.done);
  EXPECT_EQ(ARES_EBADQUERY, data.status);

  ExpectChannelStillWorks(channel_, ProcessMockChannel, this);
}

TEST_P(MockChannelTest, DestroyInServerStateCallbackIgnored)
{
  DNSPacket rsp;
  SetExampleReply(server_, &rsp);

  DestroyInCbData data;
  data.channel = channel_;
  ares_set_server_state_callback(channel_, DestroyInServerStateCallback, &data);

  QueryResult result;
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "www.example.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, QueryCallback, &result, NULL));
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_GT(data.calls, (size_t)0);

  ExpectChannelStillWorks(channel_, ProcessMockChannel, this);
  ares_set_server_state_callback(channel_, NULL, NULL);
}

TEST_P(MockChannelTest, DestroyInSockCreateCallbackIgnored)
{
  DNSPacket rsp;
  SetExampleReply(server_, &rsp);

  DestroyInCbData data;
  data.channel = channel_;
  ares_set_socket_callback(channel_, DestroyInSockCreateCallback, &data);

  QueryResult result;
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "www.example.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, QueryCallback, &result, NULL));
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_GT(data.calls, (size_t)0);

  ares_set_socket_callback(channel_, NULL, NULL);
  ExpectChannelStillWorks(channel_, ProcessMockChannel, this);
}

TEST_P(MockTCPSingleTryStayOpenTest, DestroyInPendingWriteCallbackIgnored)
{
  DNSPacket rsp;
  SetExampleReply(server_, &rsp);

  /* Answered, so the TCP connection is connected; STAYOPEN keeps it. */
  QueryResult first;
  ares_query_dnsrec(channel_, "www.example.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &first, NULL);
  Process();
  EXPECT_TRUE(first.done_);

  DestroyInCbData data;
  data.channel = channel_;
  ares_set_pending_write_cb(channel_, DestroyInPendingWriteCallback, &data);

  QueryResult second;
  ares_query_dnsrec(channel_, "www.example.com", ARES_CLASS_IN, ARES_REC_TYPE_A,
                    QueryCallback, &second, NULL);
  EXPECT_EQ((size_t)1, data.calls);

  ares_process_pending_write(channel_);
  Process();
  EXPECT_TRUE(second.done_);
  EXPECT_EQ(ARES_SUCCESS, second.status_);

  ares_set_pending_write_cb(channel_, NULL, NULL);
}

// The socket-state callback also runs from within ares_destroy() itself, to
// report the closure of every socket, so the test keeps it armed across the
// real destroy too.
TEST_F(LibraryTest, DestroyInSockStateCallbackIgnored)
{
  DestroyInCbData     data;
  ares_channel_t     *chan = nullptr;
  struct ares_options opts;

  memset(&opts, 0, sizeof(opts));
  opts.sock_state_cb      = DestroyInSockStateCallback;
  opts.sock_state_cb_data = &data;
  EXPECT_EQ(ARES_SUCCESS,
            ares_init_options(&chan, &opts, ARES_OPT_SOCK_STATE_CB));
  ASSERT_NE(nullptr, chan);
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(chan, ARES_TEST_DEAD_SERVER));
  data.channel = chan;

  QueryResult result;
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(chan, "www.example.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, QueryCallback, &result, NULL));
  /* Opening the connection notified, and the destroy from there was ignored:
   * the query is still outstanding. */
  EXPECT_GT(data.calls, (size_t)0);
  EXPECT_FALSE(result.done_);
  EXPECT_EQ((size_t)1, ares_queue_active_queries(chan));

  size_t calls_before = data.calls;
  ares_destroy(chan);
  EXPECT_GT(data.calls, calls_before);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_EDESTRUCTION, result.status_);
}

// ares_destroy() runs the callback of every outstanding query with
// ARES_EDESTRUCTION; a nested ares_destroy() from there must not tear the
// channel down underneath that loop.  The mock server never answers, so both
// queries are still outstanding when the copy of the channel is destroyed.
TEST_P(MockUDPChannelTest, DestroyInDestructionCallbackIgnored)
{
  ares_channel_t *chan = nullptr;

  EXPECT_EQ(ARES_SUCCESS, ares_dup(&chan, channel_));
  ASSERT_NE(nullptr, chan);

  DestroyInCbData data1;
  DestroyInCbData data2;
  data1.channel = chan;
  data2.channel = chan;
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(chan, "www.example.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, DestroyInQueryCallback, &data1,
                              NULL));
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(chan, "www.google.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, DestroyInQueryCallback, &data2,
                              NULL));
  EXPECT_FALSE(data1.done);
  EXPECT_FALSE(data2.done);

  ares_destroy(chan);
  EXPECT_EQ((size_t)1, data1.calls);
  EXPECT_EQ(ARES_EDESTRUCTION, data1.status);
  EXPECT_EQ((size_t)1, data2.calls);
  EXPECT_EQ(ARES_EDESTRUCTION, data2.status);
}

// Only the channel the callback belongs to is protected: destroying a
// different channel from within the callback is still allowed, and does
// destroy it (a leak checker would flag it otherwise).
TEST_P(MockChannelTest, DestroyOtherChannelInCallback)
{
  DNSPacket rsp;
  SetExampleReply(server_, &rsp);

  ares_channel_t *other = nullptr;
  EXPECT_EQ(ARES_SUCCESS, ares_init(&other));
  ASSERT_NE(nullptr, other);

  DestroyInCbData data;
  data.channel = other;
  EXPECT_EQ(ARES_SUCCESS,
            ares_query_dnsrec(channel_, "www.example.com", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, DestroyInQueryCallback, &data,
                              NULL));
  Process();
  EXPECT_TRUE(data.done);
}

}  // namespace test
}  // namespace ares
