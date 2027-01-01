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

#include <sstream>
#include <vector>

namespace ares {
namespace test {

TEST_F(LibraryTest, ParseAReplyOK) {
  DNSPacket pkt;
  pkt.set_qid(0x1234).set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_A))
    .add_answer(new DNSARR("example.com", 0x01020304, {2,3,4,5}))
    .add_answer(new DNSAaaaRR("example.com", 0x01020304, {0,0,0,0,0,0,0,0,0,0,0,0,2,3,4,5}));
  std::vector<byte> data = {
    0x12, 0x34,  // qid
    0x84, // response + query + AA + not-TC + not-RD
    0x00, // not-RA + not-Z + not-AD + not-CD + rc=NoError
    0x00, 0x01,  // num questions
    0x00, 0x02,  // num answer RRs
    0x00, 0x00,  // num authority RRs
    0x00, 0x00,  // num additional RRs
    // Question
    0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
    0x03, 'c', 'o', 'm',
    0x00,
    0x00, 0x01,  // type A
    0x00, 0x01,  // class IN
    // Answer 1
    0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
    0x03, 'c', 'o', 'm',
    0x00,
    0x00, 0x01,  // RR type
    0x00, 0x01,  // class IN
    0x01, 0x02, 0x03, 0x04, // TTL
    0x00, 0x04,  // rdata length
    0x02, 0x03, 0x04, 0x05,
    // Answer 2
    0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
    0x03, 'c', 'o', 'm',
    0x00,
    0x00, 0x1c,  //  RR type
    0x00, 0x01,  //  class IN
    0x01, 0x02, 0x03, 0x04, // TTL
    0x00, 0x10,  // rdata length
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03, 0x04, 0x05,
  };
  EXPECT_EQ(data, pkt.data());
  struct hostent *host = nullptr;
  struct ares_addrttl info[5];
  int count = 5;
  EXPECT_EQ(ARES_SUCCESS, ares_parse_a_reply(data.data(), (int)data.size(),
                                             &host, info, &count));
  EXPECT_EQ(1, count);
  EXPECT_EQ(0x01020304, info[0].ttl);
  unsigned long expected_addr = htonl(0x02030405);
  EXPECT_EQ(expected_addr, info[0].ipaddr.s_addr);
  EXPECT_EQ("2.3.4.5", AddressToString(&(info[0].ipaddr), 4));
  ASSERT_NE(nullptr, host);
  std::stringstream ss;
  ss << HostEnt(host);
  EXPECT_EQ("{'example.com' aliases=[] addrs=[2.3.4.5]}", ss.str());
  ares_free_hostent(host);

  // Repeat without providing a hostent
  EXPECT_EQ(ARES_SUCCESS, ares_parse_a_reply(data.data(), (int)data.size(),
                                             nullptr, info, &count));
  EXPECT_EQ(1, count);
  EXPECT_EQ(0x01020304, info[0].ttl);
  EXPECT_EQ(expected_addr, info[0].ipaddr.s_addr);
  EXPECT_EQ("2.3.4.5", AddressToString(&(info[0].ipaddr), 4));
}

TEST_F(LibraryTest, ParseAReplyAnyQuestion) {
  DNSPacket pkt;
  pkt.set_qid(0x1234).set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_ANY))
    .add_answer(new DNSAaaaRR("example.com", 100, {0,0,0,0,0,0,0,0,0,0,0,0,2,3,4,5}))
    .add_answer(new DNSARR("example.com", 100, {2,3,4,5}));
  std::vector<byte> data = pkt.data();
  struct hostent *host = nullptr;
  struct ares_addrttl info[5];
  int count = 5;
  EXPECT_EQ(ARES_SUCCESS, ares_parse_a_reply(data.data(), (int)data.size(),
                                             &host, info, &count));
  EXPECT_EQ(1, count);
  EXPECT_EQ("2.3.4.5", AddressToString(&(info[0].ipaddr), 4));
  ASSERT_NE(nullptr, host);
  std::stringstream ss;
  ss << HostEnt(host);
  EXPECT_EQ("{'example.com' aliases=[] addrs=[2.3.4.5]}", ss.str());
  ares_free_hostent(host);
}

TEST_F(LibraryTest, ParseAReplyIgnoresOtherQuestionType) {
  DNSPacket pkt;
  pkt.set_qid(0x1234).set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_AAAA))
    .add_answer(new DNSARR("example.com", 100, {2,3,4,5}));
  std::vector<byte> data = pkt.data();
  struct hostent *host = nullptr;
  struct ares_addrttl info[5];
  int count = 5;
  EXPECT_EQ(ARES_ENODATA, ares_parse_a_reply(data.data(), (int)data.size(),
                                             &host, info, &count));
  EXPECT_EQ(0, count);
  EXPECT_EQ(nullptr, host);
}

TEST_F(LibraryTest, ParseMalformedAReply) {
  std::vector<byte> data = {
    0x12, 0x34,  // [0:2) qid
    0x84, // [2] response + query + AA + not-TC + not-RD
    0x00, // [3] not-RA + not-Z + not-AD + not-CD + rc=NoError
    0x00, 0x01,  // [4:6) num questions
    0x00, 0x02,  // [6:8) num answer RRs
    0x00, 0x00,  // [8:10) num authority RRs
    0x00, 0x00,  // [10:12) num additional RRs
    // Question
    0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', // [12:20)
    0x03, 'c', 'o', 'm', // [20,24)
    0x00, // [24]
    0x00, 0x01,  // [25:26) type A
    0x00, 0x01,  // [27:29) class IN
    // Answer 1
    0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', // [29:37)
    0x03, 'c', 'o', 'm', // [37:41)
    0x00, // [41]
    0x00, 0x01,  // [42:44) RR type
    0x00, 0x01,  // [44:46) class IN
    0x01, 0x02, 0x03, 0x04, // [46:50) TTL
    0x00, 0x04,  // [50:52) rdata length
    0x02, 0x03, 0x04, 0x05, // [52,56)
  };
  struct hostent *host = nullptr;
  struct ares_addrttl info[2];
  int count = 2;

  // Invalid RR-len.
  std::vector<byte> invalid_rrlen(data);
  invalid_rrlen[51] = 180;
  EXPECT_EQ(ARES_EBADRESP, ares_parse_a_reply(invalid_rrlen.data(), (int)invalid_rrlen.size(),
                                              &host, info, &count));

  // Truncate mid-question.
  EXPECT_EQ(ARES_EBADRESP, ares_parse_a_reply(data.data(), 26,
                                              &host, info, &count));

  // Truncate mid-answer.
  EXPECT_EQ(ARES_EBADRESP, ares_parse_a_reply(data.data(), 42,
                                              &host, info, &count));

  // Negative length: the count output is cleared too.
  count = 2;
  EXPECT_EQ(ARES_EBADRESP, ares_parse_a_reply(data.data(), -1,
                                              &host, info, &count));
  EXPECT_EQ(0, count);
}

TEST_F(LibraryTest, ParseAReplyTtlClamp) {
  std::vector<byte> data = {
    0x12, 0x34,  // qid
    0x84,        // response + query + AA
    0x00,        // rc=NoError
    0x00, 0x01,  // num questions
    0x00, 0x01,  // num answer RRs
    0x00, 0x00,  // num authority RRs
    0x00, 0x00,  // num additional RRs
    // Question
    0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
    0x03, 'c', 'o', 'm',
    0x00,
    0x00, 0x01,  // type A
    0x00, 0x01,  // class IN
    // Answer: TTL 0xFFFFFFFF (server-controlled, high bit set)
    0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
    0x03, 'c', 'o', 'm',
    0x00,
    0x00, 0x01,  // RR type A
    0x00, 0x01,  // class IN
    0xFF, 0xFF, 0xFF, 0xFF,  // TTL
    0x00, 0x04,  // rdlength
    0x02, 0x03, 0x04, 0x05, // address
  };
  struct hostent *host = nullptr;
  struct ares_addrttl info[2];
  int count = 2;
  EXPECT_EQ(ARES_SUCCESS,
            ares_parse_a_reply(data.data(), (int)data.size(),
                               &host, info, &count));
  EXPECT_NE(nullptr, host);
  ares_free_hostent(host);
  EXPECT_EQ(1, count);
  // A server-controlled TTL with the high bit set must not surface as a
  // negative TTL through the public API.
  EXPECT_EQ(INT_MAX, info[0].ttl);
}

TEST_F(LibraryTest, ParseAReplyCnameTtlClamp) {
  DNSPacket pkt;
  pkt.set_qid(0x1234).set_response().set_aa()
    .add_question(new DNSQuestion("query.example.com", T_A))
    // TTL -1 is written to the wire as 0xFFFFFFFF (high bit set)
    .add_answer(new DNSCnameRR("query.example.com", -1,
                               "redirect.query.example.com"))
    .add_answer(new DNSARR("redirect.query.example.com", 100,
                           {129, 97, 123, 22}));
  std::vector<byte> data = pkt.data();
  struct hostent *host = nullptr;
  struct ares_addrttl info[2];
  int count = 2;

  EXPECT_EQ(ARES_SUCCESS, ares_parse_a_reply(data.data(), (int)data.size(),
                                             &host, info, &count));
  ASSERT_NE(nullptr, host);
  EXPECT_EQ(1, count);
  EXPECT_EQ(100, info[0].ttl);
  ares_free_hostent(host);
}

TEST_F(LibraryTest, ParseAReplyNoData) {
  DNSPacket pkt;
  pkt.set_qid(0x1234).set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_A));
  std::vector<byte> data = pkt.data();
  struct hostent *host = nullptr;
  struct ares_addrttl info[2];
  int count = 2;
  EXPECT_EQ(ARES_ENODATA, ares_parse_a_reply(data.data(), (int)data.size(),
                                             &host, info, &count));
  EXPECT_EQ(0, count);
  EXPECT_EQ(nullptr, host);

  // Again but with a CNAME.
  pkt.add_answer(new DNSCnameRR("example.com", 200, "c.example.com"));
  data = pkt.data();
  // Expect success as per https://github.com/c-ares/c-ares/commit/2c63440127feed70ccefb148b8f938a2df6c15f8
  EXPECT_EQ(ARES_SUCCESS, ares_parse_a_reply(data.data(), (int)data.size(),
                                             &host, info, &count));
  EXPECT_EQ(0, count);
  EXPECT_NE(nullptr, host);
  std::stringstream ss;
  ss << HostEnt(host);
  EXPECT_EQ("{'c.example.com' aliases=[example.com] addrs=[]}", ss.str());
  ares_free_hostent(host);
}

TEST_F(LibraryTest, ParseAReplyInvalidCnameTarget) {
  DNSPacket pkt;
  pkt.set_qid(6366).set_rd().set_ra()
    .add_question(new DNSQuestion("mit.edu", T_A))
    .add_answer(new DNSCnameRR("mit.edu", 52, "bad host"));
  struct hostent *host = nullptr;
  std::vector<byte> data = pkt.data();
  EXPECT_EQ(ARES_EBADRESP,
            ares_parse_a_reply(data.data(), (int)data.size(), &host,
                               nullptr, nullptr));
  EXPECT_EQ(nullptr, host);
}

TEST_F(LibraryTest, ParseAReplyInvalidCnameOwner) {
  DNSPacket pkt;
  pkt.set_qid(6366).set_rd().set_ra()
    .add_question(new DNSQuestion("mit.edu", T_A))
    .add_answer(new DNSCnameRR("bad owner", 52, "mit.edu"))
    .add_answer(new DNSARR("mit.edu", 52, {18, 7, 22, 69}));
  struct hostent *host = nullptr;
  std::vector<byte> data = pkt.data();
  EXPECT_EQ(ARES_EBADRESP,
            ares_parse_a_reply(data.data(), (int)data.size(), &host,
                               nullptr, nullptr));
  EXPECT_EQ(nullptr, host);
}

TEST_F(LibraryTest, ParseAReplyVariantA) {
  DNSPacket pkt;
  pkt.set_qid(6366).set_rd().set_ra()
    .add_question(new DNSQuestion("mit.edu", T_A))
    .add_answer(new DNSARR("mit.edu", 52, {18,7,22,69}))
    .add_auth(new DNSNsRR("mit.edu", 292, "W20NS.mit.edu"))
    .add_auth(new DNSNsRR("mit.edu", 292, "BITSY.mit.edu"))
    .add_auth(new DNSNsRR("mit.edu", 292, "STRAWB.mit.edu"))
    .add_additional(new DNSARR("STRAWB.mit.edu", 292, {18,71,0,151}));
  struct hostent *host = nullptr;
  struct ares_addrttl info[2];
  int count = 2;
  std::vector<byte> data = pkt.data();
  EXPECT_EQ(ARES_SUCCESS, ares_parse_a_reply(data.data(), (int)data.size(),
                                             &host, info, &count));
  EXPECT_EQ(1, count);
  EXPECT_EQ("18.7.22.69", AddressToString(&(info[0].ipaddr), 4));
  EXPECT_EQ(52, info[0].ttl);
  ares_free_hostent(host);
}

TEST_F(LibraryTest, ParseAReplyJustCname) {
  DNSPacket pkt;
  pkt.set_qid(6366).set_rd().set_ra()
    .add_question(new DNSQuestion("mit.edu", T_A))
    .add_answer(new DNSCnameRR("mit.edu", 52, "other.mit.edu"));
  struct hostent *host = nullptr;
  struct ares_addrttl info[2];
  int count = 2;
  std::vector<byte> data = pkt.data();
  EXPECT_EQ(ARES_SUCCESS, ares_parse_a_reply(data.data(), (int)data.size(),
                                             &host, info, &count));
  EXPECT_EQ(0, count);
  ASSERT_NE(nullptr, host);
  std::stringstream ss;
  ss << HostEnt(host);
  EXPECT_EQ("{'other.mit.edu' aliases=[mit.edu] addrs=[]}", ss.str());
  ares_free_hostent(host);
}

TEST_F(LibraryTest, ParseAReplyVariantCname) {
  DNSPacket pkt;
  pkt.set_qid(6366).set_rd().set_ra()
    .add_question(new DNSQuestion("query.example.com", T_A))
    .add_answer(new DNSCnameRR("query.example.com", 200, "redirect.query.example.com"))
    .add_answer(new DNSARR("redirect.query.example.com", 300, {129,97,123,22}))
    .add_auth(new DNSNsRR("example.com", 218, "aa.ns1.example.com"))
    .add_auth(new DNSNsRR("example.com", 218, "ns2.example.com"))
    .add_auth(new DNSNsRR("example.com", 218, "ns3.example.com"))
    .add_auth(new DNSNsRR("example.com", 218, "ns4.example.com"))
    .add_additional(new DNSARR("aa.ns1.example.com", 218, {129,97,1,1}))
    .add_additional(new DNSARR("ns2.example.com", 218, {129,97,1,2}))
    .add_additional(new DNSARR("ns3.example.com", 218, {129,97,1,3}))
    .add_additional(new DNSARR("ns4.example.com", 218, {129,97,1,4}));
  struct hostent *host = nullptr;
  struct ares_addrttl info[2];
  int count = 2;
  std::vector<byte> data = pkt.data();
  EXPECT_EQ(ARES_SUCCESS, ares_parse_a_reply(data.data(), (int)data.size(),
                                             &host, info, &count));
  EXPECT_EQ(1, count);
  EXPECT_EQ("129.97.123.22", AddressToString(&(info[0].ipaddr), 4));
  // TTL is reduced to match CNAME's.
  EXPECT_EQ(200, info[0].ttl);
  ares_free_hostent(host);

  // Repeat parsing without places to put the results.
  count = 0;
  EXPECT_EQ(ARES_SUCCESS, ares_parse_a_reply(data.data(), (int)data.size(),
                                             nullptr, info, &count));
}

TEST_F(LibraryTest, ParseAReplyVariantCnameChain) {
  DNSPacket pkt;
  pkt.set_qid(6366).set_rd().set_ra()
    .add_question(new DNSQuestion("c1.localhost", T_A))
    .add_answer(new DNSCnameRR("c1.localhost", 604800, "c2.localhost"))
    .add_answer(new DNSCnameRR("c2.localhost", 604800, "c3.localhost"))
    .add_answer(new DNSCnameRR("c3.localhost", 604800, "c4.localhost"))
    .add_answer(new DNSARR("c4.localhost", 604800, {8,8,8,8}))
    .add_auth(new DNSNsRR("localhost", 604800, "localhost"))
    .add_additional(new DNSARR("localhost", 604800, {127,0,0,1}))
    .add_additional(new DNSAaaaRR("localhost", 604800,
                              {0x7F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                               0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01}));
  struct hostent *host = nullptr;
  struct ares_addrttl info[2];
  int count = 2;
  std::vector<byte> data = pkt.data();
  EXPECT_EQ(ARES_SUCCESS, ares_parse_a_reply(data.data(), (int)data.size(),
                                             &host, info, &count));
  EXPECT_EQ(1, count);
  EXPECT_EQ("8.8.8.8", AddressToString(&(info[0].ipaddr), 4));
  EXPECT_EQ(604800, info[0].ttl);
  ASSERT_NE(nullptr, host);
  std::stringstream ss;
  ss << HostEnt(host);
  EXPECT_EQ("{'c4.localhost' aliases=[c1.localhost, c2.localhost, "
            "c3.localhost] addrs=[8.8.8.8]}", ss.str());
  ares_free_hostent(host);
}

TEST_F(LibraryTest, ParseAReplyErrors) {
  DNSPacket pkt;
  pkt.set_qid(0x1234).set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_A))
    .add_answer(new DNSARR("example.com", 100, {0x02, 0x03, 0x04, 0x05}));
  std::vector<byte> data;

  struct hostent *host = nullptr;
  struct ares_addrttl info[2];
  int count = 2;

  // No question.
  pkt.questions_.clear();
  data = pkt.data();
  EXPECT_EQ(ARES_EBADRESP, ares_parse_a_reply(data.data(), (int)data.size(),
                                              &host, info, &count));
  EXPECT_EQ(nullptr, host);
  pkt.add_question(new DNSQuestion("example.com", T_A));

  // Question != answer, this is ok as of Issue #683
  pkt.questions_.clear();
  pkt.add_question(new DNSQuestion("Axample.com", T_A));
  data = pkt.data();
  EXPECT_EQ(ARES_SUCCESS, ares_parse_a_reply(data.data(), (int)data.size(),
                                              &host, info, &count));
  ASSERT_NE(nullptr, host);
  std::stringstream ss;
  ss << HostEnt(host);
  EXPECT_EQ("{'axample.com' aliases=[] addrs=[2.3.4.5]}", ss.str());
  ares_free_hostent(host);
  host = nullptr;

  pkt.questions_.clear();
  pkt.add_question(new DNSQuestion("example.com", T_A));

#ifdef DISABLED
  // Not a response.
  pkt.set_response(false);
  data = pkt.data();
  EXPECT_EQ(ARES_EBADRESP, ares_parse_a_reply(data.data(), (int)data.size(),
                                              &host, info, &count));
  EXPECT_EQ(nullptr, host);
  pkt.set_response(true);

  // Bad return code.
  pkt.set_rcode(FORMERR);
  data = pkt.data();
  EXPECT_EQ(ARES_ENODATA, ares_parse_a_reply(data.data(), (int)data.size(),
                                              &host, info, &count));
  EXPECT_EQ(nullptr, host);
  pkt.set_rcode(NOERROR);
#endif

  // Two questions
  pkt.add_question(new DNSQuestion("example.com", T_A));
  data = pkt.data();
  EXPECT_EQ(ARES_EBADRESP, ares_parse_a_reply(data.data(), (int)data.size(),
                                              &host, info, &count));
  EXPECT_EQ(nullptr, host);
  pkt.questions_.clear();
  pkt.add_question(new DNSQuestion("example.com", T_A));

  // Wrong sort of answer.
  pkt.answers_.clear();
  pkt.add_answer(new DNSMxRR("example.com", 100, 100, "mx1.example.com"));
  data = pkt.data();
  EXPECT_EQ(ARES_ENODATA, ares_parse_a_reply(data.data(), (int)data.size(),
                                             &host, info, &count));
  EXPECT_EQ(nullptr, host);
  pkt.answers_.clear();
  pkt.add_answer(new DNSARR("example.com", 100, {0x02, 0x03, 0x04, 0x05}));

  // No answer.
  pkt.answers_.clear();
  data = pkt.data();
  EXPECT_EQ(ARES_ENODATA, ares_parse_a_reply(data.data(), (int)data.size(),
                                             &host, info, &count));
  EXPECT_EQ(nullptr, host);
  pkt.add_answer(new DNSARR("example.com", 100, {0x02, 0x03, 0x04, 0x05}));

  // Truncated packets.
  data = pkt.data();
  for (size_t len = 1; len < data.size(); len++) {
    EXPECT_EQ(ARES_EBADRESP, ares_parse_a_reply(data.data(), (int)len,
                                                &host, info, &count));
    EXPECT_EQ(nullptr, host);
    EXPECT_EQ(ARES_EBADRESP, ares_parse_a_reply(data.data(), (int)len,
                                                nullptr, info, &count));
  }

  // A malformed reply must clear a stale host pointer on failure.
  host = reinterpret_cast<struct hostent *>(0x1);
  EXPECT_EQ(ARES_EBADRESP,
            ares_parse_a_reply(data.data(), 1, &host, info, &count));
  EXPECT_EQ(nullptr, host);
}

TEST_F(LibraryTest, ParseAReplyNegativeTtlCount) {
  // Issue #1300: a negative *naddrttls used to wrap to SIZE_MAX, so every
  // record in the reply was written into the caller's array regardless of
  // its size.  Up to 1.20.1 a negative count stored nothing; keep it that
  // way.  The reply carries more A records than info[] can hold so the
  // pre-fix code overruns the array (caught under ASan).
  DNSPacket pkt;
  pkt.set_qid(0x1234).set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_A))
    .add_answer(new DNSARR("example.com", 100, {0x02, 0x03, 0x04, 0x05}))
    .add_answer(new DNSARR("example.com", 100, {0x02, 0x03, 0x04, 0x06}))
    .add_answer(new DNSARR("example.com", 100, {0x02, 0x03, 0x04, 0x07}));
  std::vector<byte> data = pkt.data();

  struct hostent *host = nullptr;
  struct ares_addrttl info[2];
  int count = -1;
  EXPECT_EQ(ARES_SUCCESS, ares_parse_a_reply(data.data(), (int)data.size(),
                                             &host, info, &count));
  EXPECT_EQ(0, count);
  ASSERT_NE(nullptr, host);
  ares_free_hostent(host);
}

TEST_F(LibraryTest, ParseAReplyAllocFail) {
  DNSPacket pkt;
  pkt.set_qid(0x1234).set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_A))
    .add_answer(new DNSCnameRR("example.com", 300, "c.example.com"))
    .add_answer(new DNSARR("c.example.com", 500, {0x02, 0x03, 0x04, 0x05}));
  std::vector<byte> data = pkt.data();

  struct hostent *host = nullptr;
  struct ares_addrttl info[2];
  int count = 2;

  for (int ii = 1; ii <= 8; ii++) {
    ClearFails();
    SetAllocFail(ii);
    EXPECT_EQ(ARES_ENOMEM, ares_parse_a_reply(data.data(), (int)data.size(),
                                              &host, info, &count)) << ii;
    EXPECT_EQ(nullptr, host);
  }
}

// Six addresses and five aliases make both hostent lists grow, and only three
// of the addresses fit into the caller's array.
TEST_F(LibraryTest, ParseAReplyMany) {
  DNSPacket pkt;
  pkt.set_qid(0x1234).set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_A))
    .add_answer(new DNSCnameRR("example.com", 300, "c1.example.com"))
    .add_answer(new DNSCnameRR("c1.example.com", 300, "c2.example.com"))
    .add_answer(new DNSCnameRR("c2.example.com", 300, "c3.example.com"))
    .add_answer(new DNSCnameRR("c3.example.com", 300, "c4.example.com"))
    .add_answer(new DNSCnameRR("c4.example.com", 200, "c5.example.com"))
    .add_answer(new DNSARR("c5.example.com", 100, {0x02, 0x03, 0x04, 0x01}))
    .add_answer(new DNSARR("c5.example.com", 500, {0x02, 0x03, 0x04, 0x02}))
    .add_answer(new DNSARR("c5.example.com", 100, {0x02, 0x03, 0x04, 0x03}))
    .add_answer(new DNSARR("c5.example.com", 100, {0x02, 0x03, 0x04, 0x04}))
    .add_answer(new DNSARR("c5.example.com", 100, {0x02, 0x03, 0x04, 0x05}))
    .add_answer(new DNSARR("c5.example.com", 100, {0x02, 0x03, 0x04, 0x06}));
  std::vector<byte> data = pkt.data();
  struct hostent *host = nullptr;
  struct ares_addrttl info[4];
  int count = 3;

  memset(info, 0xff, sizeof(info));
  EXPECT_EQ(ARES_SUCCESS, ares_parse_a_reply(data.data(), (int)data.size(),
                                             &host, info, &count));
  ASSERT_NE(nullptr, host);
  std::stringstream ss;
  ss << HostEnt(host);
  EXPECT_EQ("{'c5.example.com' aliases=[example.com, c1.example.com, "
            "c2.example.com, c3.example.com, c4.example.com] "
            "addrs=[2.3.4.1, 2.3.4.2, 2.3.4.3, 2.3.4.4, 2.3.4.5, 2.3.4.6]}",
            ss.str());
  ASSERT_EQ(3, count);
  EXPECT_EQ("2.3.4.1", AddressToString(&info[0].ipaddr, 4));
  EXPECT_EQ(100, info[0].ttl);
  EXPECT_EQ("2.3.4.2", AddressToString(&info[1].ipaddr, 4));
  EXPECT_EQ(200, info[1].ttl);  // Limited by the CNAME
  EXPECT_EQ("2.3.4.3", AddressToString(&info[2].ipaddr, 4));
  EXPECT_EQ(100, info[2].ttl);
  // Past the requested count
  EXPECT_EQ(-1, info[3].ttl);
  EXPECT_EQ("255.255.255.255", AddressToString(&info[3].ipaddr, 4));
  ares_free_hostent(host);
}

TEST_F(LibraryTest, ParseAReplyAllocFailMany) {
  DNSPacket pkt;
  pkt.set_qid(0x1234).set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_A))
    .add_answer(new DNSCnameRR("example.com", 300, "c.example.com"));
  for (byte ii = 1; ii <= 5; ii++) {
    pkt.add_answer(new DNSARR("c.example.com", 100, {0x02, 0x03, 0x04, ii}));
  }
  std::vector<byte> data = pkt.data();
  bool succeeded = false;

  for (int ii = 1; ii <= 64; ii++) {
    struct hostent *host = nullptr;
    struct ares_addrttl info[5];
    int count = 5;

    ClearFails();
    SetAllocFail(ii);
    int rc = ares_parse_a_reply(data.data(), (int)data.size(), &host, info,
                                &count);
    if (rc == ARES_ENOMEM) {
      EXPECT_EQ(nullptr, host) << ii;
      EXPECT_EQ(0, count) << ii;
      continue;
    }
    EXPECT_EQ(ARES_SUCCESS, rc) << ii;
    ASSERT_NE(nullptr, host) << ii;
    std::stringstream ss;
    ss << HostEnt(host);
    EXPECT_EQ("{'c.example.com' aliases=[example.com] "
              "addrs=[2.3.4.1, 2.3.4.2, 2.3.4.3, 2.3.4.4, 2.3.4.5]}",
              ss.str()) << ii;
    EXPECT_EQ(5, count) << ii;
    ares_free_hostent(host);
    succeeded = true;
  }
  EXPECT_TRUE(succeeded);
}


TEST_F(LibraryTest, ParseAReplyNoMatchingAnswer) {
  DNSPacket rsp;
  rsp.set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_A))
    .add_answer(new DNSTxtRR("example.com", 100, {"hello"}));
  std::vector<byte> data = rsp.data();
  struct hostent *host = nullptr;
  EXPECT_EQ(ARES_ENODATA,
            ares_parse_a_reply(data.data(), (int)data.size(), &host, nullptr,
                               nullptr));
  EXPECT_EQ(nullptr, host);
}

TEST_F(LibraryTest, ParseAReplyInvalidQname)
{
  DNSPacket pkt;
  pkt.set_qid(0x1234)
    .set_response()
    .set_aa()
    .add_question(new DNSQuestion("bad qname", T_A))
    .add_answer(new DNSARR("bad qname", 100, { 1, 2, 3, 4 }));
  std::vector<byte> data = pkt.data();
  struct hostent   *host = nullptr;
  EXPECT_EQ(ARES_EBADRESP, ares_parse_a_reply(data.data(), (int)data.size(),
                                              &host, nullptr, nullptr));
  EXPECT_EQ(nullptr, host);
}

TEST_F(LibraryTest, ParseAReplyCnameOutOfOrder)
{
  DNSPacket pkt;
  pkt.set_qid(0x1234)
    .set_response()
    .set_aa()
    .add_question(new DNSQuestion("C1.example.com", T_A))
    .add_answer(new DNSCnameRR("c2.EXAMPLE.com", 200, "c3.example.com"))
    .add_answer(new DNSCnameRR("c1.example.com", 300, "C2.example.com"))
    .add_answer(new DNSARR("c3.example.com", 400, { 1, 2, 3, 4 }));
  std::vector<byte>   data = pkt.data();
  struct hostent     *host = nullptr;
  struct ares_addrttl info[2];
  int                 count = 2;
  EXPECT_EQ(ARES_SUCCESS, ares_parse_a_reply(data.data(), (int)data.size(),
                                             &host, info, &count));
  ASSERT_NE(nullptr, host);
  EXPECT_EQ(1, count);
  EXPECT_EQ(200, info[0].ttl);
  std::stringstream ss;
  ss << HostEnt(host);
  EXPECT_EQ("{'c3.example.com' aliases=[c1.example.com, c2.EXAMPLE.com] "
            "addrs=[1.2.3.4]}",
            ss.str());
  ares_free_hostent(host);
}

TEST_F(LibraryTest, ParseAReplyCnameCycle)
{
  /* Direct 2-hop cycle: a -> b -> a */
  {
    DNSPacket pkt;
    pkt.set_qid(0x1234)
      .set_response()
      .set_aa()
      .add_question(new DNSQuestion("a.example.com", T_A))
      .add_answer(new DNSCnameRR("a.example.com", 100, "b.example.com"))
      .add_answer(new DNSCnameRR("b.example.com", 100, "a.example.com"));
    std::vector<byte> data = pkt.data();
    struct hostent   *host = nullptr;
    EXPECT_EQ(ARES_EBADRESP, ares_parse_a_reply(data.data(), (int)data.size(),
                                                &host, nullptr, nullptr));
    EXPECT_EQ(nullptr, host);
  }
  /* Self-referential CNAME: a -> a */
  {
    DNSPacket pkt;
    pkt.set_qid(0x1234)
      .set_response()
      .set_aa()
      .add_question(new DNSQuestion("a.example.com", T_A))
      .add_answer(new DNSCnameRR("a.example.com", 100, "a.example.com"));
    std::vector<byte> data = pkt.data();
    struct hostent   *host = nullptr;
    EXPECT_EQ(ARES_EBADRESP, ares_parse_a_reply(data.data(), (int)data.size(),
                                                &host, nullptr, nullptr));
    EXPECT_EQ(nullptr, host);
  }
  /* Lasso cycle: a -> b -> c -> b */
  {
    DNSPacket pkt;
    pkt.set_qid(0x1234)
      .set_response()
      .set_aa()
      .add_question(new DNSQuestion("a.example.com", T_A))
      .add_answer(new DNSCnameRR("a.example.com", 100, "b.example.com"))
      .add_answer(new DNSCnameRR("b.example.com", 100, "c.example.com"))
      .add_answer(new DNSCnameRR("c.example.com", 100, "b.example.com"))
      .add_answer(new DNSARR("c.example.com", 100, { 1, 2, 3, 4 }));
    std::vector<byte> data = pkt.data();
    struct hostent   *host = nullptr;
    EXPECT_EQ(ARES_EBADRESP, ares_parse_a_reply(data.data(), (int)data.size(),
                                                &host, nullptr, nullptr));
    EXPECT_EQ(nullptr, host);
  }
}

TEST_F(LibraryTest, ParseAReplyDisconnectedCnameIgnored)
{
  /* Unrelated CNAME in answer section must not hijack h_name or h_aliases */
  {
    DNSPacket pkt;
    pkt.set_qid(0x1234)
      .set_response()
      .set_aa()
      .add_question(new DNSQuestion("example.com", T_A))
      .add_answer(new DNSARR("example.com", 100, { 1, 2, 3, 4 }))
      .add_answer(new DNSCnameRR("unrelated.example", 100, "spoofed.example"));
    std::vector<byte> data = pkt.data();
    struct hostent   *host = nullptr;
    EXPECT_EQ(ARES_SUCCESS, ares_parse_a_reply(data.data(), (int)data.size(),
                                               &host, nullptr, nullptr));
    ASSERT_NE(nullptr, host);
    std::stringstream ss;
    ss << HostEnt(host);
    EXPECT_EQ("{'example.com' aliases=[] addrs=[1.2.3.4]}", ss.str());
    ares_free_hostent(host);
  }
  /* Only a disconnected CNAME and no A record -> ARES_ENODATA */
  {
    DNSPacket pkt;
    pkt.set_qid(0x1234)
      .set_response()
      .set_aa()
      .add_question(new DNSQuestion("example.com", T_A))
      .add_answer(new DNSCnameRR("unrelated.example", 100, "spoofed.example"));
    std::vector<byte> data = pkt.data();
    struct hostent   *host = nullptr;
    EXPECT_EQ(ARES_ENODATA, ares_parse_a_reply(data.data(), (int)data.size(),
                                               &host, nullptr, nullptr));
    EXPECT_EQ(nullptr, host);
  }
}

TEST_F(LibraryTest, ParseAReplyDuplicateCnameOwnerFirstWins)
{
  DNSPacket pkt;
  pkt.set_qid(0x1234)
    .set_response()
    .set_aa()
    .add_question(new DNSQuestion("example.com", T_A))
    .add_answer(new DNSCnameRR("example.com", 100, "first.example.com"))
    .add_answer(new DNSCnameRR("example.com", 100, "second.example.com"))
    .add_answer(new DNSARR("first.example.com", 100, { 1, 2, 3, 4 }));
  std::vector<byte> data = pkt.data();
  struct hostent   *host = nullptr;
  EXPECT_EQ(ARES_SUCCESS, ares_parse_a_reply(data.data(), (int)data.size(),
                                             &host, nullptr, nullptr));
  ASSERT_NE(nullptr, host);
  std::stringstream ss;
  ss << HostEnt(host);
  EXPECT_EQ("{'first.example.com' aliases=[example.com] addrs=[1.2.3.4]}",
            ss.str());
  ares_free_hostent(host);
}

TEST_F(LibraryTest, ParseAReplyLargeCnameChainAndCycle)
{
  /* > 16 out-of-order CNAMEs exercises the hash-table promotion path,
   * including a duplicate owner on the hash-table path. */
  {
    DNSPacket pkt;
    pkt.set_qid(0x1234).set_response().set_aa().add_question(
      new DNSQuestion("c0.example.com", T_A));
    for (int i = 19; i >= 0; i--) {
      pkt.add_answer(
        new DNSCnameRR("c" + std::to_string(i) + ".example.com", 100,
                       "c" + std::to_string(i + 1) + ".example.com"));
    }
    /* Duplicate owner after hash-table promotion; first-wins keeps c1 */
    pkt.add_answer(new DNSCnameRR("c0.example.com", 100, "dup.example.com"));
    pkt.add_answer(new DNSARR("c20.example.com", 100, { 1, 2, 3, 4 }));

    std::vector<byte> data = pkt.data();
    struct hostent   *host = nullptr;
    EXPECT_EQ(ARES_SUCCESS, ares_parse_a_reply(data.data(), (int)data.size(),
                                               &host, nullptr, nullptr));
    ASSERT_NE(nullptr, host);
    HostEnt he(host);
    EXPECT_EQ("c20.example.com", he.name_);
    ASSERT_EQ((size_t)20, he.aliases_.size());
    EXPECT_EQ("c0.example.com", he.aliases_[0]);
    EXPECT_EQ("c19.example.com", he.aliases_[19]);
    ares_free_hostent(host);
  }
  /* > 16 CNAMEs forming a cycle exercises cycle detection on the hash-table
   * path */
  {
    DNSPacket pkt;
    pkt.set_qid(0x1234).set_response().set_aa().add_question(
      new DNSQuestion("c0.example.com", T_A));
    for (int i = 0; i < 19; i++) {
      pkt.add_answer(
        new DNSCnameRR("c" + std::to_string(i) + ".example.com", 100,
                       "c" + std::to_string(i + 1) + ".example.com"));
    }
    pkt.add_answer(new DNSCnameRR("c19.example.com", 100, "c0.example.com"));
    std::vector<byte> data = pkt.data();
    struct hostent   *host = nullptr;
    EXPECT_EQ(ARES_EBADRESP, ares_parse_a_reply(data.data(), (int)data.size(),
                                                &host, nullptr, nullptr));
    EXPECT_EQ(nullptr, host);
  }
}

}  // namespace test
}  // namespace ares
