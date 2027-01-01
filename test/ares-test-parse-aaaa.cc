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

TEST_F(LibraryTest, ParseAaaaReplyOK) {
  DNSPacket pkt;
  pkt.set_qid(0x1234).set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_AAAA))
    .add_answer(new DNSAaaaRR("example.com", 100,
                              {0x01, 0x01, 0x01, 0x01, 0x02, 0x02, 0x02, 0x02,
                               0x03, 0x03, 0x03, 0x03, 0x04, 0x04, 0x04, 0x04}))
    .add_answer(new DNSARR("example.com", 0x01020304, {2,3,4,5}));
  std::vector<byte> data = pkt.data();
  struct hostent *host = nullptr;
  struct ares_addr6ttl info[5];
  int count = 5;
  EXPECT_EQ(ARES_SUCCESS, ares_parse_aaaa_reply(data.data(), (int)data.size(),
                                                &host, info, &count));
  EXPECT_EQ(1, count);
  EXPECT_EQ(100, info[0].ttl);
  EXPECT_EQ(0x01, info[0].ip6addr._S6_un._S6_u8[0]);
  EXPECT_EQ(0x02, info[0].ip6addr._S6_un._S6_u8[4]);
  ASSERT_NE(nullptr, host);
  std::stringstream ss;
  ss << HostEnt(host);
  EXPECT_EQ("{'example.com' aliases=[] addrs=[0101:0101:0202:0202:0303:0303:0404:0404]}", ss.str());
  ares_free_hostent(host);

  // Repeat without providing places to put the results
  count = 0;
  EXPECT_EQ(ARES_SUCCESS, ares_parse_aaaa_reply(data.data(), (int)data.size(),
                                                nullptr, info, &count));
}

TEST_F(LibraryTest, ParseAaaaReplyAnyQuestion) {
  DNSPacket pkt;
  pkt.set_qid(0x1234).set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_ANY))
    .add_answer(new DNSARR("example.com", 100, {2,3,4,5}))
    .add_answer(new DNSAaaaRR("example.com", 100,
                              {0x01, 0x01, 0x01, 0x01, 0x02, 0x02, 0x02, 0x02,
                               0x03, 0x03, 0x03, 0x03, 0x04, 0x04, 0x04, 0x04}));
  std::vector<byte> data = pkt.data();
  struct hostent *host = nullptr;
  struct ares_addr6ttl info[5];
  int count = 5;
  EXPECT_EQ(ARES_SUCCESS, ares_parse_aaaa_reply(data.data(), (int)data.size(),
                                                &host, info, &count));
  EXPECT_EQ(1, count);
  ASSERT_NE(nullptr, host);
  std::stringstream ss;
  ss << HostEnt(host);
  EXPECT_EQ("{'example.com' aliases=[] addrs=[0101:0101:0202:0202:0303:0303:0404:0404]}", ss.str());
  ares_free_hostent(host);
}

TEST_F(LibraryTest, ParseAaaaReplyCname) {
  DNSPacket pkt;
  pkt.set_qid(0x1234).set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_AAAA))
    .add_answer(new DNSCnameRR("example.com", 50, "c.example.com"))
    .add_answer(new DNSAaaaRR("c.example.com", 100,
                              {0x01, 0x01, 0x01, 0x01, 0x02, 0x02, 0x02, 0x02,
                               0x03, 0x03, 0x03, 0x03, 0x04, 0x04, 0x04, 0x04}));
  std::vector<byte> data = pkt.data();
  struct hostent *host = nullptr;
  struct ares_addr6ttl info[5];
  int count = 5;
  EXPECT_EQ(ARES_SUCCESS, ares_parse_aaaa_reply(data.data(), (int)data.size(),
                                                &host, info, &count));
  EXPECT_EQ(1, count);
  // CNAME TTL overrides AAAA TTL.
  EXPECT_EQ(50, info[0].ttl);
  EXPECT_EQ(0x01, info[0].ip6addr._S6_un._S6_u8[0]);
  EXPECT_EQ(0x02, info[0].ip6addr._S6_un._S6_u8[4]);
  ASSERT_NE(nullptr, host);
  std::stringstream ss;
  ss << HostEnt(host);
  EXPECT_EQ("{'c.example.com' aliases=[example.com] addrs=[0101:0101:0202:0202:0303:0303:0404:0404]}", ss.str());
  ares_free_hostent(host);

  // Repeat without providing a hostent
  count = 5;
  EXPECT_EQ(ARES_SUCCESS, ares_parse_aaaa_reply(data.data(), (int)data.size(),
                                                nullptr, info, &count));
  EXPECT_EQ(1, count);
  EXPECT_EQ(50, info[0].ttl);
  EXPECT_EQ(0x01, info[0].ip6addr._S6_un._S6_u8[0]);
  EXPECT_EQ(0x02, info[0].ip6addr._S6_un._S6_u8[4]);
}

TEST_F(LibraryTest, ParseAaaaReplyNoData) {
  DNSPacket pkt;
  pkt.set_qid(0x1234).set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_AAAA));
  std::vector<byte> data = pkt.data();
  struct hostent *host = nullptr;
  struct ares_addr6ttl info[2];
  int count = 2;
  EXPECT_EQ(ARES_ENODATA, ares_parse_aaaa_reply(data.data(), (int)data.size(),
                                                &host, info, &count));
  EXPECT_EQ(0, count);
  EXPECT_EQ(nullptr, host);

  // Again but with a CNAME.
  pkt.add_answer(new DNSCnameRR("example.com", 200, "c.example.com"));
  EXPECT_EQ(ARES_ENODATA, ares_parse_aaaa_reply(data.data(), (int)data.size(),
                                                &host, info, &count));
  EXPECT_EQ(0, count);
  EXPECT_EQ(nullptr, host);
}

TEST_F(LibraryTest, ParseAaaaReplyErrors) {
  DNSPacket pkt;
  pkt.set_qid(0x1234).set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_AAAA))
    .add_answer(new DNSAaaaRR("example.com", 100,
                              {0x01, 0x01, 0x01, 0x01, 0x02, 0x02, 0x02, 0x02,
                               0x03, 0x03, 0x03, 0x03, 0x04, 0x04, 0x04, 0x04}));
  std::vector<byte> data;

  struct hostent *host = nullptr;
  struct ares_addr6ttl info[2];
  int count = 2;

  // No question.
  pkt.questions_.clear();
  data = pkt.data();
  EXPECT_EQ(ARES_EBADRESP, ares_parse_aaaa_reply(data.data(), (int)data.size(),
                                                 &host, info, &count));
  EXPECT_EQ(nullptr, host);
  pkt.add_question(new DNSQuestion("example.com", T_AAAA));

  // Question != answer, this is ok as of Issue #683
  pkt.questions_.clear();
  pkt.add_question(new DNSQuestion("Axample.com", T_AAAA));
  data = pkt.data();
  EXPECT_EQ(ARES_SUCCESS, ares_parse_aaaa_reply(data.data(), (int)data.size(),
                                                &host, info, &count));
  ASSERT_NE(nullptr, host);
  std::stringstream ss;
  ss << HostEnt(host);
  EXPECT_EQ("{'axample.com' aliases=[] addrs=[0101:0101:0202:0202:0303:0303:0404:0404]}", ss.str());
  ares_free_hostent(host);

  host = nullptr;
  pkt.questions_.clear();
  pkt.add_question(new DNSQuestion("example.com", T_AAAA));

  // Two questions.
  pkt.add_question(new DNSQuestion("example.com", T_AAAA));
  data = pkt.data();
  EXPECT_EQ(ARES_EBADRESP, ares_parse_aaaa_reply(data.data(), (int)data.size(),
                                                 &host, info, &count));
  EXPECT_EQ(nullptr, host);
  pkt.questions_.clear();
  pkt.add_question(new DNSQuestion("example.com", T_AAAA));

  // Wrong sort of answer.
  pkt.answers_.clear();
  pkt.add_answer(new DNSMxRR("example.com", 100, 100, "mx1.example.com"));
  data = pkt.data();
  EXPECT_EQ(ARES_ENODATA, ares_parse_aaaa_reply(data.data(), (int)data.size(),
                                                &host, info, &count));
  EXPECT_EQ(nullptr, host);
  pkt.answers_.clear();
  pkt.add_answer(new DNSAaaaRR("example.com", 100,
                              {0x01, 0x01, 0x01, 0x01, 0x02, 0x02, 0x02, 0x02,
                               0x03, 0x03, 0x03, 0x03, 0x04, 0x04, 0x04, 0x04}));

  // No answer.
  pkt.answers_.clear();
  data = pkt.data();
  EXPECT_EQ(ARES_ENODATA, ares_parse_aaaa_reply(data.data(), (int)data.size(),
                                                &host, info, &count));
  EXPECT_EQ(nullptr, host);
  pkt.add_answer(new DNSAaaaRR("example.com", 100,
                              {0x01, 0x01, 0x01, 0x01, 0x02, 0x02, 0x02, 0x02,
                               0x03, 0x03, 0x03, 0x03, 0x04, 0x04, 0x04, 0x04}));

  // Truncated packets.
  data = pkt.data();
  for (size_t len = 1; len < data.size(); len++) {
    EXPECT_EQ(ARES_EBADRESP, ares_parse_aaaa_reply(data.data(), (int)len,
                                                   &host, info, &count));
    EXPECT_EQ(nullptr, host);
    EXPECT_EQ(ARES_EBADRESP, ares_parse_aaaa_reply(data.data(), (int)len,
                                                   nullptr, info, &count));
  }

  // A malformed reply must clear a stale host pointer on failure.
  host = reinterpret_cast<struct hostent *>(0x1);
  EXPECT_EQ(ARES_EBADRESP,
            ares_parse_aaaa_reply(data.data(), 1, &host, info, &count));
  EXPECT_EQ(nullptr, host);

  // Negative length
  EXPECT_EQ(ARES_EBADRESP, ares_parse_aaaa_reply(data.data(), -1,
                                                 &host, info, &count));
}

TEST_F(LibraryTest, ParseAaaaReplyNegativeLengthClearsCount) {
  const unsigned char bad[4] = {0xff, 0xff, 0xff, 0xff};
  struct hostent *host = nullptr;
  struct ares_addr6ttl info[2];
  int count = 2;
  EXPECT_EQ(ARES_EBADRESP, ares_parse_aaaa_reply(bad, -1, &host, info, &count));
  EXPECT_EQ(0, count);
}

TEST_F(LibraryTest, ParseAaaaReplyNegativeTtlCount) {
  // Issue #1300: a negative *naddrttls used to wrap to SIZE_MAX, so every
  // record in the reply was written into the caller's array regardless of
  // its size.  Up to 1.20.1 a negative count stored nothing; keep it that
  // way.  The reply carries more AAAA records than info[] can hold so the
  // pre-fix code overruns the array (caught under ASan).
  DNSPacket pkt;
  pkt.set_qid(0x1234).set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_AAAA))
    .add_answer(new DNSAaaaRR("example.com", 100,
                              {0x01, 0x01, 0x01, 0x01, 0x02, 0x02, 0x02, 0x02,
                               0x03, 0x03, 0x03, 0x03, 0x04, 0x04, 0x04, 0x04}))
    .add_answer(new DNSAaaaRR("example.com", 100,
                              {0x01, 0x01, 0x01, 0x01, 0x02, 0x02, 0x02, 0x02,
                               0x03, 0x03, 0x03, 0x03, 0x04, 0x04, 0x04, 0x05}))
    .add_answer(new DNSAaaaRR("example.com", 100,
                              {0x01, 0x01, 0x01, 0x01, 0x02, 0x02, 0x02, 0x02,
                               0x03, 0x03, 0x03, 0x03, 0x04, 0x04, 0x04, 0x06}));
  std::vector<byte> data = pkt.data();

  struct hostent *host = nullptr;
  struct ares_addr6ttl info[2];
  int count = -1;
  EXPECT_EQ(ARES_SUCCESS, ares_parse_aaaa_reply(data.data(), (int)data.size(),
                                                &host, info, &count));
  EXPECT_EQ(0, count);
  ASSERT_NE(nullptr, host);
  ares_free_hostent(host);
}

TEST_F(LibraryTest, ParseAaaaReplyAllocFail) {
  DNSPacket pkt;
  pkt.set_qid(0x1234).set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_AAAA))
    .add_answer(new DNSCnameRR("example.com", 300, "c.example.com"))
    .add_answer(new DNSAaaaRR("c.example.com", 100,
                              {0x01, 0x01, 0x01, 0x01, 0x02, 0x02, 0x02, 0x02,
                               0x03, 0x03, 0x03, 0x03, 0x04, 0x04, 0x04, 0x04}));
  std::vector<byte> data = pkt.data();
  struct hostent *host = nullptr;
  struct ares_addr6ttl info[2];
  int count = 2;

  for (int ii = 1; ii <= 8; ii++) {
    ClearFails();
    SetAllocFail(ii);
    EXPECT_EQ(ARES_ENOMEM, ares_parse_aaaa_reply(data.data(), (int)data.size(),
                                                 &host, info, &count)) << ii;
    EXPECT_EQ(nullptr, host);
  }
}

// Six addresses and five aliases make both hostent lists grow, and only three
// of the addresses fit into the caller's array.
TEST_F(LibraryTest, ParseAaaaReplyMany) {
  DNSPacket pkt;
  pkt.set_qid(0x1234).set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_AAAA))
    .add_answer(new DNSCnameRR("example.com", 300, "c1.example.com"))
    .add_answer(new DNSCnameRR("c1.example.com", 300, "c2.example.com"))
    .add_answer(new DNSCnameRR("c2.example.com", 300, "c3.example.com"))
    .add_answer(new DNSCnameRR("c3.example.com", 300, "c4.example.com"))
    .add_answer(new DNSCnameRR("c4.example.com", 200, "c5.example.com"));
  for (byte ii = 1; ii <= 6; ii++) {
    pkt.add_answer(new DNSAaaaRR("c5.example.com", ii == 2 ? 500 : 100,
                                 {0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
                                  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, ii}));
  }
  std::vector<byte> data = pkt.data();
  struct hostent *host = nullptr;
  struct ares_addr6ttl info[4];
  int count = 3;

  memset(info, 0xff, sizeof(info));
  EXPECT_EQ(ARES_SUCCESS, ares_parse_aaaa_reply(data.data(), (int)data.size(),
                                                &host, info, &count));
  ASSERT_NE(nullptr, host);
  std::stringstream ss;
  ss << HostEnt(host);
  EXPECT_EQ("{'c5.example.com' aliases=[example.com, c1.example.com, "
            "c2.example.com, c3.example.com, c4.example.com] "
            "addrs=[2001:0db8:0000:0000:0000:0000:0000:0001, "
            "2001:0db8:0000:0000:0000:0000:0000:0002, "
            "2001:0db8:0000:0000:0000:0000:0000:0003, "
            "2001:0db8:0000:0000:0000:0000:0000:0004, "
            "2001:0db8:0000:0000:0000:0000:0000:0005, "
            "2001:0db8:0000:0000:0000:0000:0000:0006]}",
            ss.str());
  ASSERT_EQ(3, count);
  EXPECT_EQ("2001:0db8:0000:0000:0000:0000:0000:0001",
            AddressToString(&info[0].ip6addr, 16));
  EXPECT_EQ(100, info[0].ttl);
  EXPECT_EQ("2001:0db8:0000:0000:0000:0000:0000:0002",
            AddressToString(&info[1].ip6addr, 16));
  EXPECT_EQ(200, info[1].ttl);  // Limited by the CNAME
  EXPECT_EQ("2001:0db8:0000:0000:0000:0000:0000:0003",
            AddressToString(&info[2].ip6addr, 16));
  EXPECT_EQ(100, info[2].ttl);
  // Past the requested count
  EXPECT_EQ(-1, info[3].ttl);
  EXPECT_EQ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            AddressToString(&info[3].ip6addr, 16));
  ares_free_hostent(host);
}

TEST_F(LibraryTest, ParseAaaaReplyAllocFailMany) {
  DNSPacket pkt;
  pkt.set_qid(0x1234).set_response().set_aa()
    .add_question(new DNSQuestion("example.com", T_AAAA))
    .add_answer(new DNSCnameRR("example.com", 300, "c.example.com"));
  for (byte ii = 1; ii <= 5; ii++) {
    pkt.add_answer(new DNSAaaaRR("c.example.com", 100,
                                 {0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
                                  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, ii}));
  }
  std::vector<byte> data = pkt.data();
  bool succeeded = false;

  for (int ii = 1; ii <= 64; ii++) {
    struct hostent *host = nullptr;
    struct ares_addr6ttl info[5];
    int count = 5;

    ClearFails();
    SetAllocFail(ii);
    int rc = ares_parse_aaaa_reply(data.data(), (int)data.size(), &host, info,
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
              "addrs=[2001:0db8:0000:0000:0000:0000:0000:0001, "
              "2001:0db8:0000:0000:0000:0000:0000:0002, "
              "2001:0db8:0000:0000:0000:0000:0000:0003, "
              "2001:0db8:0000:0000:0000:0000:0000:0004, "
              "2001:0db8:0000:0000:0000:0000:0000:0005]}",
              ss.str()) << ii;
    EXPECT_EQ(5, count) << ii;
    ares_free_hostent(host);
    succeeded = true;
  }
  EXPECT_TRUE(succeeded);
}

TEST_F(LibraryTest, ParseAaaaReplyInvalidQname)
{
  DNSPacket pkt;
  pkt.set_qid(0x1234)
    .set_response()
    .set_aa()
    .add_question(new DNSQuestion("bad qname", T_AAAA))
    .add_answer(
      new DNSAaaaRR("bad qname", 100,
                    { 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00,
                      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 }));
  std::vector<byte> data = pkt.data();
  struct hostent   *host = nullptr;
  EXPECT_EQ(ARES_EBADRESP, ares_parse_aaaa_reply(data.data(), (int)data.size(),
                                                 &host, nullptr, nullptr));
  EXPECT_EQ(nullptr, host);
}

TEST_F(LibraryTest, ParseAaaaReplyCnameOutOfOrderAndCycle)
{
  /* Out-of-order valid chain */
  {
    DNSPacket pkt;
    pkt.set_qid(0x1234)
      .set_response()
      .set_aa()
      .add_question(new DNSQuestion("a.example.com", T_AAAA))
      .add_answer(new DNSCnameRR("b.example.com", 50, "c.example.com"))
      .add_answer(new DNSCnameRR("a.example.com", 100, "b.example.com"))
      .add_answer(
        new DNSAaaaRR("c.example.com", 200,
                      { 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 }));
    std::vector<byte>    data = pkt.data();
    struct hostent      *host = nullptr;
    struct ares_addr6ttl info[2];
    int                  count = 2;
    EXPECT_EQ(ARES_SUCCESS, ares_parse_aaaa_reply(data.data(), (int)data.size(),
                                                  &host, info, &count));
    ASSERT_NE(nullptr, host);
    EXPECT_EQ(1, count);
    EXPECT_EQ(50, info[0].ttl);
    std::stringstream ss;
    ss << HostEnt(host);
    EXPECT_EQ("{'c.example.com' aliases=[a.example.com, b.example.com] "
              "addrs=[2001:0db8:0000:0000:0000:0000:0000:0001]}",
              ss.str());
    ares_free_hostent(host);
  }
  /* CNAME cycle */
  {
    DNSPacket pkt;
    pkt.set_qid(0x1234)
      .set_response()
      .set_aa()
      .add_question(new DNSQuestion("a.example.com", T_AAAA))
      .add_answer(new DNSCnameRR("a.example.com", 100, "b.example.com"))
      .add_answer(new DNSCnameRR("b.example.com", 100, "a.example.com"));
    std::vector<byte> data = pkt.data();
    struct hostent   *host = nullptr;
    EXPECT_EQ(ARES_EBADRESP,
              ares_parse_aaaa_reply(data.data(), (int)data.size(), &host,
                                    nullptr, nullptr));
    EXPECT_EQ(nullptr, host);
  }
}

}  // namespace test
}  // namespace ares
