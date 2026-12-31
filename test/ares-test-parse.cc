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

TEST_F(LibraryTest, ParseRootName) {
  DNSPacket pkt;
  pkt.set_qid(0x1234).set_response().set_aa()
    .add_question(new DNSQuestion(".", T_A))
    .add_answer(new DNSARR(".", 100, {0x02, 0x03, 0x04, 0x05}));
  std::vector<byte> data = pkt.data();

  struct hostent *host = nullptr;
  struct ares_addrttl info[2];
  int count = 2;
  EXPECT_EQ(ARES_SUCCESS, ares_parse_a_reply(data.data(), (int)data.size(),
                                             &host, info, &count));
  EXPECT_EQ(1, count);
  std::stringstream ss;
  ss << HostEnt(host);
  EXPECT_EQ("{'' aliases=[] addrs=[2.3.4.5]}", ss.str());
  ares_free_hostent(host);
}

TEST_F(LibraryTest, ParseIndirectRootName) {
  std::vector<byte> data = {
    0x12, 0x34,  // qid
    0x84, // response + query + AA + not-TC + not-RD
    0x00, // not-RA + not-Z + not-AD + not-CD + rc=NoError
    0x00, 0x01,  // num questions
    0x00, 0x01,  // num answer RRs
    0x00, 0x00,  // num authority RRs
    0x00, 0x00,  // num additional RRs
    // Question
    0xC0, 0x04,  // weird: pointer to a random zero earlier in the message
    0x00, 0x01,  // type A
    0x00, 0x01,  // class IN
    // Answer 1
    0xC0, 0x04,
    0x00, 0x01,  // RR type
    0x00, 0x01,  // class IN
    0x01, 0x02, 0x03, 0x04, // TTL
    0x00, 0x04,  // rdata length
    0x02, 0x03, 0x04, 0x05,
  };

  struct hostent *host = nullptr;
  struct ares_addrttl info[2];
  int count = 2;
  EXPECT_EQ(ARES_SUCCESS, ares_parse_a_reply(data.data(), (int)data.size(),
                                             &host, info, &count));
  EXPECT_EQ(1, count);
  std::stringstream ss;
  ss << HostEnt(host);
  EXPECT_EQ("{'' aliases=[] addrs=[2.3.4.5]}", ss.str());
  ares_free_hostent(host);
}


#if 0 /* We are validating hostnames now, its not clear how this would ever be valid */
TEST_F(LibraryTest, ParseEscapedName) {
  std::vector<byte> data = {
    0x12, 0x34,  // qid
    0x84, // response + query + AA + not-TC + not-RD
    0x00, // not-RA + not-Z + not-AD + not-CD + rc=NoError
    0x00, 0x01,  // num questions
    0x00, 0x01,  // num answer RRs
    0x00, 0x00,  // num authority RRs
    0x00, 0x00,  // num additional RRs
    // Question
    0x05, 'a', '\\', 'b', '.', 'c',
    0x03, 'c', 'o', 'm',
    0x00,
    0x00, 0x01,  // type A
    0x00, 0x01,  // class IN
    // Answer 1
    0x05, 'a', '\\', 'b', '.', 'c',
    0x03, 'c', 'o', 'm',
    0x00,
    0x00, 0x01,  // RR type
    0x00, 0x01,  // class IN
    0x01, 0x02, 0x03, 0x04, // TTL
    0x00, 0x04,  // rdata length
    0x02, 0x03, 0x04, 0x05,
  };
  struct hostent *host = nullptr;
  struct ares_addrttl info[2];
  int count = 2;
  EXPECT_EQ(ARES_SUCCESS, ares_parse_a_reply(data.data(), data.size(),
                                             &host, info, &count));
  EXPECT_EQ(1, count);
  HostEnt hent(host);
  std::stringstream ss;
  ss << hent;
  // The printable name is expanded with escapes.
  EXPECT_EQ(11, hent.name_.size());
  EXPECT_EQ('a', hent.name_[0]);
  EXPECT_EQ('\\', hent.name_[1]);
  EXPECT_EQ('\\', hent.name_[2]);
  EXPECT_EQ('b', hent.name_[3]);
  EXPECT_EQ('\\', hent.name_[4]);
  EXPECT_EQ('.', hent.name_[5]);
  EXPECT_EQ('c', hent.name_[6]);
  ares_free_hostent(host);
}
#endif

TEST_F(LibraryTest, ParsePartialCompressedName) {
  std::vector<byte> data = {
    0x12, 0x34,  // qid
    0x84, // response + query + AA + not-TC + not-RD
    0x00, // not-RA + not-Z + not-AD + not-CD + rc=NoError
    0x00, 0x01,  // num questions
    0x00, 0x01,  // num answer RRs
    0x00, 0x00,  // num authority RRs
    0x00, 0x00,  // num additional RRs
    // Question
    0x03, 'w', 'w', 'w',
    0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
    0x03, 'c', 'o', 'm',
    0x00,
    0x00, 0x01,  // type A
    0x00, 0x01,  // class IN
    // Answer 1
    0x03, 'w', 'w', 'w',
    0xc0, 0x10,  // offset 16
    0x00, 0x01,  // RR type
    0x00, 0x01,  // class IN
    0x01, 0x02, 0x03, 0x04, // TTL
    0x00, 0x04,  // rdata length
    0x02, 0x03, 0x04, 0x05,
  };
  struct hostent *host = nullptr;
  struct ares_addrttl info[2];
  int count = 2;
  EXPECT_EQ(ARES_SUCCESS, ares_parse_a_reply(data.data(), (int)data.size(),
                                             &host, info, &count));
  ASSERT_NE(nullptr, host);
  std::stringstream ss;
  ss << HostEnt(host);
  EXPECT_EQ("{'www.example.com' aliases=[] addrs=[2.3.4.5]}", ss.str());
  ares_free_hostent(host);
}

TEST_F(LibraryTest, ParseFullyCompressedName) {
  std::vector<byte> data = {
    0x12, 0x34,  // qid
    0x84, // response + query + AA + not-TC + not-RD
    0x00, // not-RA + not-Z + not-AD + not-CD + rc=NoError
    0x00, 0x01,  // num questions
    0x00, 0x01,  // num answer RRs
    0x00, 0x00,  // num authority RRs
    0x00, 0x00,  // num additional RRs
    // Question
    0x03, 'w', 'w', 'w',
    0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
    0x03, 'c', 'o', 'm',
    0x00,
    0x00, 0x01,  // type A
    0x00, 0x01,  // class IN
    // Answer 1
    0xc0, 0x0c,  // offset 12
    0x00, 0x01,  // RR type
    0x00, 0x01,  // class IN
    0x01, 0x02, 0x03, 0x04, // TTL
    0x00, 0x04,  // rdata length
    0x02, 0x03, 0x04, 0x05,
  };
  struct hostent *host = nullptr;
  struct ares_addrttl info[2];
  int count = 2;
  EXPECT_EQ(ARES_SUCCESS, ares_parse_a_reply(data.data(), (int)data.size(),
                                             &host, info, &count));
  ASSERT_NE(nullptr, host);
  std::stringstream ss;
  ss << HostEnt(host);
  EXPECT_EQ("{'www.example.com' aliases=[] addrs=[2.3.4.5]}", ss.str());
  ares_free_hostent(host);
}

TEST_F(LibraryTest, ParseMalformedRRCount) {
  ares_dns_record_t *dnsrec = NULL;
  const unsigned char data[] = {
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x01, 'a',  0x00, 0x00,
    0x01, 0x00, 0x01,
  };

  EXPECT_EQ(ARES_EBADRESP, ares_dns_parse(data, sizeof(data), 0, &dnsrec));
  EXPECT_EQ(nullptr, dnsrec);
}

TEST_F(LibraryTest, ParseRejectsOverlongName) {
  // RFC 1035 3.1 limits a name to 255 octets.  A longer name (here built from
  // six 63-octet labels) must be rejected instead of expanded.
  std::vector<byte> data = {
    0x12, 0x34, 0x81, 0x80,
    0x00, 0x01,  // num questions
    0x00, 0x01,  // num answer RRs
    0x00, 0x00,  // num authority RRs
    0x00, 0x00,  // num additional RRs
    // Question
    0x01, 'a', 0x00,
    0x00, 0x01,  // type A
    0x00, 0x01,  // class IN
  };
  // Answer name: 6 x 63 label octets + 5 separators = 383 presentation octets
  // (> 255), then root terminator
  for (int i = 0; i < 6; i++) {
    data.push_back(63);
    for (int j = 0; j < 63; j++) {
      data.push_back('a');
    }
  }
  data.push_back(0x00);
  std::vector<byte> tail = {
    0x00, 0x01,              // type A
    0x00, 0x01,              // class IN
    0x00, 0x00, 0x00, 0x00,  // TTL
    0x00, 0x04,              // rdata length
    0x01, 0x02, 0x03, 0x04,
  };
  data.insert(data.end(), tail.begin(), tail.end());

  ares_dns_record_t *dnsrec = NULL;
  EXPECT_EQ(ARES_EBADNAME, ares_dns_parse(data.data(), data.size(), 0, &dnsrec));
  EXPECT_EQ(nullptr, dnsrec);
}

TEST_F(LibraryTest, ParseRejectsOverlongNameViaPointers) {
  // The answer name is one 63-octet label followed by a compression pointer back
  // to the question name (four 63-octet labels).  Expanded that is 5 x 63 label
  // octets + 4 separators = 319 presentation octets (> 255), so the length has
  // to accumulate across the pointer jump for this to be rejected.
  std::vector<byte> data = {
    0x12, 0x34, 0x81, 0x80,
    0x00, 0x01,  // num questions
    0x00, 0x01,  // num answer RRs
    0x00, 0x00,  // num authority RRs
    0x00, 0x00,  // num additional RRs
  };
  // Question name: 4 x 63 label octets + 3 separators = 255 presentation octets,
  // exactly the limit, so the question itself is accepted.
  for (int i = 0; i < 4; i++) {
    data.push_back(63);
    for (int j = 0; j < 63; j++) {
      data.push_back('a');
    }
  }
  data.push_back(0x00);
  std::vector<byte> qtail = {0x00, 0x01, 0x00, 0x01};  // type A, class IN
  data.insert(data.end(), qtail.begin(), qtail.end());
  // Answer name: one 63-octet label, then a pointer to the question name.
  data.push_back(63);
  for (int j = 0; j < 63; j++) {
    data.push_back('a');
  }
  data.push_back(0xc0);
  data.push_back(0x0c);  // -> offset 12, start of question name
  std::vector<byte> tail = {
    0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 1, 2, 3, 4,
  };
  data.insert(data.end(), tail.begin(), tail.end());
  ares_dns_record_t *dnsrec = NULL;
  EXPECT_EQ(ARES_EBADNAME, ares_dns_parse(data.data(), data.size(), 0, &dnsrec));
  EXPECT_EQ(nullptr, dnsrec);
}

TEST_F(LibraryTest, ParseRejectsPointerChain) {
  // A name built purely from compression pointers adds no label octets, so the
  // length cap alone can never stop it.  A long backward chain of pointers is
  // hidden in the opaque rdata of a raw RR, and a second RR's name points at the
  // top of the chain; walking it must trip the indirection cap and return
  // EBADNAME rather than following every jump.
  std::vector<byte> data = {
    0x12, 0x34, 0x81, 0x80,
    0x00, 0x01,  // num questions
    0x00, 0x02,  // num answer RRs
    0x00, 0x00,  // num authority RRs
    0x00, 0x00,  // num additional RRs
    // Question
    0x01, 'a', 0x00,
    0x00, 0x01,  // type A
    0x00, 0x01,  // class IN
    // RR1: raw RR (unknown type) whose rdata carries the pointer chain
    0x00,        // name = root
    0xff, 0xfe,  // type (unknown -> stored raw, rdata not name-parsed)
    0x00, 0x01,  // class IN
    0x00, 0x00, 0x00, 0x00,  // TTL
  };
  // The chain lives in RR1's rdata, which begins two octets past here (after the
  // rdlength we are about to write), so compute absolute offsets from there.
  const size_t rdata_off = data.size() + 2;
  std::vector<byte> chain;
  chain.push_back(0x00);          // deepest target: root terminator
  size_t prev = rdata_off;        // absolute offset of the root
  size_t top  = prev;
  const int N = 200;              // well past the 128 indirection cap
  for (int i = 0; i < N; i++) {
    size_t here = rdata_off + chain.size();
    chain.push_back(0xc0 | ((prev >> 8) & 0x3f));
    chain.push_back(prev & 0xff);
    top  = here;
    prev = here;
  }
  data.push_back((chain.size() >> 8) & 0xff);  // rdlength
  data.push_back(chain.size() & 0xff);
  data.insert(data.end(), chain.begin(), chain.end());
  // RR2: name = pointer to the top of the chain.
  data.push_back(0xc0 | ((top >> 8) & 0x3f));
  data.push_back(top & 0xff);
  std::vector<byte> tail = {
    0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 1, 2, 3, 4,
  };
  data.insert(data.end(), tail.begin(), tail.end());

  ares_dns_record_t *dnsrec = NULL;
  EXPECT_EQ(ARES_EBADNAME, ares_dns_parse(data.data(), data.size(), 0, &dnsrec));
  EXPECT_EQ(nullptr, dnsrec);
}

TEST_F(LibraryTest, ParseAcceptsMaxLengthName) {
  // Exactly 255 presentation octets: 4 x 63 = 252 + 3 separators = 255, which
  // must still be accepted (the bound is "> 255", not ">= 255").
  std::vector<byte> data = {
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x01, 'a',  0x00, 0x00, 0x01, 0x00, 0x01,
  };
  for (int i = 0; i < 4; i++) {
    data.push_back(63);
    for (int j = 0; j < 63; j++) {
      data.push_back('a');
    }
  }
  data.push_back(0x00);
  std::vector<byte> tail = {
    0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 1, 2, 3, 4,
  };
  data.insert(data.end(), tail.begin(), tail.end());
  ares_dns_record_t *dnsrec = NULL;
  EXPECT_EQ(ARES_SUCCESS, ares_dns_parse(data.data(), data.size(), 0, &dnsrec));
  EXPECT_NE(nullptr, dnsrec);
  ares_dns_record_destroy(dnsrec);
}

TEST_F(LibraryTest, ParseRejectsName256) {
  // One octet over: labels 63,63,63,62,1 = 252 + 4 separators = 256 -> reject.
  std::vector<byte> data = {
    0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
    0x00, 0x00, 0x01, 'a',  0x00, 0x00, 0x01, 0x00, 0x01,
  };
  const int lens[] = {63, 63, 63, 62, 1};
  for (int i = 0; i < 5; i++) {
    data.push_back(static_cast<byte>(lens[i]));
    for (int j = 0; j < lens[i]; j++) {
      data.push_back('a');
    }
  }
  data.push_back(0x00);
  std::vector<byte> tail = {
    0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 1, 2, 3, 4,
  };
  data.insert(data.end(), tail.begin(), tail.end());
  ares_dns_record_t *dnsrec = NULL;
  EXPECT_EQ(ARES_EBADNAME, ares_dns_parse(data.data(), data.size(), 0, &dnsrec));
  EXPECT_EQ(nullptr, dnsrec);
}

// A single OPT record in the additional section is valid (EDNS0).
TEST_F(LibraryTest, ParseSingleOpt) {
  DNSPacket pkt;
  pkt.set_qid(0x1234).set_response()
    .add_question(new DNSQuestion("example.com", T_A))
    .add_additional(new DNSOptRR(0, 0, 0, 1280, {}, {}, false));
  std::vector<byte> data = pkt.data();

  ares_dns_record_t *dnsrec = NULL;
  EXPECT_EQ(ARES_SUCCESS, ares_dns_parse(data.data(), data.size(), 0, &dnsrec));
  EXPECT_NE(nullptr, dnsrec);
  ares_dns_record_destroy(dnsrec);
}

// RFC 8914 section 3: a message may carry several Extended DNS Error options,
// and the receiver must accept them.  Each occurrence is kept, in order.
TEST_F(LibraryTest, ParseOptRepeatedOption)
{
  DNSOptRR *optrr = new DNSOptRR(0, 0, 0, 1232, {}, {}, false);
  /* INFO-CODE 3 Stale Answer, an empty name server identifier option, then
   * INFO-CODE 22 No Reachable Authority */
  optrr->opts_.push_back({
    ARES_OPT_PARAM_EXTENDED_DNS_ERROR,
    { 0x00, 0x03 }
  });
  optrr->opts_.push_back({ ARES_OPT_PARAM_NSID, {} });
  optrr->opts_.push_back({
    ARES_OPT_PARAM_EXTENDED_DNS_ERROR,
    { 0x00, 0x16 }
  });

  DNSPacket pkt;
  pkt.set_qid(0x1234)
    .set_response()
    .add_question(new DNSQuestion("example.com", T_A))
    .add_additional(optrr);
  std::vector<byte>  data = pkt.data();

  ares_dns_record_t *dnsrec = NULL;
  ASSERT_EQ(ARES_SUCCESS, ares_dns_parse(data.data(), data.size(), 0, &dnsrec));
  ASSERT_NE(nullptr, dnsrec);

  /* Writing the record back reproduces the message */
  unsigned char *buf    = NULL;
  size_t         buflen = 0;
  ASSERT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &buf, &buflen));
  EXPECT_EQ(data, std::vector<byte>(buf, buf + buflen));
  ares_free_string(buf);

  ares_dns_record_t *dup = ares_dns_record_duplicate(dnsrec);
  ASSERT_NE(nullptr, dup);

  for (ares_dns_record_t *rec : { dnsrec, dup }) {
    ares_dns_rr_t *rr = ares_dns_record_rr_get(rec, ARES_SECTION_ADDITIONAL, 0);
    ASSERT_NE(nullptr, rr);
    ASSERT_EQ((size_t)3, ares_dns_rr_get_opt_cnt(rr, ARES_RR_OPT_OPTIONS));

    const unsigned char *val     = NULL;
    size_t               val_len = 0;
    EXPECT_EQ(ARES_OPT_PARAM_EXTENDED_DNS_ERROR,
              ares_dns_rr_get_opt(rr, ARES_RR_OPT_OPTIONS, 0, &val, &val_len));
    ASSERT_EQ((size_t)2, val_len);
    EXPECT_EQ(3, val[1]);
    EXPECT_EQ(ARES_OPT_PARAM_NSID,
              ares_dns_rr_get_opt(rr, ARES_RR_OPT_OPTIONS, 1, &val, &val_len));
    EXPECT_EQ((size_t)0, val_len);
    EXPECT_EQ(ARES_OPT_PARAM_EXTENDED_DNS_ERROR,
              ares_dns_rr_get_opt(rr, ARES_RR_OPT_OPTIONS, 2, &val, &val_len));
    ASSERT_EQ((size_t)2, val_len);
    EXPECT_EQ(22, val[1]);

    /* Lookups by id see the first occurrence (RFC 7873 section 5.3) */
    EXPECT_TRUE(ares_dns_rr_get_opt_byid(rr, ARES_RR_OPT_OPTIONS,
                                         ARES_OPT_PARAM_EXTENDED_DNS_ERROR,
                                         &val, &val_len));
    ASSERT_EQ((size_t)2, val_len);
    EXPECT_EQ(3, val[1]);
  }

  /* Setting the option leaves it once, in the place of the first occurrence,
   * with the new value; the other option stays */
  ares_dns_rr_t *rr =
    ares_dns_record_rr_get(dnsrec, ARES_SECTION_ADDITIONAL, 0);
  const unsigned char ede_prohibited[] = { 0x00, 0x12 };
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_rr_set_opt(rr, ARES_RR_OPT_OPTIONS,
                                ARES_OPT_PARAM_EXTENDED_DNS_ERROR,
                                ede_prohibited, sizeof(ede_prohibited)));
  EXPECT_EQ((size_t)2, ares_dns_rr_get_opt_cnt(rr, ARES_RR_OPT_OPTIONS));
  const unsigned char *val     = NULL;
  size_t               val_len = 0;
  EXPECT_EQ(ARES_OPT_PARAM_EXTENDED_DNS_ERROR,
            ares_dns_rr_get_opt(rr, ARES_RR_OPT_OPTIONS, 0, &val, &val_len));
  ASSERT_EQ((size_t)2, val_len);
  EXPECT_EQ(18, val[1]);
  EXPECT_EQ(ARES_OPT_PARAM_NSID,
            ares_dns_rr_get_opt(rr, ARES_RR_OPT_OPTIONS, 1, &val, &val_len));

  /* Deleting the option removes every occurrence; the other option stays */
  rr = ares_dns_record_rr_get(dup, ARES_SECTION_ADDITIONAL, 0);
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_rr_del_opt_byid(rr, ARES_RR_OPT_OPTIONS,
                                     ARES_OPT_PARAM_EXTENDED_DNS_ERROR));
  EXPECT_EQ((size_t)1, ares_dns_rr_get_opt_cnt(rr, ARES_RR_OPT_OPTIONS));
  EXPECT_EQ(ARES_OPT_PARAM_NSID,
            ares_dns_rr_get_opt(rr, ARES_RR_OPT_OPTIONS, 0, &val, &val_len));
  EXPECT_EQ(ARES_ENOTFOUND,
            ares_dns_rr_del_opt_byid(rr, ARES_RR_OPT_OPTIONS,
                                     ARES_OPT_PARAM_EXTENDED_DNS_ERROR));

  ares_dns_record_destroy(dup);
  ares_dns_record_destroy(dnsrec);
}

TEST_F(LibraryTest, ParseOptInAnswerAsRaw)
{
  DNSPacket pkt;
  pkt.set_qid(0x1234)
    .set_response()
    .add_question(new DNSQuestion("example.com", T_A))
    .add_answer(new DNSOptRR(1, 0, 0, 1280, {}, {}, false));
  std::vector<byte>  data = pkt.data();

  ares_dns_record_t *dnsrec = NULL;
  ASSERT_EQ(ARES_SUCCESS, ares_dns_parse(data.data(), data.size(), 0, &dnsrec));
  ASSERT_NE(nullptr, dnsrec);
  EXPECT_EQ(ARES_RCODE_NOERROR, ares_dns_record_get_rcode(dnsrec));
  ASSERT_EQ((size_t)1, ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_ANSWER));

  const ares_dns_rr_t *rr =
    ares_dns_record_rr_get_const(dnsrec, ARES_SECTION_ANSWER, 0);
  ASSERT_NE(nullptr, rr);
  EXPECT_EQ(ARES_REC_TYPE_RAW_RR, ares_dns_rr_get_type(rr));
  EXPECT_EQ(41, ares_dns_rr_get_u16(rr, ARES_RR_RAW_RR_TYPE));

  unsigned char *buf    = NULL;
  size_t         buflen = 0;
  ASSERT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &buf, &buflen));
  ASSERT_NE(nullptr, buf);

  ares_dns_record_t *reparsed = NULL;
  ASSERT_EQ(ARES_SUCCESS, ares_dns_parse(buf, buflen, 0, &reparsed));
  ASSERT_NE(nullptr, reparsed);
  EXPECT_EQ(ARES_RCODE_NOERROR, ares_dns_record_get_rcode(reparsed));

  ares_dns_record_destroy(reparsed);
  ares_free_string(buf);
  ares_dns_record_destroy(dnsrec);
}

TEST_F(LibraryTest, ParseOptInAuthorityAsRaw)
{
  DNSPacket pkt;
  pkt.set_qid(0x1234)
    .set_response()
    .add_question(new DNSQuestion("example.com", T_A))
    .add_auth(new DNSOptRR(1, 0, 0, 1280, {}, {}, false));
  std::vector<byte>  data = pkt.data();

  ares_dns_record_t *dnsrec = NULL;
  ASSERT_EQ(ARES_SUCCESS, ares_dns_parse(data.data(), data.size(), 0, &dnsrec));
  ASSERT_NE(nullptr, dnsrec);
  EXPECT_EQ(ARES_RCODE_NOERROR, ares_dns_record_get_rcode(dnsrec));
  ASSERT_EQ((size_t)1, ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_AUTHORITY));

  const ares_dns_rr_t *rr =
    ares_dns_record_rr_get_const(dnsrec, ARES_SECTION_AUTHORITY, 0);
  ASSERT_NE(nullptr, rr);
  EXPECT_EQ(ARES_REC_TYPE_RAW_RR, ares_dns_rr_get_type(rr));
  EXPECT_EQ(41, ares_dns_rr_get_u16(rr, ARES_RR_RAW_RR_TYPE));

  unsigned char *buf    = NULL;
  size_t         buflen = 0;
  ASSERT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &buf, &buflen));
  ASSERT_NE(nullptr, buf);

  ares_dns_record_t *reparsed = NULL;
  ASSERT_EQ(ARES_SUCCESS, ares_dns_parse(buf, buflen, 0, &reparsed));
  ASSERT_NE(nullptr, reparsed);
  EXPECT_EQ(ARES_RCODE_NOERROR, ares_dns_record_get_rcode(reparsed));

  ares_dns_record_destroy(reparsed);
  ares_free_string(buf);
  ares_dns_record_destroy(dnsrec);
}

// RFC 1035 section 3.2.1: ANY is a query-only wildcard.  A type 255 resource
// record in a response is not a response RR type c-ares decodes, so it is
// preserved as a raw record and written back unchanged instead of making the
// whole response unparseable.
TEST_F(LibraryTest, ParseAnyRecordAsRaw)
{
  const std::vector<byte> data = {
    0x12, 0x34,                                // ID
    0x81, 0x80,                                // QR=1, RD=1, RA=1
    0x00, 0x01,                                // QDCOUNT=1
    0x00, 0x01,                                // ANCOUNT=1
    0x00, 0x00,                                // NSCOUNT=0
    0x00, 0x00,                                // ARCOUNT=0
    0x07, 'e',  'x',  'a',  'm',  'p',  'l',  'e',
    0x03, 'c',  'o',  'm',  0x00, 0x00, 0x01,  // QTYPE=A
    0x00, 0x01,                                // QCLASS=IN
    0xc0, 0x0c,              // Answer name pointer to example.com
    0x00, 0xff,              // TYPE=ANY (255)
    0x00, 0x01,              // CLASS=IN
    0x00, 0x00, 0x01, 0x2c,  // TTL=300
    0x00, 0x02,              // RDLENGTH=2
    0xde, 0xad               // RDATA
  };

  ares_dns_record_t *dnsrec = NULL;
  ASSERT_EQ(ARES_SUCCESS, ares_dns_parse(data.data(), data.size(), 0, &dnsrec));
  ASSERT_NE(nullptr, dnsrec);
  ASSERT_EQ((size_t)1, ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_ANSWER));

  const ares_dns_rr_t *rr =
    ares_dns_record_rr_get_const(dnsrec, ARES_SECTION_ANSWER, 0);
  ASSERT_NE(nullptr, rr);
  EXPECT_EQ(ARES_REC_TYPE_RAW_RR, ares_dns_rr_get_type(rr));
  EXPECT_EQ(255, ares_dns_rr_get_u16(rr, ARES_RR_RAW_RR_TYPE));

  unsigned char *buf    = NULL;
  size_t         buflen = 0;
  ASSERT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &buf, &buflen));
  ASSERT_NE(nullptr, buf);
  EXPECT_EQ(data, std::vector<byte>(buf, buf + buflen));

  ares_free_string(buf);
  ares_dns_record_destroy(dnsrec);
}

// RFC 6891 6.1.1: more than one OPT record in a message is a format error.
TEST_F(LibraryTest, ParseMultipleOptRejected) {
  DNSPacket pkt;
  pkt.set_qid(0x1234).set_response()
    .add_question(new DNSQuestion("example.com", T_A))
    .add_additional(new DNSOptRR(0, 0, 0, 1280, {}, {}, false))
    .add_additional(new DNSOptRR(0, 0, 0, 1280, {}, {}, false));
  std::vector<byte> data = pkt.data();

  ares_dns_record_t *dnsrec = NULL;
  EXPECT_EQ(ARES_EBADRESP, ares_dns_parse(data.data(), data.size(), 0, &dnsrec));
  EXPECT_EQ(nullptr, dnsrec);
}

// RFC 3597 section 4 recommends decompressing these older RR types on read,
// while still prohibiting compression in their outgoing RDATA.
TEST_F(LibraryTest, ParseCompressedLegacyRdataNames)
{
  const struct {
    ares_dns_rec_type_t type;
    ares_dns_rr_key_t   key;
    std::vector<byte>   prefix;
    std::vector<byte>   suffix;
  } cases[] = {
    { ARES_REC_TYPE_SRV,
     ARES_RR_SRV_TARGET,        { 0x00, 0x0a, 0x00, 0x14, 0x00, 0x1e },
     {}       },
    { ARES_REC_TYPE_SIG,
     ARES_RR_SIG_SIGNERS_NAME,  { 0x00, 0x01, 0x08, 0x02,  // type covered, algorithm, labels
        0x00, 0x00, 0x00, 0x3c,  // original TTL
        0x00, 0x00, 0x00, 0x02,  // expiration
        0x00, 0x00, 0x00, 0x01,  // inception
        0x00, 0x01 },
     { 0x01 } }, // key tag, signature
    { ARES_REC_TYPE_NAPTR,
     ARES_RR_NAPTR_REPLACEMENT, { 0x00, 0x64, 0x00, 0x0a,  // order, preference
        0x01, 'S', 0x00, 0x00 },
     {}       }  // flags, services, regexp
  };

  const std::vector<byte> name = { 0x07, 'e',  'x', 'a', 'm', 'p', 'l',
                                   'e',  0x03, 'c', 'o', 'm', 0x00 };

  for (const auto &tc : cases) {
    SCOPED_TRACE(tc.type);
    std::vector<byte> data = {
      0x12, 0x34, 0x84, 0x00,  // qid, response + AA
      0x00, 0x01, 0x00, 0x01,  // one question, one answer
      0x00, 0x00, 0x00, 0x00   // no authority/additional RRs
    };
    data.insert(data.end(), name.begin(), name.end());
    data.insert(
      data.end(),
      { 0x00, static_cast<byte>(tc.type), 0x00, 0x01,  // question type, IN
        0xc0, 0x0c,                                    // owner -> question name
        0x00, static_cast<byte>(tc.type), 0x00, 0x01,  // answer type, IN
        0x00, 0x00, 0x00, 0x3c,                        // TTL
        0x00, static_cast<byte>(tc.prefix.size() + 2 + tc.suffix.size()) });
    std::vector<byte> expected = data;
    expected.back() =
      static_cast<byte>(tc.prefix.size() + name.size() + tc.suffix.size());
    expected.insert(expected.end(), tc.prefix.begin(), tc.prefix.end());
    expected.insert(expected.end(), name.begin(), name.end());
    expected.insert(expected.end(), tc.suffix.begin(), tc.suffix.end());

    data.insert(data.end(), tc.prefix.begin(), tc.prefix.end());
    data.insert(data.end(), { 0xc0, 0x0c });  // RDATA name -> example.com
    data.insert(data.end(), tc.suffix.begin(), tc.suffix.end());

    ares_dns_record_t *dnsrec = nullptr;
    ares_status_t status = ares_dns_parse(data.data(), data.size(), 0, &dnsrec);
    EXPECT_EQ(ARES_SUCCESS, status);
    if (status != ARES_SUCCESS) {
      continue;
    }
    ASSERT_NE(nullptr, dnsrec);
    const ares_dns_rr_t *rr =
      ares_dns_record_rr_get_const(dnsrec, ARES_SECTION_ANSWER, 0);
    EXPECT_STREQ("example.com", ares_dns_rr_get_str(rr, tc.key));

    unsigned char *wire     = nullptr;
    size_t         wire_len = 0;
    EXPECT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &wire, &wire_len));
    if (wire != nullptr) {
      EXPECT_EQ(expected, std::vector<byte>(wire, wire + wire_len));
    }
    ares_free_string(wire);
    ares_dns_record_destroy(dnsrec);

    if (tc.type == ARES_REC_TYPE_SRV) {
      struct ares_srv_reply *srv = nullptr;
      EXPECT_EQ(ARES_SUCCESS,
                ares_parse_srv_reply(data.data(), (int)data.size(), &srv));
      EXPECT_NE(nullptr, srv);
      if (srv != nullptr) {
        EXPECT_STREQ("example.com", srv->host);
        EXPECT_EQ(10, srv->priority);
        EXPECT_EQ(20, srv->weight);
        EXPECT_EQ(30, srv->port);
      }
      ares_free_data(srv);
    }

    // Allowing compression must still reject a pointer to its own location.
    size_t name_offset    = data.size() - tc.suffix.size() - 2;
    data[name_offset + 1] = static_cast<byte>(name_offset);
    dnsrec                = nullptr;
    EXPECT_EQ(ARES_EBADNAME,
              ares_dns_parse(data.data(), data.size(), 0, &dnsrec));
    EXPECT_EQ(nullptr, dnsrec);
    ares_dns_record_destroy(dnsrec);
  }
}

// RFC 3597 does not extend receive-side compression to newer types like SVCB.
TEST_F(LibraryTest, ParseSvcbRejectsCompressedTarget) {
  const unsigned char data[] = {
    0x12, 0x34,              // qid
    0x84, 0x00,              // response + AA
    0x00, 0x01,              // qdcount
    0x00, 0x01,              // ancount
    0x00, 0x00,              // nscount
    0x00, 0x00,              // arcount
    // Question (name at offset 0x0c)
    0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
    0x03, 'c', 'o', 'm',
    0x00,
    0x00, 0x40,              // type SVCB (64)
    0x00, 0x01,              // class IN
    // Answer
    0xc0, 0x0c,              // name -> pointer to example.com
    0x00, 0x40,              // type SVCB
    0x00, 0x01,              // class IN
    0x00, 0x00, 0x00, 0x3c,  // TTL
    0x00, 0x04,              // rdlength
    0x00, 0x01,              // SvcPriority
    0xc0, 0x0c,              // TargetName -> compression pointer (illegal)
  };

  ares_dns_record_t *dnsrec = NULL;
  EXPECT_EQ(ARES_EBADNAME, ares_dns_parse(data, sizeof(data), 0, &dnsrec));
  EXPECT_EQ(nullptr, dnsrec);
}

// RFC 9460 section 2.2: SvcParamKeys must be emitted in strictly increasing
// numeric order.  c-ares parses tolerantly but keeps SVCB/HTTPS params sorted
// by key, so ares_dns_write() always serializes a compliant record regardless
// of the order the caller added them.
TEST_F(LibraryTest, SvcbParamsKeptSorted)
{
  ares_dns_record_t  *dnsrec = NULL;
  ares_dns_rr_t      *rr     = NULL;
  const unsigned char alpn[] = { 0x02, 0x68, 0x32 }; /* "h2" */
  unsigned short      port   = htons(443);

  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&dnsrec, 0, 0, ARES_OPCODE_QUERY,
                                   ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_record_rr_add(
                            &rr, dnsrec, ARES_SECTION_ANSWER, "example.com",
                            ARES_REC_TYPE_SVCB, ARES_CLASS_IN, 300));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_u16(rr, ARES_RR_SVCB_PRIORITY, 1));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_str(rr, ARES_RR_SVCB_TARGET, ""));

  // Add PORT (key 3) before ALPN (key 1): out of wire order on purpose.
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_rr_set_opt(rr, ARES_RR_SVCB_PARAMS, ARES_SVCB_PARAM_PORT,
                                (const unsigned char *)&port, sizeof(port)));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_rr_set_opt(rr, ARES_RR_SVCB_PARAMS, ARES_SVCB_PARAM_ALPN,
                                alpn, sizeof(alpn)));

  // Stored sorted by key: ALPN (1) now precedes PORT (3).
  ASSERT_EQ((size_t)2, ares_dns_rr_get_opt_cnt(rr, ARES_RR_SVCB_PARAMS));
  EXPECT_EQ(ARES_SVCB_PARAM_ALPN,
            ares_dns_rr_get_opt(rr, ARES_RR_SVCB_PARAMS, 0, NULL, NULL));
  EXPECT_EQ(ARES_SVCB_PARAM_PORT,
            ares_dns_rr_get_opt(rr, ARES_RR_SVCB_PARAMS, 1, NULL, NULL));

  ares_dns_record_destroy(dnsrec);
}

// Writing an answer with many names must compress them against the names
// written before and round-trip unchanged.  The compression target lookup is
// by a hash of each name's wire form, so this also exercises that a shared
// suffix still matches and an exact repeat is emitted as a single pointer.
TEST_F(LibraryTest, DnsWriteManyNamesCompressed)
{
  ares_dns_record_t *dnsrec   = NULL;
  unsigned char     *wire     = NULL;
  size_t             wire_len = 0;
  const size_t       cnt      = 256;
  size_t             i;

  size_t             uncompressed = 12; /* header */

  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&dnsrec, 0x1234, ARES_FLAG_QR,
                                   ARES_OPCODE_QUERY, ARES_RCODE_NOERROR));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(dnsrec, "zone.example", ARES_REC_TYPE_NS,
                                      ARES_CLASS_IN));

  // Each NS record owns a distinct name under a shared parent and points at a
  // distinct target under a second shared parent; both parents compress.
  for (i = 0; i < cnt; i++) {
    ares_dns_rr_t *rr   = NULL;
    std::string    name = "h" + std::to_string(i) + ".zone.example.";
    std::string    tgt  = "ns" + std::to_string(i) + ".infra.example.";
    EXPECT_EQ(ARES_SUCCESS, ares_dns_record_rr_add(
                              &rr, dnsrec, ARES_SECTION_ANSWER, name.c_str(),
                              ARES_REC_TYPE_NS, ARES_CLASS_IN, 300));
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_rr_set_str(rr, ARES_RR_NS_NSDNAME, tgt.c_str()));
    /* owner + fixed RR header (type,class,ttl,rdlength) + wire-form target */
    uncompressed += (name.size() + 1) + 10 + (tgt.size() + 1);
  }

  // One more record whose target repeats the very first target exactly: it
  // must be written as a pointer, not stored again.
  {
    ares_dns_rr_t *rr = NULL;
    EXPECT_EQ(ARES_SUCCESS,
              ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ANSWER,
                                     "dup.zone.example.", ARES_REC_TYPE_NS,
                                     ARES_CLASS_IN, 300));
    EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_str(rr, ARES_RR_NS_NSDNAME,
                                                "ns0.infra.example."));
  }

  EXPECT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &wire, &wire_len));

  // The shared ".zone.example" and ".infra.example" suffixes must have been
  // compressed, so the message is well under the size the same names would
  // take uncompressed.
  EXPECT_LT(wire_len, uncompressed);

  // Round-trips with every owner and target name intact.
  {
    ares_dns_record_t *parsed = NULL;
    ASSERT_EQ(ARES_SUCCESS, ares_dns_parse(wire, wire_len, 0, &parsed));
    ASSERT_EQ(cnt + 1, ares_dns_record_rr_cnt(parsed, ARES_SECTION_ANSWER));
    for (i = 0; i < cnt; i++) {
      const ares_dns_rr_t *rr =
        ares_dns_record_rr_get_const(parsed, ARES_SECTION_ANSWER, i);
      std::string name = "h" + std::to_string(i) + ".zone.example";
      std::string tgt  = "ns" + std::to_string(i) + ".infra.example";
      ASSERT_NE(nullptr, rr);
      EXPECT_EQ(name, std::string(ares_dns_rr_get_name(rr)));
      EXPECT_EQ(tgt, std::string(ares_dns_rr_get_str(rr, ARES_RR_NS_NSDNAME)));
    }
    EXPECT_EQ(std::string("ns0.infra.example"),
              std::string(ares_dns_rr_get_str(
                ares_dns_record_rr_get_const(parsed, ARES_SECTION_ANSWER, cnt),
                ARES_RR_NS_NSDNAME)));
    ares_dns_record_destroy(parsed);
  }

  ares_free_string(wire);
  ares_dns_record_destroy(dnsrec);
}

// Out-of-order SvcParamKeys received from the wire are accepted, not rejected
// (RFC 9460 section 4.3 lets recursive resolvers pass SvcParams through even
// when invalid), and are stored and written back sorted by key.
TEST_F(LibraryTest, HttpsParamsParsedUnsortedWrittenSorted)
{
  /* clang-format off */
  const unsigned char unsorted[] = {
    0x12, 0x34, 0x81, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    /* Question: example.com HTTPS IN */
    0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00,
    0x00, 0x41, 0x00, 0x01,
    /* Answer: example.com HTTPS IN, TTL 300, RDLENGTH 16 */
    0xC0, 0x0C, 0x00, 0x41, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x10,
    /* Priority 1, target "." */
    0x00, 0x01, 0x00,
    /* port (key 3) = 443, then alpn (key 1) = "h2": out of order */
    0x00, 0x03, 0x00, 0x02, 0x01, 0xBB,
    0x00, 0x01, 0x00, 0x03, 0x02, 'h', '2'
  };
  /* clang-format on */
  ares_dns_record_t   *dnsrec  = NULL;
  ares_dns_record_t   *dnsrec2 = NULL;
  const ares_dns_rr_t *rr;
  unsigned char       *wire     = NULL;
  size_t               wire_len = 0;

  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_parse(unsorted, sizeof(unsorted), 0, &dnsrec));
  ASSERT_NE(nullptr, dnsrec);
  rr = ares_dns_record_rr_get_const(dnsrec, ARES_SECTION_ANSWER, 0);
  ASSERT_NE(nullptr, rr);
  EXPECT_EQ((size_t)2, ares_dns_rr_get_opt_cnt(rr, ARES_RR_HTTPS_PARAMS));
  EXPECT_EQ(ARES_SVCB_PARAM_ALPN,
            ares_dns_rr_get_opt(rr, ARES_RR_HTTPS_PARAMS, 0, NULL, NULL));
  EXPECT_EQ(ARES_SVCB_PARAM_PORT,
            ares_dns_rr_get_opt(rr, ARES_RR_HTTPS_PARAMS, 1, NULL, NULL));

  /* Write it out and parse it back: still sorted */
  EXPECT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &wire, &wire_len));
  EXPECT_EQ(ARES_SUCCESS, ares_dns_parse(wire, wire_len, 0, &dnsrec2));
  ares_free_string(wire);
  ares_dns_record_destroy(dnsrec);
  ASSERT_NE(nullptr, dnsrec2);
  rr = ares_dns_record_rr_get_const(dnsrec2, ARES_SECTION_ANSWER, 0);
  ASSERT_NE(nullptr, rr);
  EXPECT_EQ(ARES_SVCB_PARAM_ALPN,
            ares_dns_rr_get_opt(rr, ARES_RR_HTTPS_PARAMS, 0, NULL, NULL));
  EXPECT_EQ(ARES_SVCB_PARAM_PORT,
            ares_dns_rr_get_opt(rr, ARES_RR_HTTPS_PARAMS, 1, NULL, NULL));
  ares_dns_record_destroy(dnsrec2);
}

TEST_F(DefaultChannelTest, ParseNameserverUriLinkLocalUninitialized) {
  // Issue #1299: parse_nameserver_uri did not zero-initialize sconfig.
  // When parsing multiple servers in a loop, if a URI server entry has a link-local
  // interface, subsequent URI server entries without one would retain the previous
  // entry's interface.
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_servers_csv(channel_, "dns://[fe80::1%25iface0],dns://2.3.4.5"));
  EXPECT_EQ("2.3.4.5:53", GetNameServers(channel_));
}

}  // namespace test
}  // namespace ares
