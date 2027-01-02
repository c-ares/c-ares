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

#ifdef HAVE_NETDB_H
#  include <netdb.h>
#endif

#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace ares {
namespace test {

TEST_F(DefaultChannelTest, GetServers) {
  std::string servers = GetNameServers(channel_);
  if (verbose) {
    std::cerr << "Nameserver: " << servers << std::endl;
  }
}

TEST_F(DefaultChannelTest, GetServersFailures) {
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_servers_csv(channel_, "1.2.3.4,2.3.4.5"));
  struct ares_addr_node* servers = nullptr;

  struct ares_addr_node sentinel;
  servers = &sentinel;
  EXPECT_EQ(ARES_ENODATA, ares_get_servers(nullptr, &servers));
  EXPECT_EQ(nullptr, servers);
  EXPECT_EQ(ARES_ENODATA, ares_get_servers(channel_, nullptr));

  struct ares_addr_port_node sentinel_ports;
  struct ares_addr_port_node *servers_ports = &sentinel_ports;
  EXPECT_EQ(ARES_ENODATA, ares_get_servers_ports(nullptr, &servers_ports));
  EXPECT_EQ(nullptr, servers_ports);
  EXPECT_EQ(ARES_ENODATA, ares_get_servers_ports(channel_, nullptr));

  SetAllocFail(1);
  EXPECT_EQ(ARES_ENOMEM, ares_get_servers(channel_, &servers));
  SetAllocFail(2);
  EXPECT_EQ(ARES_ENOMEM, ares_get_servers(channel_, &servers));
  EXPECT_EQ(ARES_ENODATA, ares_get_servers(nullptr, &servers));
  EXPECT_EQ(nullptr, ares_get_servers_csv(nullptr));
}

TEST_F(DefaultChannelTest, SetServers) {
  /* NOTE: This test is because we have actual external users doing test case
   *       simulation and removing all servers to generate various error
   *       conditions in their own code.  It would make more sense to return
   *       ARES_ENODATA, but due to historical users, we can't break them.
   *       See: https://github.com/nodejs/node/pull/50800
   */
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers(channel_, nullptr));
  std::string expected_empty = "";
  EXPECT_EQ(expected_empty, GetNameServers(channel_));
  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);
  Process();
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ENOSERVER, result.status_);


  struct ares_addr_node server1;
  struct ares_addr_node server2;
  server1.next = &server2;
  server1.family = AF_INET;
  server1.addr.addr4.s_addr = htonl(0x01020304);
  server2.next = nullptr;
  server2.family = AF_INET;
  server2.addr.addr4.s_addr = htonl(0x02030405);
  EXPECT_EQ(ARES_ENODATA, ares_set_servers(nullptr, &server1));

  EXPECT_EQ(ARES_SUCCESS, ares_set_servers(channel_, &server1));
  std::string expected = "1.2.3.4:53,2.3.4.5:53";
  EXPECT_EQ(expected, GetNameServers(channel_));
}

TEST_F(DefaultChannelTest, SetServersPorts) {
  /* NOTE: This test is because we have actual external users doing test case
   *       simulation and removing all servers to generate various error
   *       conditions in their own code.  It would make more sense to return
   *       ARES_ENODATA, but due to historical users, we can't break them.
   *       See: https://github.com/nodejs/node/pull/50800
   */
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_ports(channel_, nullptr));
  std::string expected_empty = "";
  EXPECT_EQ(expected_empty, GetNameServers(channel_));

  struct ares_addr_port_node server1;
  struct ares_addr_port_node server2;
  server1.next = &server2;
  server1.family = AF_INET;
  server1.addr.addr4.s_addr = htonl(0x01020304);
  server1.udp_port = 111;
  server1.tcp_port = 111;
  server2.next = nullptr;
  server2.family = AF_INET;
  server2.addr.addr4.s_addr = htonl(0x02030405);
  server2.udp_port = 0;
  server2.tcp_port = 0;
  EXPECT_EQ(ARES_ENODATA, ares_set_servers_ports(nullptr, &server1));

  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_ports(channel_, &server1));
  std::string expected = "1.2.3.4:111,2.3.4.5:53";
  EXPECT_EQ(expected, GetNameServers(channel_));
}

// trust-ad=1 marks a single server.  It is written back, and nothing else than
// "1" is accepted.
TEST_F(DefaultChannelTest, SetServersCSVTrustAD)
{
  const std::string trusted = "1.2.3.4:53,dns://2.3.4.5:53?trust-ad=1,"
                              "dns://[2001:db8::1]:55?trust-ad=1";
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(
                            channel_, "1.2.3.4,dns://2.3.4.5?trust-ad=1,"
                                      "dns://[2001:db8::1]:55?trust-ad=1"));
  EXPECT_EQ(trusted, GetNameServers(channel_));
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel_, trusted.c_str()));
  EXPECT_EQ(trusted, GetNameServers(channel_));

  ares_channel_t *dup = nullptr;
  ASSERT_EQ(ARES_SUCCESS, ares_dup(&dup, channel_));
  EXPECT_EQ(trusted, GetNameServers(dup));
  ares_destroy(dup);

  // The servers that were set before are kept
  for (const char *param :
       { "trust-ad", "trust-ad=", "trust-ad=0", "trust-ad=2", "trust-ad=true",
         "trust-ad=11", "tcpport=55&trust-ad=yes" }) {
    const std::string csv = std::string("dns://1.2.3.4?") + param;
    EXPECT_EQ(ARES_EBADSTR, ares_set_servers_csv(channel_, csv.c_str())) << csv;
    EXPECT_EQ(trusted, GetNameServers(channel_)) << csv;
  }

  // The mark of a server that stays in the list can change
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_servers_csv(channel_, "dns://1.2.3.4?trust-ad=1,2.3.4.5"));
  EXPECT_EQ("dns://1.2.3.4:53?trust-ad=1,2.3.4.5:53", GetNameServers(channel_));
}

TEST_F(DefaultChannelTest, SetServersCSV) {
  EXPECT_EQ(ARES_ENODATA, ares_set_servers_csv(nullptr, "1.2.3.4"));
  EXPECT_EQ(ARES_ENODATA, ares_set_servers_csv(nullptr, "xyzzy,plugh"));
  EXPECT_EQ(ARES_ENODATA, ares_set_servers_csv(nullptr, "256.1.2.3"));
  EXPECT_EQ(ARES_ENODATA, ares_set_servers_csv(nullptr, "1.2.3.4.5"));
  EXPECT_EQ(ARES_ENODATA, ares_set_servers_csv(nullptr, "1:2:3:4:5"));

  /* NOTE: This test is because we have actual external users doing test case
   *       simulation and removing all servers to generate various error
   *       conditions in their own code.  It would make more sense to return
   *       ARES_ENODATA, but due to historical users, we can't break them.
   *       See: https://github.com/nodejs/node/pull/50800
   */
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel_, NULL));
  std::string expected_empty = "";
  EXPECT_EQ(expected_empty, GetNameServers(channel_));
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel_, ""));
  EXPECT_EQ(expected_empty, GetNameServers(channel_));


  EXPECT_EQ(ARES_SUCCESS,
            ares_set_servers_csv(channel_, "1.2.3.4,0102:0304:0506:0708:0910:1112:1314:1516,2.3.4.5"));
  std::string expected = "1.2.3.4:53,[102:304:506:708:910:1112:1314:1516]:53,2.3.4.5:53";
  EXPECT_EQ(expected, GetNameServers(channel_));

  // Same, with spaces
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_servers_csv(channel_, "1.2.3.4 , [0102:0304:0506:0708:0910:1112:1314:1516]:53, 2.3.4.5"));
  EXPECT_EQ(expected, GetNameServers(channel_));

  // Ignore invalid link-local interface, keep rest.
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_servers_csv(channel_, "1.2.3.4 , [0102:0304:0506:0708:0910:1112:1314:1516]:53, [fe80::1]:53%iface0, 2.3.4.5"));
  EXPECT_EQ(expected, GetNameServers(channel_));

  // Reject an out-of-range numeric link-local scope, keep rest.  2^32+1 wraps
  // to index 1 under the old atoi() and would have been accepted; the
  // range-checked parse rejects it before the interface is looked up, so no
  // real interface is needed.
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_servers_csv(channel_, "1.2.3.4 , [0102:0304:0506:0708:0910:1112:1314:1516]:53, [fe80::1]:53%4294967297, 2.3.4.5"));
  EXPECT_EQ(expected, GetNameServers(channel_));

  // Same, with ports
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_servers_ports_csv(channel_, "1.2.3.4:54,[0102:0304:0506:0708:0910:1112:1314:1516]:80,2.3.4.5:55"));
  std::string expected2 = {"1.2.3.4:54,[102:304:506:708:910:1112:1314:1516]:80,2.3.4.5:55"};
  EXPECT_EQ(expected2, GetNameServers(channel_));

  // Should survive duplication
  ares_channel_t *channel2;
  EXPECT_EQ(ARES_SUCCESS, ares_dup(&channel2, channel_));
  EXPECT_EQ(expected2, GetNameServers(channel2));
  ares_destroy(channel2);

  // Allocation failure cases
  for (int fail = 1; fail <= 5; fail++) {
    SetAllocFail(fail);
    EXPECT_EQ(ARES_ENOMEM,
              ares_set_servers_csv(channel_, "1.2.3.4,0102:0304:0506:0708:0910:1112:1314:1516,2.3.4.5"));
  }

  EXPECT_EQ(ARES_EBADSTR, ares_set_servers_csv(channel_, "2.3.4.5,1.2.3.4:,3.4.5.6"));
  EXPECT_EQ(ARES_EBADSTR, ares_set_servers_csv(channel_, "2.3.4.5,1.2.3.4:Z,3.4.5.6"));
}

TEST_F(DefaultChannelTest, TimeoutValue) {
  struct timeval tinfo;
  tinfo.tv_sec = 0;
  tinfo.tv_usec = 0;
  struct timeval tmax;
  tmax.tv_sec = 0;
  tmax.tv_usec = 10;
  struct timeval* pt;

  // No timers => get max back.
  pt = ares_timeout(channel_, &tmax, &tinfo);
  EXPECT_EQ(&tmax, pt);
  EXPECT_EQ(0, pt->tv_sec);
  EXPECT_EQ(10, pt->tv_usec);

  pt = ares_timeout(channel_, nullptr, &tinfo);
  EXPECT_EQ(nullptr, pt);

  HostResult result;
  ares_gethostbyname(channel_, "www.google.com.", AF_INET, HostCallback, &result);

  // Now there's a timer running.
  pt = ares_timeout(channel_, &tmax, &tinfo);
  EXPECT_EQ(&tmax, pt);
  EXPECT_EQ(0, pt->tv_sec);
  EXPECT_EQ(10, pt->tv_usec);

  tmax.tv_sec = 100;
  pt = ares_timeout(channel_, &tmax, &tinfo);
  EXPECT_EQ(&tinfo, pt);

  pt = ares_timeout(channel_, nullptr, &tinfo);
  EXPECT_EQ(&tinfo, pt);

  Process();
}

TEST_F(DefaultChannelTest, TimeoutAliasedMaxBuffer)
{
  struct timeval  tv;
  struct timeval  tmax;
  struct timeval  tinfo;
  struct timeval *pt;
  HostResult      result;

  EXPECT_EQ(ARES_SUCCESS,
            ares_set_servers_csv(channel_, ARES_TEST_DEAD_SERVER));
  ares_gethostbyname(channel_, "www.example.com.", AF_INET, HostCallback,
                     &result);

  /* Documented form: maxtv and tv may be the same buffer.  The caller's
   * maximum is far below the query timeout, so it must be returned. */
  tv.tv_sec  = 0;
  tv.tv_usec = 10;
  pt         = ares_timeout(channel_, &tv, &tv);
  EXPECT_EQ(&tv, pt);
  EXPECT_EQ(0, pt->tv_sec);
  EXPECT_EQ(10, pt->tv_usec);

  /* Separate buffers return the caller's maximum as well. */
  tmax.tv_sec   = 0;
  tmax.tv_usec  = 10;
  tinfo.tv_sec  = 0;
  tinfo.tv_usec = 0;
  pt            = ares_timeout(channel_, &tmax, &tinfo);
  EXPECT_EQ(&tmax, pt);
  EXPECT_EQ(0, pt->tv_sec);
  EXPECT_EQ(10, pt->tv_usec);

  ares_cancel(channel_);
  EXPECT_TRUE(result.done_);
}

TEST_F(LibraryTest, DupNullSourceClearsDest)
{
  ares_channel_t *dest = reinterpret_cast<ares_channel_t *>(0x1);
  EXPECT_EQ(ARES_EFORMERR, ares_dup(&dest, nullptr));
  EXPECT_EQ(nullptr, dest);
}

TEST_F(LibraryTest, RecordDuplicateNull) {
  EXPECT_EQ(ares_dns_record_duplicate(NULL), nullptr);
}

TEST_F(LibraryTest, DnsBinOptSetters)
{
  ares_dns_record_t   *dnsrec = nullptr;
  ares_dns_rr_t       *rr     = nullptr;
  const unsigned char  val[]  = { 'a', 0x00, 'b', 0xFF };
  const unsigned char *out;
  size_t               len = 0;

  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&dnsrec, 0x4242, ARES_FLAG_QR,
                                   ARES_OPCODE_QUERY, ARES_RCODE_NOERROR));

  /* BIN setter preserves embedded NUL bytes and explicit length */
  ASSERT_EQ(ARES_SUCCESS, ares_dns_record_rr_add(
                            &rr, dnsrec, ARES_SECTION_ANSWER, "ds.example.com",
                            ARES_REC_TYPE_DS, ARES_CLASS_IN, 60));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_rr_set_bin(rr, ARES_RR_DS_DIGEST, val, sizeof(val)));
  out = ares_dns_rr_get_bin(rr, ARES_RR_DS_DIGEST, &len);
  ASSERT_NE(nullptr, out);
  EXPECT_EQ(sizeof(val), len);
  EXPECT_EQ(0, memcmp(val, out, sizeof(val)));

  /* Empty BIN value is accepted and reads back as zero length */
  EXPECT_EQ(ARES_SUCCESS, ares_dns_rr_set_bin(rr, ARES_RR_DS_DIGEST,
                                              (const unsigned char *)"", 0));
  out = ares_dns_rr_get_bin(rr, ARES_RR_DS_DIGEST, &len);
  EXPECT_NE(nullptr, out);
  EXPECT_EQ((size_t)0, len);

  /* OPT setter round-trips its value; NULL/0 stores an empty option */
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_rr_add(&rr, dnsrec, ARES_SECTION_ADDITIONAL, "",
                                   ARES_REC_TYPE_OPT, ARES_CLASS_IN, 0));
  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_rr_set_opt(rr, ARES_RR_OPT_OPTIONS, ARES_OPT_PARAM_NSID,
                                val, sizeof(val)));
  EXPECT_EQ((size_t)1, ares_dns_rr_get_opt_cnt(rr, ARES_RR_OPT_OPTIONS));
  EXPECT_EQ(ARES_OPT_PARAM_NSID,
            ares_dns_rr_get_opt(rr, ARES_RR_OPT_OPTIONS, 0, &out, &len));
  ASSERT_NE(nullptr, out);
  EXPECT_EQ(sizeof(val), len);
  EXPECT_EQ(0, memcmp(val, out, sizeof(val)));

  EXPECT_EQ(ARES_SUCCESS,
            ares_dns_rr_set_opt(rr, ARES_RR_OPT_OPTIONS,
                                ARES_OPT_PARAM_EDNS_CLIENT_SUBNET, nullptr, 0));
  EXPECT_EQ((size_t)2, ares_dns_rr_get_opt_cnt(rr, ARES_RR_OPT_OPTIONS));
  EXPECT_EQ(ARES_OPT_PARAM_EDNS_CLIENT_SUBNET,
            ares_dns_rr_get_opt(rr, ARES_RR_OPT_OPTIONS, 1, &out, &len));
  EXPECT_EQ((size_t)0, len);

  ares_dns_record_destroy(dnsrec);
}

TEST_F(LibraryTest, InetNtoP) {
  struct in_addr addr;
  addr.s_addr = htonl(0x01020304);
  char buffer[256];
  EXPECT_EQ(buffer, ares_inet_ntop(AF_INET, &addr, buffer, sizeof(buffer)));
  EXPECT_EQ("1.2.3.4", std::string(buffer));

  /* A buffer of INET_ADDRSTRLEN (16) bytes always fits an IPv4 address, and
   * an empty buffer never does */
  EXPECT_EQ(buffer, ares_inet_ntop(AF_INET, &addr, buffer, 16));
  EXPECT_EQ("1.2.3.4", std::string(buffer));
  EXPECT_EQ(nullptr, ares_inet_ntop(AF_INET, &addr, buffer, 0));

  /* IPv4 all-zeros and all-ones */
  const unsigned char v4_zero[4] = { 0, 0, 0, 0 };
  const unsigned char v4_max[4]  = { 255, 255, 255, 255 };
  EXPECT_EQ(buffer, ares_inet_ntop(AF_INET, v4_zero, buffer, sizeof(buffer)));
  EXPECT_EQ("0.0.0.0", std::string(buffer));
  EXPECT_EQ(buffer, ares_inet_ntop(AF_INET, v4_max, buffer, 16));
  EXPECT_EQ("255.255.255.255", std::string(buffer));

  /* IPv6 formatting, RFC 5952 zero compression, and IPv4-embedded forms */
  struct {
    unsigned char raw[16];
    const char   *expected;
  } v6_cases[] = {
    { { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },             "::"            },
    { { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },             "::1"           },
    { { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2 },             "::2"           },
    { { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 128 },
     "::ffff:192.0.2.128"                                                             },
    { { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
     "2001:db8::1"                                                                    },
    { { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1 },
     "2001:db8:0:1::1"                                                                },
    { { 0x20, 0x01, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1 },
     "2001::1:0:0:1:1"                                                                },
    { { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1 },
     "2001:db8:0:1:1:1:1:1"                                                           },
    { { 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },       "fe80::"        },
    { { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff },
     "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"                                        },
    { { 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0x00, 0xab, 0x0c, 0xde,
        0x00, 0x0f, 0x10, 0x00 },
     "abcd:ef01:2345:6789:ab:cde:f:1000"                                              },
  };

  for (size_t i = 0; i < sizeof(v6_cases) / sizeof(v6_cases[0]); i++) {
    size_t len = strlen(v6_cases[i].expected);
    EXPECT_EQ(buffer, ares_inet_ntop(AF_INET6, v6_cases[i].raw, buffer,
                                     sizeof(buffer)));
    EXPECT_EQ(std::string(v6_cases[i].expected), std::string(buffer));
    EXPECT_EQ(buffer, ares_inet_ntop(AF_INET6, v6_cases[i].raw, buffer,
                                     (ares_socklen_t)(len + 1)));
    EXPECT_EQ(std::string(v6_cases[i].expected), std::string(buffer));
    EXPECT_EQ(nullptr, ares_inet_ntop(AF_INET6, v6_cases[i].raw, buffer,
                                      (ares_socklen_t)len));
  }

  /* Unsupported address family */
  EXPECT_EQ(nullptr, ares_inet_ntop(AF_UNSPEC, &addr, buffer, sizeof(buffer)));
}

TEST_F(LibraryTest, DnsPtonInvalidArgsClearLength)
{
  struct ares_addr addr;
  size_t           len = 99;

  memset(&addr, 0, sizeof(addr));
  EXPECT_EQ(nullptr, ares_dns_pton(nullptr, &addr, &len));
  EXPECT_EQ((size_t)0, len);

  len = 99;
  EXPECT_EQ(nullptr, ares_dns_pton("127.0.0.1", nullptr, &len));
  EXPECT_EQ((size_t)0, len);
}

TEST_F(LibraryTest, Mkquery) {
  byte* p;
  int len;
  ares_mkquery("example.com", C_IN, T_A, 0x1234, 0, &p, &len);
  std::vector<byte> data(p, p + len);
  ares_free_string(p);

  std::string actual = PacketToString(data);
  DNSPacket pkt;
  pkt.set_qid(0x1234).add_question(new DNSQuestion("example.com", T_A));
  std::string expected = PacketToString(pkt.data());
  EXPECT_EQ(expected, actual);
}

TEST_F(LibraryTest, GetHostByNameFileNullChannelClearsOutput)
{
  struct hostent *host = reinterpret_cast<struct hostent *>(0x1);
  EXPECT_EQ(ARES_ENOTFOUND,
            ares_gethostbyname_file(nullptr, "localhost", AF_INET, &host));
  EXPECT_EQ(nullptr, host);
}

TEST_F(LibraryTest, CreateQuery) {
  byte* p;
  int len;
  // This is hard to really test with escaping since DNS names don't allow
  // bad characters.  So we'll escape good characters.
  EXPECT_EQ(ARES_SUCCESS,
            ares_create_query("ex\\097m\\ple.com", C_IN, T_A, 0x1234, 0,
                              &p, &len, 0));
  std::vector<byte> data(p, p + len);
  ares_free_string(p);

  std::string actual = PacketToString(data);
  DNSPacket pkt;
  pkt.set_qid(0x1234).add_question(new DNSQuestion("example.com", T_A));
  std::string expected = PacketToString(pkt.data());
  EXPECT_EQ(expected, actual);
}

TEST_F(LibraryTest, CreateQueryTrailingEscapedDot) {
  byte* p;
  int len;
  EXPECT_EQ(ARES_SUCCESS,
            ares_create_query("example.com\\.", C_IN, T_A, 0x1234, 0,
                              &p, &len, 0));
  std::vector<byte> data(p, p + len);
  ares_free_string(p);

  std::string actual = PacketToString(data);
  EXPECT_EQ("REQ QRY  Q:{'example.com\\.' IN A}", actual);
}

TEST_F(LibraryTest, CreateQueryNameTooLong) {
  byte* p;
  int len;
  EXPECT_EQ(ARES_EBADNAME,
            ares_create_query(
              "a1234567890123456789.b1234567890123456789.c1234567890123456789.d1234567890123456789."
              "a1234567890123456789.b1234567890123456789.c1234567890123456789.d1234567890123456789."
              "a1234567890123456789.b1234567890123456789.c1234567890123456789.d1234567890123456789."
              "x1234567890123456789.y1234567890123456789.",
              C_IN, T_A, 0x1234, 0, &p, &len, 0));
}

TEST_F(LibraryTest, CreateQueryFailures) {
  byte* p;
  int len;
  // RC1035 has a 255 byte limit on names.
  std::string longname;
  for (int ii = 0; ii < 17; ii++) {
    longname += "fedcba9876543210";
  }
  p = nullptr;
  EXPECT_EQ(ARES_EBADNAME,
            ares_create_query(longname.c_str(), C_IN, T_A, 0x1234, 0,
                    &p, &len, 0));
  if (p) ares_free_string(p);

  SetAllocFail(1);

  p = nullptr;
  EXPECT_EQ(ARES_ENOMEM,
            ares_create_query("example.com", C_IN, T_A, 0x1234, 0,
                    &p, &len, 0));
  if (p) ares_free_string(p);

  // 63-char limit on a single label
  std::string longlabel = "a.a123456789b123456789c123456789d123456789e123456789f123456789g123456789.org";
  p = nullptr;
  EXPECT_EQ(ARES_EBADNAME,
            ares_create_query(longlabel.c_str(), C_IN, T_A, 0x1234, 0,
                    &p, &len, 0));
  if (p) ares_free_string(p);

  // Empty non-terminal label
  p = nullptr;
  EXPECT_EQ(ARES_EBADNAME,
            ares_create_query("example..com", C_IN, T_A, 0x1234, 0,
                    &p, &len, 0));
  if (p) ares_free_string(p);

  EXPECT_EQ(ARES_EFORMERR,
            ares_create_query(NULL, C_IN, T_A, 0x1234, 0, NULL, NULL, 0));
}

TEST_F(LibraryTest, CreateQueryNullNameClearsOutputs)
{
  byte *p   = reinterpret_cast<byte *>(0x1);
  int   len = 99;

  EXPECT_EQ(ARES_EFORMERR,
            ares_create_query(nullptr, C_IN, T_A, 0x1234, 0, &p, &len, 0));
  EXPECT_EQ(nullptr, p);
  EXPECT_EQ(0, len);

  p   = reinterpret_cast<byte *>(0x1);
  len = 99;
  EXPECT_EQ(ARES_EFORMERR,
            ares_mkquery(nullptr, C_IN, T_A, 0x1234, 0, &p, &len));
  EXPECT_EQ(nullptr, p);
  EXPECT_EQ(0, len);
}

TEST_F(LibraryTest, CreateQueryOnionDomain) {
  byte* p;
  int len;
  EXPECT_EQ(ARES_ENOTFOUND,
            ares_create_query("dontleak.onion", C_IN, T_A, 0x1234, 0,
                              &p, &len, 0));
}

// The query writer decodes escapes (RFC 1035 5.1): these are x.onion on the
// wire and must be refused just like it.
static const char * const escaped_onion_names[] = { "dontleak.\\111nion",
                                                    "dontleak.onio\\110",
                                                    "dontleak.\\079NION." };

TEST_F(LibraryTest, CreateQueryOnionDomainEscaped)
{
  for (const char *name : escaped_onion_names) {
    byte *p   = nullptr;
    int   len = 0;
    EXPECT_EQ(ARES_ENOTFOUND,
              ares_create_query(name, C_IN, T_A, 0x1234, 0, &p, &len, 0))
      << name;
    EXPECT_EQ(nullptr, p);
  }
}

TEST_F(DefaultChannelTest, HostByNameOnionDomainEscaped)
{
  for (const char *name : escaped_onion_names) {
    HostResult result;
    ares_gethostbyname(channel_, name, AF_INET, HostCallback, &result);
    EXPECT_TRUE(result.done_) << name;
    EXPECT_EQ(ARES_ENOTFOUND, result.status_) << name;
  }
}

TEST_F(DefaultChannelTest, GetAddrinfoOnionDomainEscaped)
{
  for (const char *name : escaped_onion_names) {
    AddrInfoResult             result;
    struct ares_addrinfo_hints hints = { 0, 0, 0, 0 };
    hints.ai_family                  = AF_UNSPEC;
    ares_getaddrinfo(channel_, name, NULL, &hints, AddrInfoCallback, &result);
    EXPECT_TRUE(result.done_) << name;
    EXPECT_EQ(ARES_ENOTFOUND, result.status_) << name;
  }
}

TEST_F(DefaultChannelTest, SearchOnionDomainEscaped)
{
  for (const char *name : escaped_onion_names) {
    SearchResult result;
    ares_search(channel_, name, C_IN, T_A, SearchCallback, &result);
    EXPECT_TRUE(result.done_) << name;
    EXPECT_EQ(ARES_ENOTFOUND, result.status_) << name;
  }
}

TEST_F(DefaultChannelTest, QueryOnionDomainEscaped)
{
  for (const char *name : escaped_onion_names) {
    SearchResult result;
    ares_query(channel_, name, C_IN, T_A, SearchCallback, &result);
    EXPECT_TRUE(result.done_) << name;
    EXPECT_EQ(ARES_ENOTFOUND, result.status_) << name;
  }
}

TEST_F(DefaultChannelTest, DnsrecFailureClearsQid)
{
  unsigned short qid = 0x1234;
  QueryResult    result;
  EXPECT_EQ(ARES_ENOTFOUND,
            ares_query_dnsrec(channel_, "dontleak.onion", ARES_CLASS_IN,
                              ARES_REC_TYPE_A, QueryCallback, &result, &qid));
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ENOTFOUND, result.status_);
  EXPECT_EQ(0, qid);

  ares_dns_record_t *rec = NULL;
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&rec, 0x1234, ARES_FLAG_RD,
                                   ARES_OPCODE_QUERY, ARES_RCODE_NOERROR));
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(rec, "bad..name", ARES_REC_TYPE_A,
                                      ARES_CLASS_IN));
  QueryResult send_result;
  qid = 0x1234;
  EXPECT_EQ(ARES_EBADNAME,
            ares_send_dnsrec(channel_, rec, QueryCallback, &send_result, &qid));
  EXPECT_TRUE(send_result.done_);
  EXPECT_EQ(ARES_EBADNAME, send_result.status_);
  EXPECT_EQ(0, qid);
  ares_dns_record_destroy(rec);
}

TEST_F(DefaultChannelTest, HostByNameOnionDomain) {
  HostResult result;
  ares_gethostbyname(channel_, "dontleak.onion", AF_INET, HostCallback, &result);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ENOTFOUND, result.status_);
}

TEST_F(DefaultChannelTest, HostByNameFileOnionDomain) {
  struct hostent *h;
  EXPECT_EQ(ARES_ENOTFOUND,
            ares_gethostbyname_file(channel_, "dontleak.onion", AF_INET, &h));
}

TEST_F(DefaultChannelTest, GetAddrinfoOnionDomain) {
  AddrInfoResult result;
  struct ares_addrinfo_hints hints = {0, 0, 0, 0};
  hints.ai_family = AF_UNSPEC;
  ares_getaddrinfo(channel_, "dontleak.onion", NULL, &hints, AddrInfoCallback, &result);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ENOTFOUND, result.status_);
}

// Collect the resolved nodes of an AddrInfoResult as "addr:port" strings.
static std::set<std::string> AddrInfoNodeStrings(const AddrInfoResult &result) {
  std::set<std::string> out;
  if (result.ai_ == nullptr) {
    return out;
  }
  for (struct ares_addrinfo_node *n = result.ai_->nodes; n != NULL;
       n = n->ai_next) {
    std::stringstream ss;
    if (n->ai_family == AF_INET) {
      sockaddr_in *sin = reinterpret_cast<sockaddr_in *>(
        reinterpret_cast<void *>(n->ai_addr));
      ss << AddressToString(&sin->sin_addr, 4) << ":" << ntohs(sin->sin_port);
    } else if (n->ai_family == AF_INET6) {
      sockaddr_in6 *sin6 = reinterpret_cast<sockaddr_in6 *>(
        reinterpret_cast<void *>(n->ai_addr));
      ss << "[" << AddressToString(&sin6->sin6_addr, 16)
         << "]:" << ntohs(sin6->sin6_port);
    }
    out.insert(ss.str());
  }
  return out;
}

// A NULL node/hostname with a service is a valid POSIX getaddrinfo() request;
// it must not crash and, without ARES_AI_PASSIVE, returns loopback addresses.
TEST_F(DefaultChannelTest, GetAddrinfoNullNameLoopback) {
  AddrInfoResult result;
  struct ares_addrinfo_hints hints = {0, 0, 0, 0};
  hints.ai_family = AF_UNSPEC;
  hints.ai_flags  = ARES_AI_NUMERICSERV;
  ares_getaddrinfo(channel_, NULL, "80", &hints, AddrInfoCallback, &result);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  std::set<std::string> expected = {
      "127.0.0.1:80", "[0000:0000:0000:0000:0000:0000:0000:0001]:80"};
  EXPECT_EQ(expected, AddrInfoNodeStrings(result));
}

// With ARES_AI_PASSIVE a NULL node returns wildcard addresses (for bind()).
TEST_F(DefaultChannelTest, GetAddrinfoNullNamePassiveWildcard) {
  AddrInfoResult result;
  struct ares_addrinfo_hints hints = {0, 0, 0, 0};
  hints.ai_family = AF_UNSPEC;
  hints.ai_flags  = ARES_AI_NUMERICSERV | ARES_AI_PASSIVE;
  ares_getaddrinfo(channel_, NULL, "80", &hints, AddrInfoCallback, &result);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  std::set<std::string> expected = {
      "0.0.0.0:80", "[0000:0000:0000:0000:0000:0000:0000:0000]:80"};
  EXPECT_EQ(expected, AddrInfoNodeStrings(result));
}

// ai_family is honored for NULL-node synthesis.
TEST_F(DefaultChannelTest, GetAddrinfoNullNameInetOnly) {
  AddrInfoResult result;
  struct ares_addrinfo_hints hints = {0, 0, 0, 0};
  hints.ai_family = AF_INET;
  hints.ai_flags  = ARES_AI_NUMERICSERV;
  ares_getaddrinfo(channel_, NULL, "80", &hints, AddrInfoCallback, &result);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  std::set<std::string> expected = {"127.0.0.1:80"};
  EXPECT_EQ(expected, AddrInfoNodeStrings(result));
}

TEST_F(DefaultChannelTest, GetAddrinfoNullNameInet6Passive) {
  AddrInfoResult result;
  struct ares_addrinfo_hints hints = {0, 0, 0, 0};
  hints.ai_family = AF_INET6;
  hints.ai_flags  = ARES_AI_NUMERICSERV | ARES_AI_PASSIVE;
  ares_getaddrinfo(channel_, NULL, "80", &hints, AddrInfoCallback, &result);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  std::set<std::string> expected = {
      "[0000:0000:0000:0000:0000:0000:0000:0000]:80"};
  EXPECT_EQ(expected, AddrInfoNodeStrings(result));
}

// Both node and service NULL is invalid per POSIX; must error, not crash.
TEST_F(DefaultChannelTest, GetAddrinfoNullNameNullService) {
  AddrInfoResult result;
  struct ares_addrinfo_hints hints = {0, 0, 0, 0};
  hints.ai_family = AF_UNSPEC;
  ares_getaddrinfo(channel_, NULL, NULL, &hints, AddrInfoCallback, &result);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ENOTFOUND, result.status_);
}

// A textual service is looked up in the services database of the protocol that
// ai_socktype and ai_protocol ask for.  What the database holds depends on the
// host, so these tests search for a service name known to one protocol only,
// and are skipped when the host has none.
static std::string FindServiceKnownTo(const char *known_to,
                                      const char *unknown_to) {
  static const char *const names[] = {
      "ntp",  "tftp",   "syslog", "snmp", "snmptrap", "bootps",
      "isakmp", "radius", "ssh",    "http", "https",    "smtp",
      "ftp",  "telnet", "pop3",   "imap"};
  for (size_t i = 0; i < sizeof(names) / sizeof(*names); i++) {
    if (getservbyname(names[i], known_to) != NULL &&
        getservbyname(names[i], unknown_to) == NULL) {
      return names[i];
    }
  }
  return "";
}

static std::string ServiceLoopback(const std::string &service,
                                   const char *proto) {
  struct servent *sep = getservbyname(service.c_str(), proto);
  if (sep == NULL) {
    return "";
  }
  return "127.0.0.1:" + std::to_string(ntohs((unsigned short)sep->s_port));
}

// A datagram request finds a service that only the "udp" database has.
TEST_F(DefaultChannelTest, GetAddrinfoServiceSockDgram) {
  std::string service = FindServiceKnownTo("udp", "tcp");
  if (service.empty()) {
    GTEST_SKIP() << "no service known to udp only in the services database";
  }
  AddrInfoResult result;
  struct ares_addrinfo_hints hints = {0, 0, 0, 0};
  hints.ai_family   = AF_INET;
  hints.ai_socktype = SOCK_DGRAM;
  ares_getaddrinfo(channel_, NULL, service.c_str(), &hints, AddrInfoCallback,
                   &result);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  std::set<std::string> expected = {ServiceLoopback(service, "udp")};
  EXPECT_EQ(expected, AddrInfoNodeStrings(result));
}

// ai_protocol selects the database the same way when no socket type is given.
TEST_F(DefaultChannelTest, GetAddrinfoServiceIpprotoUdp) {
  std::string service = FindServiceKnownTo("udp", "tcp");
  if (service.empty()) {
    GTEST_SKIP() << "no service known to udp only in the services database";
  }
  AddrInfoResult result;
  struct ares_addrinfo_hints hints = {0, 0, 0, 0};
  hints.ai_family   = AF_INET;
  hints.ai_protocol = IPPROTO_UDP;
  ares_getaddrinfo(channel_, NULL, service.c_str(), &hints, AddrInfoCallback,
                   &result);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  std::set<std::string> expected = {ServiceLoopback(service, "udp")};
  EXPECT_EQ(expected, AddrInfoNodeStrings(result));
}

// POSIX getaddrinfo(): a socket type of zero accepts any type, so a service
// known to udp only is found.
TEST_F(DefaultChannelTest, GetAddrinfoServiceAnySocketType) {
  std::string service = FindServiceKnownTo("udp", "tcp");
  if (service.empty()) {
    GTEST_SKIP() << "no service known to udp only in the services database";
  }
  AddrInfoResult result;
  struct ares_addrinfo_hints hints = {0, 0, 0, 0};
  hints.ai_family = AF_INET;
  ares_getaddrinfo(channel_, NULL, service.c_str(), &hints, AddrInfoCallback,
                   &result);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  std::set<std::string> expected = {ServiceLoopback(service, "udp")};
  EXPECT_EQ(expected, AddrInfoNodeStrings(result));
}

// A stream request does not find a service that only the "udp" database has.
TEST_F(DefaultChannelTest, GetAddrinfoServiceSockStreamUdpOnly) {
  std::string service = FindServiceKnownTo("udp", "tcp");
  if (service.empty()) {
    GTEST_SKIP() << "no service known to udp only in the services database";
  }
  AddrInfoResult result;
  struct ares_addrinfo_hints hints = {0, 0, 0, 0};
  hints.ai_family   = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  ares_getaddrinfo(channel_, NULL, service.c_str(), &hints, AddrInfoCallback,
                   &result);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ESERVICE, result.status_);
}

// A service that is a port number is used as it is for every socket type, and
// never looked up in a services database.  Windows getservbyname() matches a
// numeric string against the ports it lists, in network byte order: there
// "31488" (0x7B00) would give 123, which it lists for ntp over udp only, and
// "56070" (0xDB06) would give 1755.
TEST_F(DefaultChannelTest, GetAddrinfoServicePortNumber) {
  static const char *const services[]  = {"31488", "56070"};
  static const int         socktypes[] = {0, SOCK_DGRAM, SOCK_STREAM};
  for (size_t i = 0; i < sizeof(services) / sizeof(*services); i++) {
    for (size_t j = 0; j < sizeof(socktypes) / sizeof(*socktypes); j++) {
      SCOPED_TRACE(std::string(services[i]) + ", socket type " +
                   std::to_string(socktypes[j]));
      AddrInfoResult             result;
      struct ares_addrinfo_hints hints = {0, 0, 0, 0};
      hints.ai_family                  = AF_INET;
      hints.ai_socktype                = socktypes[j];
      ares_getaddrinfo(channel_, NULL, services[i], &hints, AddrInfoCallback,
                       &result);
      EXPECT_TRUE(result.done_);
      EXPECT_EQ(ARES_SUCCESS, result.status_);
      std::set<std::string> expected = {std::string("127.0.0.1:") +
                                        services[i]};
      EXPECT_EQ(expected, AddrInfoNodeStrings(result));
    }
  }
}

// A number too large to be a port is not looked up in a services database
// either.
TEST_F(DefaultChannelTest, GetAddrinfoServicePortNumberTooLarge) {
  AddrInfoResult             result;
  struct ares_addrinfo_hints hints = {0, 0, 0, 0};
  hints.ai_family                  = AF_INET;
  ares_getaddrinfo(channel_, NULL, "65536", &hints, AddrInfoCallback, &result);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ESERVICE, result.status_);
}

// A datagram request still finds a service that only the "tcp" database has,
// as it did before the "udp" database was consulted.
TEST_F(DefaultChannelTest, GetAddrinfoServiceSockDgramTcpOnly) {
  std::string service = FindServiceKnownTo("tcp", "udp");
  if (service.empty()) {
    GTEST_SKIP() << "no service known to tcp only in the services database";
  }
  AddrInfoResult result;
  struct ares_addrinfo_hints hints = {0, 0, 0, 0};
  hints.ai_family   = AF_INET;
  hints.ai_socktype = SOCK_DGRAM;
  ares_getaddrinfo(channel_, NULL, service.c_str(), &hints, AddrInfoCallback,
                   &result);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  std::set<std::string> expected = {ServiceLoopback(service, "tcp")};
  EXPECT_EQ(expected, AddrInfoNodeStrings(result));
}

// Interesting question: should tacking on a search domain let the query
// through? It seems safer to reject it because "supersecret.onion.search"
// still leaks information about the query to malicious resolvers.
TEST_F(DefaultChannelTest, SearchOnionDomain) {
  SearchResult result;
  ares_search(channel_, "dontleak.onion", C_IN, T_A,
              SearchCallback, &result);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_ENOTFOUND, result.status_);
}

TEST_F(DefaultChannelTest, SendFailure) {
  unsigned char buf[2] = {};
  SearchResult result;
  ares_send(channel_, buf, sizeof(buf), SearchCallback, &result);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_EBADQUERY, result.status_);
}

static std::string ExpandName(const std::vector<byte>& data, int offset,
                              long *enclen) {
  char *name = nullptr;
  int rc = ares_expand_name(data.data() + offset, data.data(), (int)data.size(),
                            &name, enclen);
  EXPECT_EQ(ARES_SUCCESS, rc);
  std::string result;
  if (rc == ARES_SUCCESS) {
    result = name;
  } else {
    result = "<error>";
  }
  ares_free_string(name);
  return result;
}

TEST_F(LibraryTest, ExpandName) {
  long enclen;
  std::vector<byte> data1 = {1, 'a', 2, 'b', 'c', 3, 'd', 'e', 'f', 0};
  EXPECT_EQ("a.bc.def", ExpandName(data1, 0, &enclen));
  EXPECT_EQ(data1.size(), (size_t)enclen);

  std::vector<byte> data2 = {0};
  EXPECT_EQ("", ExpandName(data2, 0, &enclen));
  EXPECT_EQ(1, enclen);

  // Complete name indirection
  std::vector<byte> data3 = {0x12, 0x23,
                             3, 'd', 'e', 'f', 0,
                             0xC0, 2};
  EXPECT_EQ("def", ExpandName(data3, 2, &enclen));
  EXPECT_EQ(5, enclen);
  EXPECT_EQ("def", ExpandName(data3, 7, &enclen));
  EXPECT_EQ(2, enclen);

  // One label then indirection
  std::vector<byte> data4 = {0x12, 0x23,
                             3, 'd', 'e', 'f', 0,
                             1, 'a', 0xC0, 2};
  EXPECT_EQ("def", ExpandName(data4, 2, &enclen));
  EXPECT_EQ(5, enclen);
  EXPECT_EQ("a.def", ExpandName(data4, 7, &enclen));
  EXPECT_EQ(4, enclen);

  // Two labels then indirection
  std::vector<byte> data5 = {0x12, 0x23,
                             3, 'd', 'e', 'f', 0,
                             1, 'a', 1, 'b', 0xC0, 2};
  EXPECT_EQ("def", ExpandName(data5, 2, &enclen));
  EXPECT_EQ(5, enclen);
  EXPECT_EQ("a.b.def", ExpandName(data5, 7, &enclen));
  EXPECT_EQ(6, enclen);

  // Empty name, indirection to empty name
  std::vector<byte> data6 = {0x12, 0x23,
                             0,
                             0xC0, 2};
  EXPECT_EQ("", ExpandName(data6, 2, &enclen));
  EXPECT_EQ(1, enclen);
  EXPECT_EQ("", ExpandName(data6, 3, &enclen));
  EXPECT_EQ(2, enclen);
}

TEST_F(LibraryTest, ExpandNameFailure) {
  std::vector<byte> data1 = {0x03, 'c', 'o', 'm', 0x00};
  char *name = nullptr;
  long enclen;
  SetAllocFail(1);
  EXPECT_EQ(ARES_ENOMEM,
            ares_expand_name(data1.data(), data1.data(), (int)data1.size(),
                             &name, &enclen));

  // Empty packet
  EXPECT_EQ(ARES_EBADNAME,
            ares_expand_name(data1.data(), data1.data(), 0, &name, &enclen));

  // Start beyond enclosing data
  EXPECT_EQ(ARES_EBADNAME,
            ares_expand_name(data1.data() + data1.size(), data1.data(), (int)data1.size(),
                             &name, &enclen));

  // Length beyond size of enclosing data
  std::vector<byte> data2a = {0x13, 'c', 'o', 'm', 0x00};
  EXPECT_EQ(ARES_EBADNAME,
            ares_expand_name(data2a.data(), data2a.data(), (int)data2a.size(),
                             &name, &enclen));
  std::vector<byte> data2b = {0x1};
  EXPECT_EQ(ARES_EBADNAME,
            ares_expand_name(data2b.data(), data2b.data(), (int)data2b.size(),
                             &name, &enclen));
  std::vector<byte> data2c = {0xC0};
  EXPECT_EQ(ARES_EBADNAME,
            ares_expand_name(data2c.data(), data2c.data(), (int)data2c.size(),
                             &name, &enclen));

  // Indirection beyond enclosing data
  std::vector<byte> data3a = {0xC0, 0x02};
  EXPECT_EQ(ARES_EBADNAME,
            ares_expand_name(data3a.data(), data3a.data(), (int)data3a.size(),
                             &name, &enclen));
  std::vector<byte> data3b = {0xC0, 0x0A, 'c', 'o', 'm', 0x00};
  EXPECT_EQ(ARES_EBADNAME,
            ares_expand_name(data3b.data(), data3b.data(), (int)data3b.size(),
                             &name, &enclen));

  // Invalid top bits in label length
  std::vector<byte> data4 = {0x03, 'c', 'o', 'm', 0x00, 0x80, 0x00};
  EXPECT_EQ(ARES_EBADNAME,
            ares_expand_name(data4.data() + 5, data4.data(), (int)data4.size(),
                             &name, &enclen));

  // Label too long: 64-byte label, with invalid top 2 bits of length (01).
  std::vector<byte> data5 = {0x40,
                             '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
                             '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
                             '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
                             '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
                             0x00};
  EXPECT_EQ(ARES_EBADNAME,
            ares_expand_name(data5.data(), data5.data(), (int)data5.size(),
                             &name, &enclen)) << name;

  // Incomplete indirect length
  std::vector<byte> data6 = {0x03, 'c', 'o', 'm', 0x00, 0xC0};
  EXPECT_EQ(ARES_EBADNAME,
            ares_expand_name(data6.data() + 5, data6.data(), (int)data6.size(),
                             &name, &enclen));

  // Indirection loops
  std::vector<byte> data7 = {0xC0, 0x02, 0xC0, 0x00};
  EXPECT_EQ(ARES_EBADNAME,
            ares_expand_name(data7.data(), data7.data(), (int)data7.size(),
                             &name, &enclen));
  std::vector<byte> data8 = {3, 'd', 'e', 'f', 0xC0, 0x08, 0x00, 0x00,
                             3, 'a', 'b', 'c', 0xC0, 0x00};
  EXPECT_EQ(ARES_EBADNAME,
            ares_expand_name(data8.data(), data8.data(), (int)data8.size(),
                             &name, &enclen));
  std::vector<byte> data9 = {0x12, 0x23,  // start 2 bytes in
                             3, 'd', 'e', 'f', 0xC0, 0x02};
  EXPECT_EQ(ARES_EBADNAME,
            ares_expand_name(data9.data() + 2, data9.data(), (int)data9.size(),
                             &name, &enclen));
}

TEST_F(LibraryTest, CreateEDNSQuery) {
  byte* p;
  int len;
  EXPECT_EQ(ARES_SUCCESS,
            ares_create_query("example.com", C_IN, T_A, 0x1234, 0,
                              &p, &len, 1280));
  std::vector<byte> data(p, p + len);
  ares_free_string(p);

  std::string actual = PacketToString(data);
  DNSPacket pkt;
  pkt.set_qid(0x1234).add_question(new DNSQuestion("example.com", T_A))
    .add_additional(new DNSOptRR(0, 0, 0, 1280, { }, { } /* No server cookie */, false));
  std::string expected = PacketToString(pkt.data());
  EXPECT_EQ(expected, actual);
}

TEST_F(LibraryTest, CreateRootQuery) {
  byte* p;
  int len;
  ares_create_query(".", C_IN, T_A, 0x1234, 0, &p, &len, 0);
  std::vector<byte> data(p, p + len);
  ares_free_string(p);

  std::string actual = PacketToString(data);
  DNSPacket pkt;
  pkt.set_qid(0x1234).add_question(new DNSQuestion("", T_A));
  std::string expected = PacketToString(pkt.data());
  EXPECT_EQ(expected, actual);
}

TEST_F(LibraryTest, Version) {
  // Assume linked to same version
  EXPECT_EQ(std::string(ARES_VERSION_STR),
            std::string(ares_version(nullptr)));
  int version;
  ares_version(&version);
  EXPECT_EQ(ARES_VERSION, version);
}

TEST_F(LibraryTest, ExpandString) {
  std::vector<byte> s1 = { 3, 'a', 'b', 'c'};
  char* result = nullptr;
  long len;
  EXPECT_EQ(ARES_SUCCESS,
            ares_expand_string(s1.data(), s1.data(), (int)s1.size(),
                               (unsigned char**)&result, &len));
  EXPECT_EQ("abc", std::string(result));
  EXPECT_EQ(1 + 3, len);  // amount of data consumed includes 1 byte len
  ares_free_string(result);
  result = nullptr;
  EXPECT_EQ(ARES_EBADSTR,
            ares_expand_string(s1.data() + 1, s1.data(), (int)s1.size(),
                               (unsigned char**)&result, &len));
  EXPECT_EQ(ARES_EBADSTR,
            ares_expand_string(s1.data() + 4, s1.data(), (int)s1.size(),
                               (unsigned char**)&result, &len));
  SetAllocFail(1);
  EXPECT_EQ(ARES_ENOMEM,
            ares_expand_string(s1.data(), s1.data(), (int)s1.size(),
                               (unsigned char**)&result, &len));
}

TEST_F(LibraryTest, ExpandEmptyStringAllocFail)
{
  const unsigned char wire[]   = { 0 };
  unsigned char       sentinel = 42;
  unsigned char      *result   = &sentinel;
  long                len      = 99;

  SetAllocFail(3);
  EXPECT_EQ(ARES_ENOMEM,
            ares_expand_string(wire, wire, sizeof(wire), &result, &len));
  EXPECT_EQ(nullptr, result);
  EXPECT_EQ(0, len);
}

TEST_F(LibraryTest, ExpandInvalidArgsClearOutputs)
{
  byte  data   = 0;
  char *name   = reinterpret_cast<char *>(0x1);
  long  enclen = 99;
  EXPECT_EQ(ARES_EBADNAME, ares_expand_name(&data, &data, 0, &name, &enclen));
  EXPECT_EQ(nullptr, name);
  EXPECT_EQ(0, enclen);

  unsigned char *s   = reinterpret_cast<unsigned char *>(0x1);
  long           len = 99;
  EXPECT_EQ(ARES_EBADRESP, ares_expand_string(&data, &data, 0, &s, &len));
  EXPECT_EQ(nullptr, s);
  EXPECT_EQ(0, len);

  /* encoded at the end of abuf, as when walking a truncated reply */
  const byte reply[] = { 0x01, 'a' };
  name               = reinterpret_cast<char *>(0x1);
  enclen             = 99;
  EXPECT_EQ(ARES_EBADNAME,
            ares_expand_name(reply + sizeof(reply), reply, (int)sizeof(reply),
                             &name, &enclen));
  EXPECT_EQ(nullptr, name);
  EXPECT_EQ(0, enclen);

  s   = reinterpret_cast<unsigned char *>(0x1);
  len = 99;
  EXPECT_EQ(ARES_EBADSTR, ares_expand_string(reply + sizeof(reply), reply,
                                             (int)sizeof(reply), &s, &len));
  EXPECT_EQ(nullptr, s);
  EXPECT_EQ(0, len);
}

TEST_F(LibraryTest, DnsParseWriteInvalidArgsClearOutputs)
{
  byte               data = 0;

  ares_dns_record_t *rec = reinterpret_cast<ares_dns_record_t *>(0x1);
  EXPECT_EQ(ARES_EFORMERR, ares_dns_parse(&data, 0, 0, &rec));
  EXPECT_EQ(nullptr, rec);

  std::vector<byte> big(65536);
  rec = reinterpret_cast<ares_dns_record_t *>(0x1);
  EXPECT_EQ(ARES_EFORMERR, ares_dns_parse(big.data(), big.size(), 0, &rec));
  EXPECT_EQ(nullptr, rec);

  rec = reinterpret_cast<ares_dns_record_t *>(0x1);
  EXPECT_EQ(ARES_EFORMERR, ares_dns_parse(nullptr, 1, 0, &rec));
  EXPECT_EQ(nullptr, rec);

  unsigned char *wire     = reinterpret_cast<unsigned char *>(0x1);
  size_t         wire_len = 99;
  EXPECT_EQ(ARES_EFORMERR, ares_dns_write(nullptr, &wire, &wire_len));
  EXPECT_EQ(nullptr, wire);
  EXPECT_EQ(0, wire_len);
}

TEST_F(LibraryTest, DNSMapping) {
  ares_dns_rec_type_t types[] = {
    ARES_REC_TYPE_A,
    ARES_REC_TYPE_NS,
    ARES_REC_TYPE_CNAME,
    ARES_REC_TYPE_SOA,
    ARES_REC_TYPE_PTR,
    ARES_REC_TYPE_HINFO,
    ARES_REC_TYPE_MX,
    ARES_REC_TYPE_TXT,
    ARES_REC_TYPE_SIG,
    ARES_REC_TYPE_AAAA,
    ARES_REC_TYPE_SRV,
    ARES_REC_TYPE_NAPTR,
    ARES_REC_TYPE_OPT,
    ARES_REC_TYPE_DS,
    ARES_REC_TYPE_SSHFP,
    ARES_REC_TYPE_RRSIG,
    ARES_REC_TYPE_NSEC,
    ARES_REC_TYPE_DNSKEY,
    ARES_REC_TYPE_NSEC3,
    ARES_REC_TYPE_NSEC3PARAM,
    ARES_REC_TYPE_TLSA,
    ARES_REC_TYPE_SVCB,
    ARES_REC_TYPE_HTTPS,
    ARES_REC_TYPE_ANY,
    ARES_REC_TYPE_URI,
    ARES_REC_TYPE_CAA
  };

  for (size_t i=0; i<sizeof(types) / sizeof(*types); i++) {
    ares_dns_rec_type_t type;
    EXPECT_TRUE(ares_dns_rec_type_fromstr(&type, ares_dns_rec_type_tostr(types[i])));
    EXPECT_EQ(types[i], type);
    size_t cnt;
    const ares_dns_rr_key_t *keys = ares_dns_rr_get_keys(type, &cnt);
    for (size_t j=0; j<cnt; j++) {
      const char *name = ares_dns_rr_key_tostr(keys[j]);
      EXPECT_NE(nullptr, name);
      EXPECT_NE("UNKNOWN", std::string(name));
      EXPECT_EQ(type, ares_dns_rr_key_to_rec_type(keys[j]));
      EXPECT_NE(0, (int)ares_dns_rr_key_datatype(keys[j]));
    }
  }
}

TEST_F(LibraryTest, DNSMappingClassRoundTrip)
{
  // Every class with a mnemonic parses back from that mnemonic, so the list
  // behind ares_dns_class_fromstr() and ares_dns_class_tostr() agree.
  ares_dns_class_t classes[] = { ARES_CLASS_IN, ARES_CLASS_CHAOS,
                                 ARES_CLASS_HESIOD, ARES_CLASS_NONE,
                                 ARES_CLASS_ANY };
  for (size_t i = 0; i < sizeof(classes) / sizeof(*classes); i++) {
    ares_dns_class_t qclass;
    const char      *name = ares_dns_class_tostr(classes[i]);
    EXPECT_NE("UNKNOWN", std::string(name));
    EXPECT_TRUE(ares_dns_class_fromstr(&qclass, name));
    EXPECT_EQ(classes[i], qclass);
  }

  // A name that is not a class, or the placeholder ares_dns_class_tostr()
  // returns for a value without a mnemonic, does not parse and leaves the
  // caller's value alone.
  ares_dns_class_t qclass = ARES_CLASS_IN;
  EXPECT_FALSE(ares_dns_class_fromstr(&qclass, "NOTACLASS"));
  EXPECT_EQ(ARES_CLASS_IN, qclass);
  EXPECT_FALSE(
    ares_dns_class_fromstr(&qclass, ares_dns_class_tostr((ares_dns_class_t)2)));
  EXPECT_EQ(ARES_CLASS_IN, qclass);
  EXPECT_FALSE(ares_dns_class_fromstr(NULL, "IN"));
  EXPECT_FALSE(ares_dns_class_fromstr(&qclass, NULL));
}

// Both name lists are searched with bsearch(), so an entry out of order can't be
// found.  Walk every value the library has a name for, rather than a copy of the
// names, so that a new entry is always covered.
TEST_F(LibraryTest, DNSMappingFromStrAllNames)
{
  auto lower = [](std::string str) {
    for (char &c : str) {
      if (c >= 'A' && c <= 'Z') {
        c = (char)(c - 'A' + 'a');
      }
    }
    return str;
  };
  size_t types   = 0;
  size_t classes = 0;

  for (int i = 0; i <= ARES_REC_TYPE_RAW_RR; i++) {
    std::string name = ares_dns_rec_type_tostr((ares_dns_rec_type_t)i);
    if (name == "UNKNOWN") {
      continue;
    }
    types++;
    for (const std::string &str : { name, lower(name) }) {
      ares_dns_rec_type_t type = (ares_dns_rec_type_t)0;
      EXPECT_TRUE(ares_dns_rec_type_fromstr(&type, str.c_str())) << str;
      EXPECT_EQ(i, (int)type) << str;
    }
  }

  for (int i = 0; i <= 65535; i++) {
    std::string name = ares_dns_class_tostr((ares_dns_class_t)i);
    if (name == "UNKNOWN") {
      continue;
    }
    classes++;
    for (const std::string &str : { name, lower(name) }) {
      ares_dns_class_t qclass = (ares_dns_class_t)0;
      EXPECT_TRUE(ares_dns_class_fromstr(&qclass, str.c_str())) << str;
      EXPECT_EQ(i, (int)qclass) << str;
    }
  }

  // The walk did find names to check
  EXPECT_NE((size_t)0, types);
  EXPECT_NE((size_t)0, classes);

  // Near misses, and names sorting before the first and after the last entry
  for (const char *name : { "", "0", "AA", "AAA", "AAAAA", "NSEC3PARA",
                            "NSEC3PARAMS", "RAW", "RAW_RR ", "UR", "URIS",
                            "ZZZ", "\xff" }) {
    ares_dns_rec_type_t type   = ARES_REC_TYPE_MX;
    ares_dns_class_t    qclass = ARES_CLASS_HESIOD;
    EXPECT_FALSE(ares_dns_rec_type_fromstr(&type, name)) << name;
    EXPECT_EQ(ARES_REC_TYPE_MX, type) << name;
    EXPECT_FALSE(ares_dns_class_fromstr(&qclass, name)) << name;
    EXPECT_EQ(ARES_CLASS_HESIOD, qclass) << name;
  }
}

TEST_F(LibraryTest, DNSMappingURITargetIsString)
{
  // RFC 7553 sections 4.4 and 4.5: the target of a URI record is a URI such
  // as "ftp://ftp1.example.com/public", not a domain name, so a consumer
  // printing it must not treat it as one (e.g. append the root ".").
  EXPECT_EQ(ARES_DATATYPE_STR, ares_dns_rr_key_datatype(ARES_RR_URI_TARGET));
  // The other target fields are domain names.
  EXPECT_EQ(ARES_DATATYPE_NAME, ares_dns_rr_key_datatype(ARES_RR_SRV_TARGET));
  EXPECT_EQ(ARES_DATATYPE_NAME,
            ares_dns_rr_key_datatype(ARES_RR_NAPTR_REPLACEMENT));
}

TEST_F(LibraryTest, StrError) {
  ares_status_t status[] = {
    ARES_SUCCESS, ARES_ENODATA, ARES_EFORMERR, ARES_ESERVFAIL, ARES_ENOTFOUND,
    ARES_ENOTIMP, ARES_EREFUSED, ARES_EBADQUERY, ARES_EBADNAME, ARES_EBADFAMILY,
    ARES_EBADRESP, ARES_ECONNREFUSED, ARES_ETIMEOUT, ARES_EOF, ARES_EFILE,
    ARES_ENOMEM, ARES_EDESTRUCTION, ARES_EBADSTR, ARES_EBADFLAGS, ARES_ENONAME,
    ARES_EBADHINTS, ARES_ENOTINITIALIZED, ARES_ELOADIPHLPAPI,
    ARES_EADDRGETNETWORKPARAMS, ARES_ECANCELLED, ARES_ESERVICE, ARES_ENOSERVER
  };
  size_t i;
  const char *str = nullptr;

  for (i=0; i < sizeof(status) / sizeof(*status); i++) {
    str = ares_strerror((int)status[i]);
    EXPECT_NE(nullptr, str);
    EXPECT_NE("unknown", std::string(str));
  }

  /* unknown value */
  str = ares_strerror(0x12345678);
  EXPECT_NE(nullptr, str);
  EXPECT_EQ("unknown", std::string(str));
}

// Socket callbacks that never touch a descriptor.  Only aif_nametoindex matters
// for the test below: it reports every interface name as present, so a link
// local server with a named interface is kept without a real interface.
static ares_socket_t StubSocket(int domain, int type, int protocol,
                                void *user_data)
{
  (void)domain;
  (void)type;
  (void)protocol;
  (void)user_data;
  return ARES_SOCKET_BAD;
}

static int StubClose(ares_socket_t sock, void *user_data)
{
  (void)sock;
  (void)user_data;
  return 0;
}

static int StubSetsockopt(ares_socket_t sock, ares_socket_opt_t opt,
                          const void *val, ares_socklen_t val_size,
                          void *user_data)
{
  (void)sock;
  (void)opt;
  (void)val;
  (void)val_size;
  (void)user_data;
  return 0;
}

static int StubConnect(ares_socket_t sock, const struct sockaddr *address,
                       ares_socklen_t address_len, unsigned int flags,
                       void *user_data)
{
  (void)sock;
  (void)address;
  (void)address_len;
  (void)flags;
  (void)user_data;
  return -1;
}

static ares_ssize_t StubRecvfrom(ares_socket_t sock, void *buffer,
                                 size_t length, int flags,
                                 struct sockaddr *address,
                                 ares_socklen_t *address_len, void *user_data)
{
  (void)sock;
  (void)buffer;
  (void)length;
  (void)flags;
  (void)address;
  (void)address_len;
  (void)user_data;
  return -1;
}

static ares_ssize_t StubSendto(ares_socket_t sock, const void *buffer,
                               size_t length, int flags,
                               const struct sockaddr *address,
                               ares_socklen_t address_len, void *user_data)
{
  (void)sock;
  (void)buffer;
  (void)length;
  (void)flags;
  (void)address;
  (void)address_len;
  (void)user_data;
  return -1;
}

static unsigned int StubIfNametoindex(const char *ifname, void *user_data)
{
  (void)ifname;
  (void)user_data;
  return 7;
}

// ares_set_servers_ports_csv() accepts "-._" in common link local interface
// names, while ares_get_servers_csv() writes the server through
// ares_uri_set_host() whenever the UDP and TCP ports differ, and that function
// previously only accepted letters and digits.  The string came back NULL,
// which ares_dup() takes for an allocation failure.
TEST_F(LibraryTest, SetServersCsvLinkLocalInterfaceRoundTrip)
{
  struct ares_socket_functions_ex funcs;
  ares_channel_t                 *channel = nullptr;
  struct ares_options             opts;

  memset(&funcs, 0, sizeof(funcs));
  funcs.version         = 1;
  funcs.asocket         = StubSocket;
  funcs.aclose          = StubClose;
  funcs.asetsockopt     = StubSetsockopt;
  funcs.aconnect        = StubConnect;
  funcs.arecvfrom       = StubRecvfrom;
  funcs.asendto         = StubSendto;
  funcs.aif_nametoindex = StubIfNametoindex;

  memset(&opts, 0, sizeof(opts));
  opts.udp_port = 5353;
  opts.tcp_port = 53;
  ASSERT_EQ(
    ARES_SUCCESS,
    ares_init_options(&channel, &opts, ARES_OPT_UDP_PORT | ARES_OPT_TCP_PORT));
  ASSERT_EQ(ARES_SUCCESS,
            ares_set_socket_functions_ex(channel, &funcs, nullptr));

  /* A Linux bridge name contains a hyphen, a veth name a dot, an underscore
   * or a tilde */
  static const char *ifaces[] = { "brtest0", "br-test0", "veth_1.2",
                                  "veth~1" };
  for (size_t i = 0; i < sizeof(ifaces) / sizeof(*ifaces); i++) {
    SCOPED_TRACE(ifaces[i]);
    std::string iface    = ifaces[i];
    std::string expected = "dns://[fe80::1%" + iface + "]:5353?tcpport=53";

    EXPECT_EQ(ARES_SUCCESS, ares_set_servers_ports_csv(
                              channel, ("[fe80::1]%" + iface).c_str()));
    char *csv = ares_get_servers_csv(channel);
    ASSERT_NE(nullptr, csv);
    EXPECT_EQ(expected, std::string(csv));
    ares_free_string(csv);

    /* The written form parses back into the same server */
    EXPECT_EQ(ARES_SUCCESS,
              ares_set_servers_ports_csv(channel, expected.c_str()));
    csv = ares_get_servers_csv(channel);
    ASSERT_NE(nullptr, csv);
    EXPECT_EQ(expected, std::string(csv));
    ares_free_string(csv);

    /* and the channel can be duplicated */
    ares_channel_t *dup = nullptr;
    EXPECT_EQ(ARES_SUCCESS, ares_dup(&dup, channel));
    ASSERT_NE(nullptr, dup);
    csv = ares_get_servers_csv(dup);
    ASSERT_NE(nullptr, csv);
    EXPECT_EQ(expected, std::string(csv));
    ares_free_string(csv);
    ares_destroy(dup);
  }

  /* Fail each allocation in turn until writing the addr%iface URI host
   * succeeds; every failure must come back as NULL, not a partial string */
  bool sweep_done = false;
  for (int fail = 1; fail <= 64; fail++) {
    SetAllocFail(fail);
    char *csv = ares_get_servers_csv(channel);
    ClearFails();
    if (csv != nullptr) {
      EXPECT_EQ("dns://[fe80::1%veth~1]:5353?tcpport=53", std::string(csv));
      ares_free_string(csv);
      sweep_done = true;
      break;
    }
  }
  EXPECT_TRUE(sweep_done);

  ares_destroy(channel);
}

// The server list also accepts "\\:{}" in an interface name.  RFC 6874 section
// 2 has a URI carry those percent-encoded, so that is how the URI form writes
// and reads them.
TEST_F(LibraryTest, SetServersCsvLinkLocalInterfacePercentEncoded)
{
  struct ares_socket_functions_ex funcs;
  ares_channel_t                 *channel = nullptr;
  struct ares_options             opts;

  memset(&funcs, 0, sizeof(funcs));
  funcs.version         = 1;
  funcs.asocket         = StubSocket;
  funcs.aclose          = StubClose;
  funcs.asetsockopt     = StubSetsockopt;
  funcs.aconnect        = StubConnect;
  funcs.arecvfrom       = StubRecvfrom;
  funcs.asendto         = StubSendto;
  funcs.aif_nametoindex = StubIfNametoindex;

  memset(&opts, 0, sizeof(opts));
  opts.udp_port = 5353;
  opts.tcp_port = 53;
  ASSERT_EQ(
    ARES_SUCCESS,
    ares_init_options(&channel, &opts, ARES_OPT_UDP_PORT | ARES_OPT_TCP_PORT));
  ASSERT_EQ(ARES_SUCCESS,
            ares_set_socket_functions_ex(channel, &funcs, nullptr));

  static const struct {
    const char *iface;
    const char *encoded;
  } names[] = {
    { "eth0:1", "eth0%3A1"     },
    { "{A-B}",  "%7BA-B%7D"    },
    { "net\\1", "net%5C1"      },
    { ":\\{}",  "%3A%5C%7B%7D" }
  };

  for (size_t i = 0; i < sizeof(names) / sizeof(*names); i++) {
    SCOPED_TRACE(names[i].iface);
    std::string plain = std::string("[fe80::1]:53%") + names[i].iface;
    std::string expected =
      std::string("dns://[fe80::1%") + names[i].encoded + "]:5353?tcpport=53";

    EXPECT_EQ(ARES_SUCCESS,
              ares_set_servers_ports_csv(
                channel, (std::string("[fe80::1]%") + names[i].iface).c_str()));
    char *csv = ares_get_servers_csv(channel);
    ASSERT_NE(nullptr, csv);
    EXPECT_EQ(expected, std::string(csv));

    /* The written form parses back into the same server */
    EXPECT_EQ(ARES_SUCCESS, ares_set_servers_ports_csv(channel, csv));
    ares_free_string(csv);
    csv = ares_get_servers_csv(channel);
    ASSERT_NE(nullptr, csv);
    EXPECT_EQ(expected, std::string(csv));
    ares_free_string(csv);

    /* and the channel can be duplicated */
    ares_channel_t *dup = nullptr;
    EXPECT_EQ(ARES_SUCCESS, ares_dup(&dup, channel));
    ASSERT_NE(nullptr, dup);
    ares_destroy(dup);

    /* The name is decoded, not kept as written in the URI */
    EXPECT_EQ(
      ARES_SUCCESS,
      ares_set_servers_ports_csv(
        channel,
        (std::string("dns://[fe80::1%") + names[i].encoded + "]:53").c_str()));
    csv = ares_get_servers_csv(channel);
    ASSERT_NE(nullptr, csv);
    EXPECT_EQ(plain, std::string(csv));
    ares_free_string(csv);
  }

  /* Encoding a character doesn't make it valid: these are refused in the plain
   * syntax and could not be written back in it.  Nor is a broken escape. */
  static const char *bad[] = { "a%2Cb",   "a%20b", "a%25b", "a%5Db", "a%00b",
                               "a%C3%A9", "a%",    "a%3",   "a%3G" };
  for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
    SCOPED_TRACE(bad[i]);
    EXPECT_NE(
      ARES_SUCCESS,
      ares_set_servers_ports_csv(
        channel, (std::string("dns://[fe80::1%") + bad[i] + "]:53").c_str()));
  }

  ares_destroy(channel);
}

// Both server syntaxes must accept or refuse the same interface name, and must
// never cut an accepted name short, as the shortened name could be some other
// interface.
TEST_F(LibraryTest, SetServersCsvLinkLocalInterfaceTooLong)
{
  struct ares_socket_functions_ex funcs;
  ares_channel_t                 *channel = nullptr;

  memset(&funcs, 0, sizeof(funcs));
  funcs.version         = 1;
  funcs.asocket         = StubSocket;
  funcs.aclose          = StubClose;
  funcs.asetsockopt     = StubSetsockopt;
  funcs.aconnect        = StubConnect;
  funcs.arecvfrom       = StubRecvfrom;
  funcs.asendto         = StubSendto;
  funcs.aif_nametoindex = StubIfNametoindex;

  ASSERT_EQ(ARES_SUCCESS, ares_init(&channel));
  ASSERT_EQ(ARES_SUCCESS,
            ares_set_socket_functions_ex(channel, &funcs, nullptr));

  /* The limit applies to the name itself, not to its percent-encoded form */
  static const struct {
    const char *plain;
    const char *uri;
  } chars[] = {
    { "a", "a"   },
    { ":", "%3A" }
  };

  for (size_t i = 0; i < sizeof(chars) / sizeof(*chars); i++) {
    std::string plain = "[fe80::1]:53%";
    std::string iface;

    for (size_t len = 1; len <= 100; len++) {
      plain           += chars[i].plain;
      iface           += chars[i].uri;
      std::string uri  = "dns://[fe80::1%" + iface + "]:53";
      SCOPED_TRACE(uri);

      ASSERT_EQ(ARES_SUCCESS, ares_set_servers_ports_csv(channel, "1.2.3.4"));
      bool plain_ok =
        ares_set_servers_ports_csv(channel, plain.c_str()) == ARES_SUCCESS;
      char *csv = ares_get_servers_csv(channel);
      ASSERT_NE(nullptr, csv);
      EXPECT_EQ(plain_ok ? plain : "1.2.3.4:53", std::string(csv));
      ares_free_string(csv);

      ASSERT_EQ(ARES_SUCCESS, ares_set_servers_ports_csv(channel, "1.2.3.4"));
      bool uri_ok =
        ares_set_servers_ports_csv(channel, uri.c_str()) == ARES_SUCCESS;
      csv = ares_get_servers_csv(channel);
      ASSERT_NE(nullptr, csv);
      EXPECT_EQ(uri_ok ? plain : "1.2.3.4:53", std::string(csv));
      ares_free_string(csv);

      EXPECT_EQ(len <= 63, plain_ok);
      EXPECT_EQ(plain_ok, uri_ok);
    }
  }

  ares_destroy(channel);
}

TEST_F(LibraryTest, SetServersCsvLinkLocalDistinctInterfaces)
{
  struct ares_socket_functions_ex funcs;
  ares_channel_t                 *channel = nullptr;
  ares_channel_t                 *dup     = nullptr;
  char                           *csv     = nullptr;

  memset(&funcs, 0, sizeof(funcs));
  funcs.version         = 1;
  funcs.asocket         = StubSocket;
  funcs.aclose          = StubClose;
  funcs.asetsockopt     = StubSetsockopt;
  funcs.aconnect        = StubConnect;
  funcs.arecvfrom       = StubRecvfrom;
  funcs.asendto         = StubSendto;
  funcs.aif_nametoindex = StubIfNametoindex;

  ASSERT_EQ(ARES_SUCCESS, ares_init(&channel));
  ASSERT_EQ(ARES_SUCCESS,
            ares_set_socket_functions_ex(channel, &funcs, nullptr));

  /* Two link-local servers with the same address but different interfaces
   * are distinct next hops. */
  ASSERT_EQ(ARES_SUCCESS, ares_set_servers_csv(
                            channel, "[fe80::1]:53%eth0,[fe80::1]:53%eth1"));
  csv = ares_get_servers_csv(channel);
  ASSERT_NE(nullptr, csv);
  EXPECT_EQ("[fe80::1]:53%eth0,[fe80::1]:53%eth1", std::string(csv));
  ares_free_string(csv);

  ASSERT_EQ(ARES_SUCCESS, ares_dup(&dup, channel));
  ASSERT_NE(nullptr, dup);
  csv = ares_get_servers_csv(dup);
  ASSERT_NE(nullptr, csv);
  EXPECT_EQ("[fe80::1]:53%eth0,[fe80::1]:53%eth1", std::string(csv));
  ares_free_string(csv);

  ares_destroy(dup);

  /* Changing the interface replaces the server rather than keeping the
   * old one alongside it. */
  ASSERT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel, "[fe80::1]:53%eth1"));
  csv = ares_get_servers_csv(channel);
  ASSERT_NE(nullptr, csv);
  EXPECT_EQ("[fe80::1]:53%eth1", std::string(csv));
  ares_free_string(csv);

  ares_destroy(channel);
}

TEST_F(LibraryTest, InitOptionsFailureClearsChannel)
{
  struct ares_options opts;
  ares_channel_t     *channel = reinterpret_cast<ares_channel_t *>(0x1);

  memset(&opts, 0, sizeof(opts));
  EXPECT_NE(ARES_SUCCESS,
            ares_init_options(&channel, &opts,
                              ARES_OPT_EVENT_THREAD | ARES_OPT_SOCK_STATE_CB));
  EXPECT_EQ(nullptr, channel);
}

TEST_F(LibraryTest, UsageErrors) {
  ares_cancel(NULL);
  ares_set_socket_callback(NULL, NULL, NULL);
  ares_set_socket_configure_callback(NULL, NULL, NULL);
  ares_set_socket_functions(NULL, NULL, NULL);
  ares_destroy(NULL);
  ares_expand_name(NULL, NULL, 0, NULL, NULL);
  ares_expand_string(NULL, NULL, 0, NULL, NULL);
  ares_fds(NULL, NULL, NULL);
  ares_getaddrinfo(NULL, NULL, NULL, NULL, NULL, NULL);
  ares_gethostbyaddr(NULL, NULL, 0, 0, NULL, NULL);
  ares_getnameinfo(NULL, NULL, 0, 0, NULL, NULL);
  ares_reinit(NULL);
  ares_reinit_after_restore(NULL);
  ares_dup(NULL, NULL);
  ares_set_local_ip4(NULL, 0);
  ares_set_local_ip6(NULL, NULL);
  ares_set_local_dev(NULL, NULL);
  ares_query_dnsrec(NULL, NULL, ARES_CLASS_IN, ARES_REC_TYPE_A, NULL, NULL, NULL);
  ares_query(NULL, NULL, ARES_CLASS_IN, ARES_REC_TYPE_A, NULL, NULL);
}

TEST_F(LibraryTest, DnsWriteBinstrMultiChunk)
{
  ares_dns_record_t         *dnsrec   = NULL;
  ares_dns_record_t         *parsed   = NULL;
  ares_dns_rr_t             *rr       = NULL;
  const ares_dns_rr_t       *prr      = NULL;
  unsigned char             *wire     = NULL;
  size_t                     wire_len = 0;
  std::vector<unsigned char> p255(255, 'A');
  std::vector<unsigned char> p256(256, 'B');
  std::vector<unsigned char> p600(600);
  size_t                     i;
  bool                       sweep_done = false;

  for (i = 0; i < p600.size(); i++) {
    p600[i] = (unsigned char)(i & 0xFF);
  }

  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&dnsrec, 0x4242, ARES_FLAG_QR,
                                   ARES_OPCODE_QUERY, ARES_RCODE_NOERROR));
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(dnsrec, "txt.example.com",
                                      ARES_REC_TYPE_TXT, ARES_CLASS_IN));
  ASSERT_EQ(ARES_SUCCESS, ares_dns_record_rr_add(
                            &rr, dnsrec, ARES_SECTION_ANSWER, "txt.example.com",
                            ARES_REC_TYPE_TXT, ARES_CLASS_IN, 60));
  ASSERT_EQ(ARES_SUCCESS, ares_dns_rr_add_abin(rr, ARES_RR_TXT_DATA,
                                               (const unsigned char *)"", 0));
  ASSERT_EQ(ARES_SUCCESS, ares_dns_rr_add_abin(rr, ARES_RR_TXT_DATA,
                                               p255.data(), p255.size()));
  ASSERT_EQ(ARES_SUCCESS, ares_dns_rr_add_abin(rr, ARES_RR_TXT_DATA,
                                               p256.data(), p256.size()));
  ASSERT_EQ(ARES_SUCCESS, ares_dns_rr_add_abin(rr, ARES_RR_TXT_DATA,
                                               p600.data(), p600.size()));

  ASSERT_EQ(ARES_SUCCESS, ares_dns_write(dnsrec, &wire, &wire_len));
  ASSERT_EQ(ARES_SUCCESS, ares_dns_parse(wire, wire_len, 0, &parsed));

  prr = ares_dns_record_rr_get_const(parsed, ARES_SECTION_ANSWER, 0);
  ASSERT_NE(nullptr, prr);
  ASSERT_EQ((size_t)7, ares_dns_rr_get_abin_cnt(prr, ARES_RR_TXT_DATA));

  {
    size_t               len = 99;
    const unsigned char *out =
      ares_dns_rr_get_abin(prr, ARES_RR_TXT_DATA, 0, &len);
    EXPECT_NE(nullptr, out);
    EXPECT_EQ((size_t)0, len);
  }
  {
    size_t               len = 0;
    const unsigned char *out =
      ares_dns_rr_get_abin(prr, ARES_RR_TXT_DATA, 1, &len);
    ASSERT_EQ((size_t)255, len);
    EXPECT_EQ(0, memcmp(p255.data(), out, len));
  }
  {
    size_t               len = 0;
    const unsigned char *out =
      ares_dns_rr_get_abin(prr, ARES_RR_TXT_DATA, 2, &len);
    ASSERT_EQ((size_t)255, len);
    EXPECT_EQ(0, memcmp(p256.data(), out, len));
  }
  {
    size_t               len = 0;
    const unsigned char *out =
      ares_dns_rr_get_abin(prr, ARES_RR_TXT_DATA, 3, &len);
    ASSERT_EQ((size_t)1, len);
    EXPECT_EQ('B', out[0]);
  }
  {
    size_t               len = 0;
    const unsigned char *out =
      ares_dns_rr_get_abin(prr, ARES_RR_TXT_DATA, 4, &len);
    ASSERT_EQ((size_t)255, len);
    EXPECT_EQ(0, memcmp(p600.data(), out, len));
  }
  {
    size_t               len = 0;
    const unsigned char *out =
      ares_dns_rr_get_abin(prr, ARES_RR_TXT_DATA, 5, &len);
    ASSERT_EQ((size_t)255, len);
    EXPECT_EQ(0, memcmp(p600.data() + 255, out, len));
  }
  {
    size_t               len = 0;
    const unsigned char *out =
      ares_dns_rr_get_abin(prr, ARES_RR_TXT_DATA, 6, &len);
    ASSERT_EQ((size_t)90, len);
    EXPECT_EQ(0, memcmp(p600.data() + 510, out, len));
  }

  /* Fail each allocation in turn until ares_dns_write() succeeds, so the
   * failure paths inside the multi-chunk (> 255 octet) loop are reached */
  for (int fail = 1; fail <= 64; fail++) {
    unsigned char *fwire     = NULL;
    size_t         fwire_len = 0;
    ares_status_t  st;
    SetAllocFail(fail);
    st = ares_dns_write(dnsrec, &fwire, &fwire_len);
    ClearFails();
    if (st == ARES_SUCCESS) {
      ares_free_string(fwire);
      sweep_done = true;
      break;
    }
    EXPECT_EQ(ARES_ENOMEM, st);
    EXPECT_EQ(nullptr, fwire);
  }
  EXPECT_TRUE(sweep_done);

  ares_free_string(wire);
  ares_dns_record_destroy(parsed);
  ares_dns_record_destroy(dnsrec);
}


}  // namespace test
}  // namespace ares
