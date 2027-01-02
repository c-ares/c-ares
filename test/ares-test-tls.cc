/* MIT License
 *
 * Copyright (c) 2026 Brad House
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

/* Standalone tests for the TLS backend used by DNS-over-TLS support */

#include "ares-test.h"

extern "C" {
// Remove command-line defines of package variables for the test project...
#undef PACKAGE_NAME
#undef PACKAGE_BUGREPORT
#undef PACKAGE_STRING
#undef PACKAGE_TARNAME
// ... so we can include the library's config without symbol redefinitions.
#include "ares_private.h"
}

/* The harness requires the OpenSSL crypto backend (the peer end of the
 * socketpair is driven with OpenSSL directly), symbol visibility into the
 * library, and socketpair() (POSIX-only for now; a loopback TCP pair can
 * lift that later) */
#if defined(CARES_USE_CRYPTO) && defined(CARES_CRYPTO_OPENSSL) && \
  !defined(CARES_SYMBOL_HIDING) && !defined(_WIN32)
#  define CARES_TEST_TLS_HARNESS 1
#  include <openssl/ssl.h>
#  include <openssl/pem.h>
#  include <openssl/x509v3.h>
#  include <openssl/evp.h>
#  include <sys/socket.h>
#  include <netinet/in.h>
#  include <fcntl.h>
#  include <unistd.h>
#  include <fstream>
#  include <vector>
#endif

/* On Windows, the OpenSSL backend reads its trust anchors from the system's
 * certificate store */
#if defined(CARES_CRYPTO_OPENSSL) && !defined(CARES_SYMBOL_HIDING) && \
  defined(_WIN32)
#  define CARES_TEST_WINDOWS_ROOTS 1
#  include <openssl/x509v3.h>
#  include <wincrypt.h>
#endif

/* On macOS, it skips the system roots that the user or an administrator
 * distrusts */
#if defined(CARES_CRYPTO_OPENSSL) && !defined(CARES_SYMBOL_HIDING) && \
  defined(__APPLE__)
#  include <TargetConditionals.h>
#  if !TARGET_OS_IPHONE
#    define CARES_TEST_MACOS_ROOTS 1
#    include <Security/Security.h>
#  endif
#endif

#include <algorithm>
#include <string>
#include <vector>

namespace ares {
namespace test {

/* Splits str on sep; an empty str gives one empty element */
static std::vector<std::string> SplitString(const std::string &str, char sep)
{
  std::vector<std::string> out;
  std::string              rest  = str + sep;
  size_t                   start = 0;

  while (start < rest.size()) {
    size_t end = rest.find(sep, start);
    out.push_back(rest.substr(start, end - start));
    start = end + 1;
  }
  return out;
}

/* Returns a servers CSV string with each entry's URI query parameters sorted.
 * The order of query parameters carries no meaning (RFC 3986 section 3.4) and
 * ares_get_servers_csv() does not guarantee one, so compare CSV strings in
 * this form.  Everything else (the servers and their order, each server's
 * scheme, address and port, and every key=value pair) must still match. */
static std::string ServersCsvSortQuery(const std::string &csv)
{
  std::vector<std::string> entries = SplitString(csv, ',');
  std::string              out;

  for (size_t i = 0; i < entries.size(); i++) {
    size_t q = entries[i].find('?');

    if (i != 0) {
      out += ",";
    }
    out += entries[i].substr(0, q);
    if (q == std::string::npos) {
      continue;
    }

    std::vector<std::string> params =
      SplitString(entries[i].substr(q + 1), '&');
    std::sort(params.begin(), params.end());
    for (size_t j = 0; j < params.size(); j++) {
      out += (j == 0) ? "?" : "&";
      out += params[j];
    }
  }
  return out;
}

TEST_F(LibraryTest, TLSServersCsvSortQuery)
{
  /* Only the order of the query parameters is ignored */
  EXPECT_EQ(ServersCsvSortQuery(
              "dns+tls://1.2.3.4:853?verify=strict&hostname=one.example,"
              "5.6.7.8:53"),
            ServersCsvSortQuery(
              "dns+tls://1.2.3.4:853?hostname=one.example&verify=strict,"
              "5.6.7.8:53"));
  EXPECT_NE(ServersCsvSortQuery("dns+tls://1.2.3.4:853?hostname=one.example&"
                                "verify=strict"),
            ServersCsvSortQuery("dns+tls://1.2.3.4:853?hostname=two.example&"
                                "verify=strict"));
  EXPECT_NE(ServersCsvSortQuery("dns+tls://1.2.3.4:853?hostname=one.example&"
                                "verify=strict"),
            ServersCsvSortQuery("dns+tls://1.2.3.4:853?hostname=one.example"));
  EXPECT_NE(ServersCsvSortQuery("dns+tls://1.2.3.4:853?verify=strict"),
            ServersCsvSortQuery("dns+tls://1.2.3.4:8853?verify=strict"));
  EXPECT_NE(ServersCsvSortQuery("1.2.3.4:53,5.6.7.8:53"),
            ServersCsvSortQuery("5.6.7.8:53,1.2.3.4:53"));
}

/* dns+tls:// server configuration, public API only (all platforms) */
TEST_F(LibraryTest, TLSServerConfigCSV)
{
  ares_channel_t *channel = nullptr;
  EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));

#ifdef CARES_USE_CRYPTO
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_servers_csv(
              channel, "dns+tls://1.2.3.4?hostname=one.example&verify=strict"
                       ",dns://5.6.7.8"));

  char *csv1 = ares_get_servers_csv(channel);
  ASSERT_NE(nullptr, csv1);
  EXPECT_NE(nullptr, strstr(csv1, "dns+tls://1.2.3.4"));
  EXPECT_NE(nullptr, strstr(csv1, "hostname=one.example"));
  EXPECT_NE(nullptr, strstr(csv1, "verify=strict"));
  EXPECT_NE(nullptr, strstr(csv1, "5.6.7.8"));

  /* Emitted form re-parses to the identical canonical form, apart from the
   * order of the query parameters */
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel, csv1));
  char *csv2 = ares_get_servers_csv(channel);
  ASSERT_NE(nullptr, csv2);
  EXPECT_EQ(ServersCsvSortQuery(csv1), ServersCsvSortQuery(csv2))
    << csv1 << " vs " << csv2;
  ares_free_string(csv1);
  ares_free_string(csv2);

  /* Same ip:port with different TLS identity is a distinct server */
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_servers_csv(channel,
                                 "dns+tls://1.2.3.4?hostname=one.example"
                                 ",dns+tls://1.2.3.4?hostname=two.example"));
  char *csv3 = ares_get_servers_csv(channel);
  ASSERT_NE(nullptr, csv3);
  EXPECT_NE(nullptr, strstr(csv3, "one.example"));
  EXPECT_NE(nullptr, strstr(csv3, "two.example"));
  ares_free_string(csv3);

  /* Bad verify mode is rejected */
  EXPECT_EQ(ARES_EBADSTR,
            ares_set_servers_csv(channel, "dns+tls://1.2.3.4?verify=bogus"));

  /* verify=strict without hostname authenticates by IP (SAN iPAddress) and
   * round-trips with verify=strict preserved and no hostname */
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_servers_csv(channel, "dns+tls://1.2.3.4?verify=strict"));
  char *csvip4 = ares_get_servers_csv(channel);
  ASSERT_NE(nullptr, csvip4);
  EXPECT_STREQ("dns+tls://1.2.3.4:853?verify=strict", csvip4);
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel, csvip4));
  char *csvip4_rt = ares_get_servers_csv(channel);
  ASSERT_NE(nullptr, csvip4_rt);
  EXPECT_STREQ(csvip4, csvip4_rt);
  ares_free_string(csvip4);
  ares_free_string(csvip4_rt);

  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(
                            channel, "dns+tls://[2001:db8::1]?verify=strict"));
  char *csvip6 = ares_get_servers_csv(channel);
  ASSERT_NE(nullptr, csvip6);
  EXPECT_STREQ("dns+tls://[2001:db8::1]:853?verify=strict", csvip6);
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel, csvip6));
  char *csvip6_rt = ares_get_servers_csv(channel);
  ASSERT_NE(nullptr, csvip6_rt);
  EXPECT_STREQ(csvip6, csvip6_rt);
  ares_free_string(csvip6);
  ares_free_string(csvip6_rt);

  /* Same IP with verify=strict vs default (opportunistic) are distinct */
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_servers_csv(
              channel, "dns+tls://1.2.3.4?verify=strict,dns+tls://1.2.3.4"));
  char *csvmodes = ares_get_servers_csv(channel);
  ASSERT_NE(nullptr, csvmodes);
  EXPECT_STREQ("dns+tls://1.2.3.4:853?verify=strict,dns+tls://1.2.3.4:853",
               csvmodes);
  ares_free_string(csvmodes);

  /* Fail closed on contradictory or invalid configurations: an IP literal as
   * hostname= (forbidden as SNI; omit hostname= to verify by IP instead), and
   * opportunistic with a name (which would never be checked) */
  EXPECT_EQ(ARES_EBADSTR,
            ares_set_servers_csv(
              channel, "dns+tls://1.2.3.4?hostname=1.1.1.1&verify=strict"));
  EXPECT_EQ(
    ARES_EBADSTR,
    ares_set_servers_csv(
      channel, "dns+tls://1.2.3.4?hostname=one.example&verify=opportunistic"));

  /* Unknown or valueless parameters are rejected rather than ignored: a
   * misspelled verify= would otherwise silently fall back to the default
   * (here opportunistic) verification mode */
  EXPECT_EQ(ARES_EBADSTR,
            ares_set_servers_csv(channel, "dns+tls://1.2.3.4?verfiy=strict"));
  EXPECT_EQ(
    ARES_EBADSTR,
    ares_set_servers_csv(
      channel, "dns+tls://1.2.3.4?hostname=one.example&verify=strict&bogus=1"));
  EXPECT_EQ(ARES_EBADSTR,
            ares_set_servers_csv(
              channel, "dns+tls://1.2.3.4?hostname=one.example&verify"));
  EXPECT_EQ(ARES_EBADSTR,
            ares_set_servers_csv(channel, "dns+tls://1.2.3.4?hostname"));

  /* A fully-qualified hostname is used without its trailing dot, so it is the
   * same server as the bare name */
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_servers_csv(
              channel,
              "dns+tls://1.2.3.4?hostname=one.example.&verify=strict"
              ",dns+tls://1.2.3.4?hostname=one.example&verify=strict"));
  char *csvdot = ares_get_servers_csv(channel);
  ASSERT_NE(nullptr, csvdot);
  EXPECT_EQ(nullptr, strstr(csvdot, ","));
  EXPECT_NE(nullptr, strstr(csvdot, "hostname=one.example"));
  EXPECT_EQ(nullptr, strstr(csvdot, "one.example."));
  ares_free_string(csvdot);

  /* A leading dot, a lone dot, more than one trailing dot, and an IP literal
   * made absolute are not hostnames */
  EXPECT_EQ(ARES_EBADSTR,
            ares_set_servers_csv(channel, "dns+tls://1.2.3.4?hostname=.one"));
  EXPECT_EQ(ARES_EBADSTR,
            ares_set_servers_csv(channel, "dns+tls://1.2.3.4?hostname=."));
  EXPECT_EQ(
    ARES_EBADSTR,
    ares_set_servers_csv(channel, "dns+tls://1.2.3.4?hostname=one.example.."));
  EXPECT_EQ(ARES_EBADSTR, ares_set_servers_csv(
                            channel, "dns+tls://1.2.3.4?hostname=5.6.7.8."));

  /* Known keys match case-insensitively, and domain= is accepted (ignored) */
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_servers_csv(
              channel, "dns+tls://1.2.3.4?HOSTNAME=one.example&Verify=strict"
                       "&domain=example"));
  char *csv4 = ares_get_servers_csv(channel);
  ASSERT_NE(nullptr, csv4);
  EXPECT_NE(nullptr, strstr(csv4, "hostname=one.example"));
  EXPECT_NE(nullptr, strstr(csv4, "verify=strict"));
  ares_free_string(csv4);

  /* trust-ad=1 is also for dns+tls:// */
  const std::string trusted =
    "dns+tls://5.6.7.8:853?hostname=one.example&trust-ad=1";
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel, trusted.c_str()));
  char *csv5 = ares_get_servers_csv(channel);
  ASSERT_NE(nullptr, csv5);
  EXPECT_EQ(trusted, ServersCsvSortQuery(csv5));
  ares_free_string(csv5);
  for (const char *param : { "trust-ad", "trust-ad=", "trust-ad=0" }) {
    const std::string csv =
      std::string("dns+tls://5.6.7.8?hostname=one.example&") + param;
    EXPECT_EQ(ARES_EBADSTR, ares_set_servers_csv(channel, csv.c_str())) << csv;
  }
#else
  /* Without crypto support, TLS server configuration is rejected up front */
  EXPECT_EQ(ARES_ENOTIMP, ares_set_servers_csv(channel, "dns+tls://1.2.3.4"));
#endif

  ares_destroy(channel);
}

/* Reject unsupported parameters without changing the configured servers. */
TEST_F(LibraryTest, PlainDNSRejectsUnsupportedParameters)
{
  ares_channel_t *channel = nullptr;
  ASSERT_EQ(ARES_SUCCESS, ares_init(&channel));
  ASSERT_EQ(ARES_SUCCESS,
            ares_set_servers_csv(channel, "dns://5.6.7.8?tcpport=5353"));

  static const char * const bad[] = {
    "dns://1.2.3.4?hostname=one.example&verify=strict",
    "dns://1.2.3.4?hostname=one.example",
    "dns://1.2.3.4?verify=strict",
    "dns://1.2.3.4?Verify=strict",
    "dns://1.2.3.4?verify",
    "dns://1.2.3.4?hostname=",
    "dns://1.2.3.4?verify=strict&verify=",
    "dns://1.2.3.4?tcpport=5353&verify=strict",
    "dns://[2001:db8::1]:853?hostname=one.example",
    "9.9.9.9,dns://1.2.3.4?verify=strict",
    "dns://1.2.3.4?domain=example",
    "dns://1.2.3.4?domain",
    "dns://1.2.3.4?domain=",
    "dns://1.2.3.4?DOMAIN=example",
    "dns://1.2.3.4?%64omain=example",
    "dns://1.2.3.4?domain=example&domain",
    "9.9.9.9,dns://[2001:db8::1]?tcpport=54&domain=example"
  };
  for (const char *csv : bad) {
    EXPECT_EQ(ARES_EBADSTR, ares_set_servers_csv(channel, csv)) << csv;
    EXPECT_EQ(ARES_EBADSTR, ares_set_servers_ports_csv(channel, csv)) << csv;
    char *out = ares_get_servers_csv(channel);
    ASSERT_NE(nullptr, out);
    EXPECT_STREQ("dns://5.6.7.8:53?tcpport=5353", out) << csv;
    ares_free_string(out);
  }

  /* Other parameters of dns:// are not affected */
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_servers_csv(channel, "dns://1.2.3.4?tcpport"));

  ares_destroy(channel);
}

#ifdef CARES_USE_CRYPTO
/* hostname= must be an LDH hostname of at least two labels.  OpenSSL 4 would
 * reject the other names when the session is created, so they are rejected
 * when parsing the configuration, on every backend and version. */
TEST_F(LibraryTest, CryptoTLSReferenceNameRejected)
{
  ares_channel_t *channel = nullptr;
  ASSERT_EQ(ARES_SUCCESS, ares_init(&channel));

  std::string label64(64, 'a');
  std::string name254 = std::string(63, 'a') + "." + std::string(63, 'b') +
                        "." + std::string(63, 'c') + "." + std::string(62, 'd');
  EXPECT_EQ((size_t)254, name254.size());

  std::string bad[] = { "x",          "myresolver",         "-a.example",
                        "a-.example", "a/b.example",        "*.example.com",
                        "a..b",       label64 + ".example", name254 };
  for (size_t i = 0; i < sizeof(bad) / sizeof(*bad); i++) {
    std::string csv = "dns+tls://1.2.3.4?hostname=" + bad[i];
    EXPECT_EQ(ARES_EBADSTR, ares_set_servers_csv(channel, csv.c_str()))
      << bad[i];
  }

  /* The name is kept as given (verification is case-insensitive), less a
   * single trailing dot */
  struct {
    const char *in;
    const char *out;
  } good[] = {
    { "dot.example.com",       "hostname=dot.example.com"       },
    { "dot.example.com.",      "hostname=dot.example.com"       },
    { "Dot.Example.COM",       "hostname=Dot.Example.COM"       },
    { "a-b.example",           "hostname=a-b.example"           },
    { "xn--bcher-kva.example", "hostname=xn--bcher-kva.example" }
  };

  for (size_t i = 0; i < sizeof(good) / sizeof(*good); i++) {
    std::string csv = std::string("dns+tls://1.2.3.4?hostname=") + good[i].in;
    /* Start from a different server: an existing one with a name differing
     * only in case is the same server and would be kept as-is */
    EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel, "dns://5.6.7.8"));
    EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel, csv.c_str()))
      << good[i].in;
    char *out = ares_get_servers_csv(channel);
    ASSERT_NE(nullptr, out);
    EXPECT_NE(nullptr, strstr(out, good[i].out)) << out;
    ares_free_string(out);
  }

  ares_destroy(channel);
}

/* The legacy server getters and ares_save_options() can't represent DoT, so
 * they leave dns+tls:// servers out.  Feeding their output back in must drop
 * the DoT server, never turn it into a plaintext server at the same address. */
TEST_F(LibraryTest, TLSServerLegacyGettersOmitTLS)
{
  static const char *servers =
    "dns+tls://1.2.3.4?hostname=one.example&verify=strict,dns://5.6.7.8:5353";
  ares_channel_t *channel  = nullptr;
  ares_channel_t *channel2 = nullptr;
  char           *csv;

  ASSERT_EQ(ARES_SUCCESS, ares_init(&channel));
  ASSERT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel, servers));

  /* ares_get_servers() -> ares_set_servers() */
  struct ares_addr_node *nodes = nullptr;
  ASSERT_EQ(ARES_SUCCESS, ares_get_servers(channel, &nodes));
  ASSERT_NE(nullptr, nodes);
  EXPECT_EQ(nullptr, nodes->next);
  EXPECT_EQ(AF_INET, nodes->family);
  EXPECT_EQ(htonl(0x05060708), nodes->addr.addr4.s_addr);
  ASSERT_EQ(ARES_SUCCESS, ares_init(&channel2));
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers(channel2, nodes));
  ares_free_data(nodes);
  csv = ares_get_servers_csv(channel2);
  ASSERT_NE(nullptr, csv);
  EXPECT_EQ(nullptr, strstr(csv, "1.2.3.4"));
  EXPECT_NE(nullptr, strstr(csv, "5.6.7.8"));
  ares_free_string(csv);
  ares_destroy(channel2);
  channel2 = nullptr;

  /* ares_get_servers_ports() -> ares_set_servers_ports() */
  struct ares_addr_port_node *pnodes = nullptr;
  ASSERT_EQ(ARES_SUCCESS, ares_get_servers_ports(channel, &pnodes));
  ASSERT_NE(nullptr, pnodes);
  EXPECT_EQ(nullptr, pnodes->next);
  EXPECT_EQ(htonl(0x05060708), pnodes->addr.addr4.s_addr);
  EXPECT_EQ(5353, pnodes->udp_port);
  ASSERT_EQ(ARES_SUCCESS, ares_init(&channel2));
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_ports(channel2, pnodes));
  ares_free_data(pnodes);
  csv = ares_get_servers_csv(channel2);
  ASSERT_NE(nullptr, csv);
  EXPECT_EQ(nullptr, strstr(csv, "1.2.3.4"));
  EXPECT_NE(nullptr, strstr(csv, "5.6.7.8:5353"));
  ares_free_string(csv);
  ares_destroy(channel2);
  channel2 = nullptr;

  /* ares_save_options() -> ares_init_options() */
  struct ares_options opts;
  int                 optmask = 0;
  memset(&opts, 0, sizeof(opts));
  ASSERT_EQ(ARES_SUCCESS, ares_save_options(channel, &opts, &optmask));
  EXPECT_TRUE(optmask & ARES_OPT_SERVERS);
  ASSERT_EQ(1, opts.nservers);
  EXPECT_EQ(htonl(0x05060708), opts.servers[0].s_addr);
  ASSERT_EQ(ARES_SUCCESS, ares_init_options(&channel2, &opts, optmask));
  ares_destroy_options(&opts);
  csv = ares_get_servers_csv(channel2);
  ASSERT_NE(nullptr, csv);
  EXPECT_EQ(nullptr, strstr(csv, "1.2.3.4"));
  EXPECT_EQ(nullptr, strstr(csv, "dns+tls"));
  ares_free_string(csv);
  ares_destroy(channel2);

  ares_destroy(channel);
}

/* A dns+tls:// server with no explicit port must default to 853 (RFC 7858) and
 * never inherit the channel-wide ARES_OPT_TCP_PORT/ARES_OPT_UDP_PORT plaintext
 * ports.  Inheriting only one would also desync udp/tcp so ares_get_servers_csv
 * emits a ?tcpport= that re-parse rejects (broken round-trip). */
TEST_F(LibraryTest, DoTPortDefaults853IgnoringChannelPortOpts)
{
  ares_channel_t     *channel = nullptr;
  struct ares_options opts;
  int                 optmask = 0;

  memset(&opts, 0, sizeof(opts));
  opts.tcp_port  = 5353; /* deliberately non-853 */
  optmask       |= ARES_OPT_TCP_PORT;
  opts.udp_port  = 5354;
  optmask       |= ARES_OPT_UDP_PORT;
  ASSERT_EQ(ARES_SUCCESS, ares_init_options(&channel, &opts, optmask));

  ASSERT_EQ(
    ARES_SUCCESS,
    ares_set_servers_csv(
      channel, "dns+tls://1.1.1.1?hostname=one.one.one.one&verify=strict"));

  char *csv = ares_get_servers_csv(channel);
  ASSERT_NE(nullptr, csv);
  std::string s(csv);
  ares_free_string(csv);

  EXPECT_EQ(std::string::npos, s.find("5353"));
  EXPECT_EQ(std::string::npos, s.find("5354"));
  EXPECT_EQ(std::string::npos, s.find("tcpport"));
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel, s.c_str()));

  ares_destroy(channel);
}

/* Opt-in live tests against real public DoT resolvers.  DISABLED_ so they
 * never run (or flake) in CI -- they need outbound TCP/853 and the system
 * trust store.  Run explicitly, e.g.:
 *   arestest --gtest_also_run_disabled_tests --gtest_filter='*LiveDoT*'
 */
static void LiveDoTQuery(const char *csv)
{
  ares_channel_t *channel = nullptr;
  ASSERT_EQ(ARES_SUCCESS, ares_init(&channel));
  ASSERT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel, csv));

  HostResult result;
  ares_gethostbyname(channel, "example.com", AF_INET, HostCallback, &result);
  ProcessWork(channel, NoExtraFDs, nullptr);
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_) << "server: " << csv;
  EXPECT_FALSE(result.host_.addrs_.empty());

  ares_destroy(channel);
}

TEST_F(LibraryTest, DISABLED_LiveDoTCloudflareStrict)
{
  LiveDoTQuery("dns+tls://1.1.1.1?hostname=one.one.one.one&verify=strict");
}

TEST_F(LibraryTest, DISABLED_LiveDoTGoogleStrict)
{
  LiveDoTQuery("dns+tls://8.8.8.8?hostname=dns.google&verify=strict");
}

TEST_F(LibraryTest, DISABLED_LiveDoTQuad9Strict)
{
  LiveDoTQuery("dns+tls://9.9.9.9?hostname=dns.quad9.net&verify=strict");
}

#endif

#if defined(CARES_USE_CRYPTO) && !defined(CARES_SYMBOL_HIDING)
/* Every crypto context with an initialized backend must keep working however
 * many have been created in the process.  The OpenSSL backend used to take a
 * dynamic BIO type index per context, and OpenSSL has only ~127 of those per
 * process and never returns them, so every DoT channel after that failed with
 * ARES_ENOMEM.  Create more than that over the life of the test.
 *
 * Only a few are kept alive at once: OpenSSL before 3.6 takes three pthread
 * keys per private OSSL_LIB_CTX (released when it is freed), and musl allows
 * only 128 keys per process, so ~40 simultaneously initialized backends
 * exhaust them there.  That limit is OpenSSL's, not the leak this test is
 * for, which accumulates across destroyed contexts just the same. */
TEST_F(LibraryTest, CryptoManyContexts)
{
  static const size_t        kContexts = 130;
  static const size_t        kAlive    = 8;
  static const unsigned char notpem[]  = "not a certificate";

  for (size_t i = 0; i < kContexts; i += kAlive) {
    std::vector<ares_crypto_ctx_t *> ctxs;

    for (size_t j = i; j < i + kAlive && j < kContexts; j++) {
      ares_crypto_ctx_t *ctx = nullptr;
      ASSERT_EQ(ARES_SUCCESS, ares_crypto_ctx_init(&ctx));
      ctxs.push_back(ctx);
      /* Forces the backend to initialize (the same lazy path the first DoT
       * connection takes).  The data holds no certificate, so success of the
       * backend init shows as ARES_EBADSTR rather than ARES_ENOMEM. */
      EXPECT_EQ(ARES_EBADSTR,
                ares_tls_set_cadata(ctx, notpem, sizeof(notpem) - 1, 0))
        << "context " << j;
    }

    for (size_t j = 0; j < ctxs.size(); j++) {
      ares_crypto_ctx_destroy(ctxs[j]);
    }
  }
}

/* Crypto context API edge cases: lazily created state, argument checks, and
 * allocation failures while creating the context and its backend */
TEST_F(LibraryTest, CryptoContextAPI)
{
  static const unsigned char notpem[] = "not a certificate";
  ares_crypto_ctx_t         *ctx      = nullptr;
  int                        dummy    = 0;

  ares_crypto_ctx_destroy(nullptr);

  SetAllocFail(1);
  EXPECT_EQ(ARES_ENOMEM, ares_crypto_ctx_init(&ctx));
  ClearFails();

  ASSERT_EQ(ARES_SUCCESS, ares_crypto_ctx_init(&ctx));
  /* No backend yet: nothing to release, no session cache to consult */
  ares_crypto_thread_cleanup(ctx);
  EXPECT_EQ(nullptr, ares_tls_session_get(ctx, nullptr, nullptr));
  EXPECT_EQ(ARES_ENOTFOUND, ares_tls_session_remove(ctx, &dummy));

  /* Backend creation fails cleanly when out of memory, and is retried by the
   * next caller */
  SetAllocFail(1);
  EXPECT_EQ(ARES_ENOMEM,
            ares_tls_set_cadata(ctx, notpem, sizeof(notpem) - 1, 0));
  ClearFails();
  EXPECT_EQ(ARES_EBADSTR,
            ares_tls_set_cadata(ctx, notpem, sizeof(notpem) - 1, 0));
  EXPECT_EQ(ARES_SUCCESS, ares_tls_set_cadata(ctx, nullptr, 0, 0));
  EXPECT_EQ(ARES_EFORMERR, ares_tls_set_cadata(ctx, nullptr, 1, 0));
  EXPECT_EQ(ARES_EFORMERR, ares_tls_set_cadata(ctx, notpem, 0, 0));
  EXPECT_EQ(ARES_EFORMERR,
            ares_tls_set_cadata(ctx, nullptr, 0, ARES_TLS_CADATA_EXCLUSIVE));
  EXPECT_EQ(ARES_EFORMERR,
            ares_tls_set_cadata(ctx, notpem, sizeof(notpem) - 1, 1u << 31));
  ares_crypto_thread_cleanup(ctx);

  ares_crypto_ctx_destroy(ctx);
}
#endif

#ifdef CARES_TEST_TLS_HARNESS

/* Drives the client TLS backend over one end of a socketpair against a
 * plain OpenSSL server on the other end, through a minimal fake conn, so
 * the production BIO -> ares_conn_read()/ares_conn_write() path is
 * exercised without requiring any connection-integration code. */

class TLSHarness {
public:
  TLSHarness() = default;

  ~TLSHarness()
  {
    if (tls_ != NULL) {
      ares_tlsimp_destroy(tls_);
    }
    if (sssl_ != NULL) {
      SSL_free(sssl_);
    }
    if (sctx_ != NULL) {
      SSL_CTX_free(sctx_);
    }
    CloseFd(0);
    CloseFd(1);
    if (channel_ != NULL) {
      if (in_deferred_scope_) {
        ares_deferred_cb_leave(channel_);
      }
      ares_destroy(channel_);
    }
  }

  /* trust_ca == false leaves the generated CA out of the client store, so
   * certificate verification must fail.  max_early > 0 makes the server
   * advertise TLSv1.3 early data support in its session tickets.  ca_path
   * names a file to write the CA to before the client loads its trust
   * anchors.  flags are the ARES_FLAG_* of the channel, 0 for the defaults.
   * kind selects the names in the server certificate. */
  bool Init(bool trust_ca, unsigned int max_early = 0,
            const char *ca_path = nullptr, int flags = 0,
            TlsCertKind kind = kTlsCertValid)
  {
    struct ares_options opts = {};
    opts.flags               = flags;
    if (!pki_.Init(kind) ||
        ares_init_options(&channel_, &opts, flags != 0 ? ARES_OPT_FLAGS : 0) !=
          ARES_SUCCESS) {
      return false;
    }

    if (ca_path != nullptr) {
      std::ofstream ca(ca_path);
      ca << pki_.CaPEM();
      ca.close();
      if (!ca) {
        return false;
      }
    }

    /* The fake conn is driven directly rather than through a library entry
     * point, so hold the deferred-callback scope those entry points would
     * (connection state notifications are queued within one) for the
     * harness lifetime. */
    ares_deferred_cb_enter(channel_);
    in_deferred_scope_ = true;

    if (trust_ca) {
      std::string pem = pki_.CaPEM();
      if (ares_tls_set_cadata(channel_->crypto_ctx,
                              (const unsigned char *)pem.data(), pem.size(),
                              0) != ARES_SUCCESS) {
        return false;
      }
    }

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv_) != 0) {
      return false;
    }
    if (fcntl(sv_[0], F_SETFL, O_NONBLOCK) != 0 ||
        fcntl(sv_[1], F_SETFL, O_NONBLOCK) != 0) {
      return false;
    }

    /* Minimal fake server/conn: everything ares_conn_read()/
     * ares_conn_write() and the session-cache key derivation consult */
    memset(&server_, 0, sizeof(server_));
    server_.channel                = channel_;
    server_.addr.family            = AF_INET;
    server_.addr.addr.addr4.s_addr = htonl(0x7f000001); /* 127.0.0.1 */
    server_.udp_port               = 853;
    server_.tcp_port               = 853;
    server_.tls.use_tls            = ARES_TRUE;
    /* Match the kMockDoTHostname SAN generated by pki_.Init(). */
    ares_strcpy(server_.tls.hostname, kMockDoTHostname,
                sizeof(server_.tls.hostname));
    server_.tls.verify = ARES_TLS_VERIFY_STRICT;

    memset(&conn_, 0, sizeof(conn_));
    conn_.server = &server_;
    conn_.port   = server_.tcp_port;
    conn_.fd     = sv_[0];
    conn_.flags  = (ares_conn_flags_t)(ARES_CONN_FLAG_TCP | ARES_CONN_FLAG_TLS);
    conn_.state_flags = ARES_CONN_STATE_CONNECTED;

    if (ares_tls_create(&tls_, channel_->crypto_ctx, &conn_) != ARES_SUCCESS) {
      return false;
    }
    conn_.tls = tls_;

    /* Plain OpenSSL server on the other end of the pair */
    sctx_ = pki_.NewServerCtx(max_early);
    if (sctx_ == NULL) {
      return false;
    }
    return AttachServerSsl();
  }

  bool AttachServerSsl(void)
  {
    sssl_ = SSL_new(sctx_);
    if (sssl_ == NULL) {
      return false;
    }
    if (SSL_set_fd(sssl_, sv_[1]) != 1) {
      return false;
    }
    SSL_set_accept_state(sssl_);
    return true;
  }

  /* Tear down the client TLS session, server SSL and socketpair -- keeping
   * the channel, certificates and (optionally) the server ctx -- then
   * create a fresh connection to exercise session resumption.  A fresh
   * server ctx has new session-ticket keys, so a cached client session
   * presented to it cannot resume (used to force early-data rejection). */
  bool Reconnect(bool fresh_server_ctx, unsigned int max_early = 0)
  {
    if (tls_ != NULL) {
      /* Close gracefully: an SSL freed without shutdown is treated as a
       * bad connection by OpenSSL and its session is evicted from the
       * cache, which would defeat the resumption this exercises */
      if (ares_tlsimp_get_state(tls_) == ARES_TLS_STATE_ESTABLISHED) {
        (void)ares_tlsimp_shutdown(tls_);
      }
      ares_tlsimp_destroy(tls_);
      tls_      = nullptr;
      conn_.tls = nullptr;
    }
    if (sssl_ != NULL) {
      SSL_free(sssl_);
      sssl_ = nullptr;
    }
    CloseFd(0);
    CloseFd(1);
    srv_done_ = false;
    srv_fail_ = false;

    if (fresh_server_ctx) {
      SSL_CTX_free(sctx_);
      sctx_ = pki_.NewServerCtx(max_early);
      if (sctx_ == NULL) {
        return false;
      }
    }

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv_) != 0) {
      return false;
    }
    if (fcntl(sv_[0], F_SETFL, O_NONBLOCK) != 0 ||
        fcntl(sv_[1], F_SETFL, O_NONBLOCK) != 0) {
      return false;
    }
    conn_.fd = sv_[0];

    if (ares_tls_create(&tls_, channel_->crypto_ctx, &conn_) != ARES_SUCCESS) {
      return false;
    }
    conn_.tls = tls_;
    return AttachServerSsl();
  }

  /* Complete the handshake, then have the server send one byte so the client
   * processes the TLS 1.3 session tickets and caches a session */
  bool PrimeSession()
  {
    unsigned char m[] = { 't' };
    unsigned char rbuf[16];
    size_t        rlen = sizeof(rbuf);

    return PumpHandshake() == ARES_CONN_ERR_SUCCESS &&
           ServerWrite(m, sizeof(m)) &&
           ClientRead(rbuf, &rlen) == ARES_CONN_ERR_SUCCESS &&
           ares_tls_session_get(channel_->crypto_ctx, &conn_, nullptr) !=
             nullptr;
  }

  /* Cache the cached session again with another expiry */
  bool SetSessionExpire(const ares_timeval_t *expire)
  {
    SSL_SESSION *sess = static_cast<SSL_SESSION *>(
      ares_tls_session_get(channel_->crypto_ctx, &conn_, nullptr));

    if (sess == NULL || SSL_SESSION_up_ref(sess) != 1) {
      return false;
    }
    if (ares_tls_session_insert(channel_->crypto_ctx, &conn_, sess, expire) !=
        ARES_SUCCESS) {
      SSL_SESSION_free(sess);
      return false;
    }
    return true;
  }

  /* Move the notAfter of the certificate kept in the cached session into the
   * past.  The server's own copy is a separate object and stays valid. */
  bool ExpireSessionCert()
  {
    SSL_SESSION *sess = static_cast<SSL_SESSION *>(
      ares_tls_session_get(channel_->crypto_ctx, &conn_, nullptr));
    X509 *cert =
      sess == NULL ? NULL : const_cast<X509 *>(SSL_SESSION_get0_peer(sess));

    return cert != NULL &&
           X509_gmtime_adj(X509_getm_notAfter(cert), -60) != NULL;
  }

  /* Pump both ends until established or client-side failure.  Returns the
   * last client status. */
  ares_conn_err_t PumpHandshake()
  {
    ares_conn_err_t cerr = ARES_CONN_ERR_WOULDBLOCK;
    int             i;

    for (i = 0; i < 100; i++) {
      if (ares_tlsimp_get_state(tls_) != ARES_TLS_STATE_ESTABLISHED) {
        cerr = ares_tlsimp_connect(tls_);
        if (cerr != ARES_CONN_ERR_SUCCESS && cerr != ARES_CONN_ERR_WOULDBLOCK) {
          return cerr;
        }
      }
      if (!srv_done_) {
        int rv = SSL_accept(sssl_);
        if (rv == 1) {
          srv_done_ = true;
        } else {
          int err = SSL_get_error(sssl_, rv);
          if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            /* Server handshake failed (e.g. client sent a fatal alert);
             * keep pumping so the client surfaces its own error */
            srv_fail_ = true;
          }
        }
      }
      if (srv_done_ &&
          ares_tlsimp_get_state(tls_) == ARES_TLS_STATE_ESTABLISHED) {
        return ARES_CONN_ERR_SUCCESS;
      }
    }
    return ARES_CONN_ERR_CONNTIMEDOUT;
  }

  bool ServerRead(unsigned char *buf, size_t buf_len, size_t *read_len)
  {
    int i;
    for (i = 0; i < 100; i++) {
      int rv = SSL_read_ex(sssl_, buf, buf_len, read_len);
      if (rv == 1) {
        return true;
      }
      int err = SSL_get_error(sssl_, rv);
      if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
        return false;
      }
    }
    return false;
  }

  bool ServerWrite(const unsigned char *buf, size_t len)
  {
    size_t written = 0;
    int    i;
    for (i = 0; i < 100; i++) {
      int rv = SSL_write_ex(sssl_, buf, len, &written);
      if (rv == 1) {
        return written == len;
      }
      int err = SSL_get_error(sssl_, rv);
      if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
        return false;
      }
    }
    return false;
  }

  /* Send count TLS 1.2 HelloRequest messages to the client, one per record.
   * They are not encrypted during the handshake, so any peer can send them.
   * Returns the number of bytes sent, 0 on failure. */
  size_t ServerSendHelloRequests(size_t count)
  {
    static const unsigned char rec[] = { 22, 3, 3, 0, 4, 0, 0, 0, 0 };
    std::vector<unsigned char> data;
    for (size_t i = 0; i < count; i++) {
      data.insert(data.end(), rec, rec + sizeof(rec));
    }
    if (send(sv_[1], data.data(), data.size(), 0) != (ssize_t)data.size()) {
      return 0;
    }
    return data.size();
  }

  /* Have the server send count additional session tickets, one per record */
  bool ServerSendTickets(size_t count)
  {
    size_t i;
    for (i = 0; i < count; i++) {
      if (SSL_new_session_ticket(sssl_) != 1 || SSL_do_handshake(sssl_) != 1) {
        return false;
      }
    }
    return true;
  }

  ares_conn_err_t ClientRead(unsigned char *buf, size_t *len)
  {
    size_t          want = *len;
    ares_conn_err_t err  = ARES_CONN_ERR_WOULDBLOCK;
    int             i;
    for (i = 0; i < 100; i++) {
      *len = want;
      err  = ares_tlsimp_read(tls_, buf, len);
      if (err != ARES_CONN_ERR_WOULDBLOCK) {
        return err;
      }
    }
    return err;
  }

  /* Read whatever is currently decryptable server-side, appending to out.
   * Returns false on a hard error. */
  bool DrainServer(std::string *out)
  {
    int i;
    for (i = 0; i < 100; i++) {
      unsigned char buf[4096];
      size_t        rb = 0;
      int           rv = SSL_read_ex(sssl_, buf, sizeof(buf), &rb);
      if (rv == 1) {
        out->append(reinterpret_cast<char *>(buf), rb);
        continue;
      }
      int err = SSL_get_error(sssl_, rv);
      return err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE;
    }
    return true;
  }

  /* Pump an early-data handshake: the client has already called
   * ares_tlsimp_earlydata_write().  The server consumes the early-data
   * phase with SSL_read_early_data() until FINISH while the client
   * completes the handshake.  Early data the server actually accepted
   * (none, when it rejects 0-RTT) is appended to early. */
  ares_conn_err_t PumpEarlyHandshake(std::string *early)
  {
    bool finish = false;
    int  i;

    for (i = 0; i < 200; i++) {
      if (ares_tlsimp_get_state(tls_) != ARES_TLS_STATE_ESTABLISHED) {
        ares_conn_err_t cerr = ares_tlsimp_connect(tls_);
        if (cerr != ARES_CONN_ERR_SUCCESS && cerr != ARES_CONN_ERR_WOULDBLOCK) {
          return cerr;
        }
      }
      if (!finish) {
        unsigned char buf[512];
        size_t        rb = 0;
        int           rv = SSL_read_early_data(sssl_, buf, sizeof(buf), &rb);
        if (rv == SSL_READ_EARLY_DATA_SUCCESS) {
          early->append(reinterpret_cast<char *>(buf), rb);
        } else if (rv == SSL_READ_EARLY_DATA_FINISH) {
          finish    = true;
          srv_done_ = true;
        } else {
          int err = SSL_get_error(sssl_, rv);
          if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            srv_fail_ = true;
          }
        }
      }
      if (finish && ares_tlsimp_get_state(tls_) == ARES_TLS_STATE_ESTABLISHED) {
        return ARES_CONN_ERR_SUCCESS;
      }
    }
    return ARES_CONN_ERR_CONNTIMEDOUT;
  }

  void CloseFd(int idx)
  {
    if (sv_[idx] != -1) {
      close(sv_[idx]);
      sv_[idx] = -1;
    }
  }

  ares_channel_t *channel_           = nullptr;
  bool            in_deferred_scope_ = false;
  ares_tls_t     *tls_               = nullptr;
  ares_server_t   server_;
  ares_conn_t     conn_;
  int             sv_[2]    = { -1, -1 };
  SSL_CTX        *sctx_     = nullptr;
  SSL            *sssl_     = nullptr;
  bool            srv_done_ = false;
  bool            srv_fail_ = false;
  TlsTestPki      pki_;
};

/* The harness must be compiled against the headers of the OpenSSL it links.
 * A generic include prefix (e.g. /opt/homebrew/include from another
 * dependency) shadowing the selected OpenSSL's include directory would
 * silently mix one major version's headers with another's library. */
TEST_F(LibraryTest, CryptoTLSHeadersMatchLibrary)
{
  EXPECT_EQ((unsigned int)OPENSSL_VERSION_MAJOR, OPENSSL_version_major());
}

TEST_F(LibraryTest, CryptoTLSHandshakeIO)
{
  TLSHarness h;
  ASSERT_TRUE(h.Init(true));

  EXPECT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpHandshake());
  EXPECT_EQ(ARES_TLS_STATE_ESTABLISHED, ares_tlsimp_get_state(h.tls_));

  /* client -> server (TCP-framed DNS shape, but the layer is opaque bytes) */
  unsigned char query[] = { 0x00, 0x05, 'h', 'e', 'l', 'l', 'o' };
  size_t        wlen    = sizeof(query);
  EXPECT_EQ(ARES_CONN_ERR_SUCCESS, ares_tlsimp_write(h.tls_, query, &wlen));
  EXPECT_EQ(sizeof(query), wlen);

  unsigned char sbuf[64];
  size_t        sread = 0;
  ASSERT_TRUE(h.ServerRead(sbuf, sizeof(sbuf), &sread));
  ASSERT_EQ(sizeof(query), sread);
  EXPECT_EQ(0, memcmp(query, sbuf, sread));

  /* server -> client */
  unsigned char resp[] = { 0x00, 0x03, 'a', 'c', 'k' };
  ASSERT_TRUE(h.ServerWrite(resp, sizeof(resp)));

  unsigned char cbuf[64];
  size_t        clen = sizeof(cbuf);
  EXPECT_EQ(ARES_CONN_ERR_SUCCESS, h.ClientRead(cbuf, &clen));
  ASSERT_EQ(sizeof(resp), clen);
  EXPECT_EQ(0, memcmp(resp, cbuf, clen));

  /* graceful shutdown */
  EXPECT_EQ(ARES_CONN_ERR_SUCCESS, ares_tlsimp_shutdown(h.tls_));
  EXPECT_EQ(ARES_TLS_STATE_DISCONNECTED, ares_tlsimp_get_state(h.tls_));
}

TEST_F(LibraryTest, CryptoTLSVerifyFail)
{
  TLSHarness h;
  /* CA not trusted by the client: certificate verification must fail and
   * the connection must not silently proceed (strict by default) */
  ASSERT_TRUE(h.Init(false));

  /* Certificate verification failures surface distinguishably from
   * transport errors */
  EXPECT_EQ(ARES_CONN_ERR_SECURITY, h.PumpHandshake());
  EXPECT_EQ(ARES_TLS_STATE_ERROR, ares_tlsimp_get_state(h.tls_));
}

/* Every cipher suite the client offers has forward secrecy and authenticated
 * encryption (RFC 9325 sections 4.1 and 4.2) */
TEST_F(LibraryTest, CryptoTLSOfferedCiphers)
{
  TLSHarness h;
  size_t     tls12 = 0;
  ASSERT_TRUE(h.Init(true));
  ASSERT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpHandshake());

  const STACK_OF(SSL_CIPHER) *ciphers = SSL_get_client_ciphers(h.sssl_);
  ASSERT_NE(nullptr, ciphers);
  for (int i = 0; i < sk_SSL_CIPHER_num(ciphers); i++) {
    const SSL_CIPHER *c  = sk_SSL_CIPHER_value(ciphers, i);
    int               kx = SSL_CIPHER_get_kx_nid(c);
    EXPECT_EQ(1, SSL_CIPHER_is_aead(c)) << SSL_CIPHER_get_name(c);
    /* TLS 1.3 suites don't name a key exchange */
    EXPECT_TRUE(kx == NID_kx_ecdhe || kx == NID_kx_any)
      << SSL_CIPHER_get_name(c);
    if (kx == NID_kx_ecdhe) {
      tls12++;
    }
  }
  EXPECT_LT((size_t)0, tls12);
}

/* A TLS 1.2 server is still reachable with a recommended suite, but not when
 * it only supports a CBC suite */
TEST_F(LibraryTest, CryptoTLS12Ciphers)
{
  {
    TLSHarness h;
    ASSERT_TRUE(h.Init(true));
    ASSERT_EQ(1, SSL_set_max_proto_version(h.sssl_, TLS1_2_VERSION));
    ASSERT_EQ(1, SSL_set_cipher_list(h.sssl_, "ECDHE-ECDSA-AES128-GCM-SHA256"));
    EXPECT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpHandshake());
  }
  {
    TLSHarness h;
    ASSERT_TRUE(h.Init(true));
    ASSERT_EQ(1, SSL_set_max_proto_version(h.sssl_, TLS1_2_VERSION));
    ASSERT_EQ(1, SSL_set_cipher_list(h.sssl_, "ECDHE-ECDSA-AES128-SHA"));
    EXPECT_NE(ARES_CONN_ERR_SUCCESS, h.PumpHandshake());
    EXPECT_EQ(ARES_TLS_STATE_ERROR, ares_tlsimp_get_state(h.tls_));
  }
}

TEST_F(LibraryTest, CryptoTLSWantFlags)
{
  TLSHarness h;
  ASSERT_TRUE(h.Init(true));

  /* First connect: ClientHello flushed, handshake now needs the server's
   * reply, so progressing requires a readable socket for either logical
   * operation */
  EXPECT_EQ(ARES_CONN_ERR_WOULDBLOCK, ares_tlsimp_connect(h.tls_));
  EXPECT_EQ(
    (unsigned int)(ARES_TLS_SF_READ_WANTREAD | ARES_TLS_SF_WRITE_WANTREAD),
    (unsigned int)ares_tlsimp_get_stateflag(h.tls_));

  EXPECT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpHandshake());

  /* Established, nothing pending: read wants a readable socket, and the
   * write direction is unaffected */
  unsigned char b[16];
  size_t        blen = sizeof(b);
  EXPECT_EQ(ARES_CONN_ERR_WOULDBLOCK, ares_tlsimp_read(h.tls_, b, &blen));
  EXPECT_EQ((unsigned int)ARES_TLS_SF_READ_WANTREAD,
            (unsigned int)ares_tlsimp_get_stateflag(h.tls_) &
              (unsigned int)ARES_TLS_SF_READ);
  EXPECT_EQ(0, (unsigned int)ares_tlsimp_get_stateflag(h.tls_) &
                 (unsigned int)ARES_TLS_SF_WRITE);

  /* Flood the socketpair until the kernel buffer fills: write must report
   * it wants a writable socket */
  {
    static unsigned char big[4096];
    ares_conn_err_t      werr = ARES_CONN_ERR_SUCCESS;
    int                  i;
    memset(big, 'x', sizeof(big));
    for (i = 0; i < 1000; i++) {
      size_t wl = sizeof(big);
      werr      = ares_tlsimp_write(h.tls_, big, &wl);
      if (werr != ARES_CONN_ERR_SUCCESS) {
        break;
      }
    }
    EXPECT_EQ(ARES_CONN_ERR_WOULDBLOCK, werr);
    EXPECT_TRUE((unsigned int)ares_tlsimp_get_stateflag(h.tls_) &
                (unsigned int)ARES_TLS_SF_WRITE_WANTWRITE);
  }
}

/* Fill the client socket's send buffer with raw bytes so the next TLS
 * write blocks.  (What is written is garbage to the peer; these tests only
 * look at the client side.) */
static void TlsTestFillSendBuffer(int fd)
{
  unsigned char junk[4096];
  int           i;

  memset(junk, 0, sizeof(junk));
  for (i = 0; i < 100000; i++) {
    if (write(fd, junk, sizeof(junk)) < 0) {
      break;
    }
  }
}

/* A handshake that can't write its ClientHello reports WOULDBLOCK and wants
 * the socket writable, for both logical directions */
TEST_F(LibraryTest, CryptoTLSConnectWantWrite)
{
  TLSHarness h;
  ASSERT_TRUE(h.Init(true));

  TlsTestFillSendBuffer(h.sv_[0]);
  EXPECT_EQ(ARES_CONN_ERR_WOULDBLOCK, ares_tlsimp_connect(h.tls_));
  unsigned int sf = (unsigned int)ares_tlsimp_get_stateflag(h.tls_);
  EXPECT_TRUE(sf & (unsigned int)ARES_TLS_SF_READ_WANTWRITE);
  EXPECT_TRUE(sf & (unsigned int)ARES_TLS_SF_WRITE_WANTWRITE);
}

/* Without verification, a handshake that fails for a protocol reason (the
 * peer isn't speaking TLS) is a transport failure, never a security one */
TEST_F(LibraryTest, CryptoTLSConnectProtocolError)
{
  TLSHarness h;
  ASSERT_TRUE(h.Init(true));
  h.server_.tls.verify = ARES_TLS_VERIFY_OPPORTUNISTIC;
  ASSERT_TRUE(h.Reconnect(false));

  static const char notls[] = "SSH-2.0-not-a-tls-server\r\n";
  ASSERT_EQ((ssize_t)(sizeof(notls) - 1),
            write(h.sv_[1], notls, sizeof(notls) - 1));

  ares_conn_err_t err = ARES_CONN_ERR_WOULDBLOCK;
  for (int i = 0; i < 100 && err == ARES_CONN_ERR_WOULDBLOCK; i++) {
    err = ares_tlsimp_connect(h.tls_);
  }
  EXPECT_EQ(ARES_CONN_ERR_CONNRESET, err);
  EXPECT_EQ(ARES_TLS_STATE_ERROR, ares_tlsimp_get_state(h.tls_));
}

/* close_notify that can't be written yet reports WOULDBLOCK; once the peer
 * is gone the retry finishes instead of blocking again (OpenSSL 4 reports the
 * failed write, OpenSSL 3 considers the shutdown done) */
TEST_F(LibraryTest, CryptoTLSShutdownBlockedThenFails)
{
  TLSHarness h;
  ASSERT_TRUE(h.Init(true));
  EXPECT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpHandshake());

  TlsTestFillSendBuffer(h.sv_[0]);
  EXPECT_EQ(ARES_CONN_ERR_WOULDBLOCK, ares_tlsimp_shutdown(h.tls_));
  EXPECT_TRUE((unsigned int)ares_tlsimp_get_stateflag(h.tls_) &
              (unsigned int)ARES_TLS_SF_WRITE_WANTWRITE);

  h.CloseFd(1);
  ares_conn_err_t err = ares_tlsimp_shutdown(h.tls_);
  EXPECT_NE(ARES_CONN_ERR_WOULDBLOCK, err);
  EXPECT_EQ(err == ARES_CONN_ERR_SUCCESS ? ARES_TLS_STATE_DISCONNECTED
                                         : ARES_TLS_STATE_ERROR,
            ares_tlsimp_get_state(h.tls_));
}

/* Writing to a peer that has gone away is a hard error, reported by the
 * write that hits it (OpenSSL 3.2 to 3.6 would report it as successful if the
 * transport BIO reported the failure as 0 rather than -1) */
TEST_F(LibraryTest, CryptoTLSWritePeerGone)
{
  TLSHarness h;
  ASSERT_TRUE(h.Init(true));
  EXPECT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpHandshake());

  h.CloseFd(1);
  unsigned char   q[] = { 0x00, 0x01, 'x' };
  size_t          ql  = sizeof(q);
  ares_conn_err_t err = ares_tlsimp_write(h.tls_, q, &ql);
  EXPECT_NE(ARES_CONN_ERR_SUCCESS, err);
  EXPECT_NE(ARES_CONN_ERR_WOULDBLOCK, err);
  EXPECT_EQ(ARES_TLS_STATE_ERROR, ares_tlsimp_get_state(h.tls_));
}

/* Out of memory creating a TLS session fails cleanly */
TEST_F(LibraryTest, CryptoTLSCreateNoMemory)
{
  TLSHarness  h;
  ares_tls_t *tls = nullptr;
  ASSERT_TRUE(h.Init(true));

  SetAllocFail(1);
  EXPECT_EQ(ARES_ENOMEM,
            ares_tls_create(&tls, h.channel_->crypto_ctx, &h.conn_));
  ClearFails();
  EXPECT_EQ(nullptr, tls);
}

TEST_F(LibraryTest, CryptoTLSInterpretEvents)
{
  TLSHarness h;
  ASSERT_TRUE(h.Init(true));

  /* Register the fake conn the same way the production register path does,
   * so ares_conn_from_fd() resolves it */
  ares_llist_t *l = ares_llist_create(NULL);
  ASSERT_NE(nullptr, l);
  ares_llist_node_t *node = ares_llist_insert_last(l, &h.conn_);
  ASSERT_NE(nullptr, node);
  ASSERT_TRUE(
    ares_htable_asvp_insert(h.channel_->connnode_by_socket, h.conn_.fd, node));

  ares_fd_events_t ev;

  /* Handshake blocked wanting read: a readable fd maps to both logical
   * read and write events; a writable fd maps to nothing */
  EXPECT_EQ(ARES_CONN_ERR_WOULDBLOCK, ares_tlsimp_connect(h.tls_));

  ev.fd     = h.conn_.fd;
  ev.events = ARES_FD_EVENT_READ;
  EXPECT_EQ((unsigned int)(ARES_FD_EVENT_READ | ARES_FD_EVENT_WRITE),
            ares_conn_tls_interpret_fd_event(h.channel_, &ev));

  /* A writable fd while the handshake wants read maps to no events */
  ev.events = ARES_FD_EVENT_WRITE;
  EXPECT_EQ((unsigned int)ARES_FD_EVENT_NONE,
            ares_conn_tls_interpret_fd_event(h.channel_, &ev));

  /* No events and a bad fd pass through untouched */
  ev.events = ARES_FD_EVENT_NONE;
  EXPECT_EQ((unsigned int)ARES_FD_EVENT_NONE,
            ares_conn_tls_interpret_fd_event(h.channel_, &ev));
  ev.fd     = ARES_SOCKET_BAD;
  ev.events = ARES_FD_EVENT_WRITE;
  EXPECT_EQ((unsigned int)ARES_FD_EVENT_WRITE,
            ares_conn_tls_interpret_fd_event(h.channel_, &ev));

  /* Unknown fd: no TLS connection involved, events apply as-is */
  ev.fd     = h.sv_[1];
  ev.events = ARES_FD_EVENT_WRITE;
  EXPECT_EQ((unsigned int)ARES_FD_EVENT_WRITE,
            ares_conn_tls_interpret_fd_event(h.channel_, &ev));

  /* Non-TLS conn: same as-is contract */
  h.conn_.flags = ARES_CONN_FLAG_TCP;
  ev.fd         = h.conn_.fd;
  ev.events     = ARES_FD_EVENT_WRITE;
  EXPECT_EQ((unsigned int)ARES_FD_EVENT_WRITE,
            ares_conn_tls_interpret_fd_event(h.channel_, &ev));
  h.conn_.flags = (ares_conn_flags_t)(ARES_CONN_FLAG_TCP | ARES_CONN_FLAG_TLS);

  /* Deregister before the channel is destroyed (ares_destroy() asserts the
   * table is empty) */
  ares_htable_asvp_remove(h.channel_->connnode_by_socket, h.conn_.fd);
  ares_llist_destroy(l);
}

TEST_F(LibraryTest, CryptoTLSMidHandshakeClose)
{
  TLSHarness h;
  ASSERT_TRUE(h.Init(true));

  /* ClientHello is out, then the peer vanishes before replying: the
   * handshake must surface a hard error, not spin */
  EXPECT_EQ(ARES_CONN_ERR_WOULDBLOCK, ares_tlsimp_connect(h.tls_));
  h.CloseFd(1);

  ares_conn_err_t err = ARES_CONN_ERR_WOULDBLOCK;
  for (int i = 0; i < 100 && err == ARES_CONN_ERR_WOULDBLOCK; i++) {
    err = ares_tlsimp_connect(h.tls_);
  }
  EXPECT_NE(ARES_CONN_ERR_SUCCESS, err);
  EXPECT_NE(ARES_CONN_ERR_WOULDBLOCK, err);
  EXPECT_EQ(ARES_TLS_STATE_ERROR, ares_tlsimp_get_state(h.tls_));
}

TEST_F(LibraryTest, CryptoTLSPartialWrites)
{
  TLSHarness h;
  ASSERT_TRUE(h.Init(true));
  EXPECT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpHandshake());

  /* Send a large patterned stream with the server draining only when the
   * client blocks: exercises WOULDBLOCK-and-retry and partial-write
   * accounting.  Every byte reported written must arrive exactly once, in
   * order. */
  std::string   received;
  size_t        total_sent = 0;
  unsigned char chunk[4096];
  bool          blocked = false;

  for (int c = 0; c < 64; c++) {
    size_t j;
    size_t off = 0;
    int    guard;

    for (j = 0; j < sizeof(chunk); j++) {
      chunk[j] = (unsigned char)((total_sent + j) & 0xFF);
    }
    for (guard = 0; guard < 1000 && off < sizeof(chunk); guard++) {
      size_t          wl  = sizeof(chunk) - off;
      ares_conn_err_t err = ares_tlsimp_write(h.tls_, chunk + off, &wl);
      if (err == ARES_CONN_ERR_SUCCESS) {
        off        += wl;
        total_sent += wl;
        continue;
      }
      ASSERT_EQ(ARES_CONN_ERR_WOULDBLOCK, err);
      blocked = true;
      ASSERT_TRUE(h.DrainServer(&received));
    }
    ASSERT_EQ(sizeof(chunk), off);
  }
  EXPECT_TRUE(blocked);

  for (int guard = 0; guard < 1000 && received.size() < total_sent; guard++) {
    ASSERT_TRUE(h.DrainServer(&received));
  }
  ASSERT_EQ(total_sent, received.size());
  for (size_t i = 0; i < received.size(); i++) {
    ASSERT_EQ((char)(i & 0xFF), received[i]) << "corruption at offset " << i;
  }
}

/* A flush that leaves data queued on an established session must arm the
 * write event even when TLS set no want-flag.  With partial writes enabled an
 * SSL_write() returns once one record is out, so a flush of more than one
 * record's worth writes part of it and succeeds.  Nothing else would send the
 * rest: no want-flag remaps a socket event to a logical write. */
TEST_F(LibraryTest, CryptoTLSFlushPartialWriteArmsWrite)
{
  TLSHarness h;
  ASSERT_TRUE(h.Init(true));
  ASSERT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpHandshake());

  /* Room in the socket for every record, so each SSL_write() completes one
   * record and none blocks (the default AF_UNIX buffer can be smaller than a
   * record) */
  int sndbuf = 256 * 1024;
  ASSERT_EQ(
    0, setsockopt(h.sv_[0], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)));

  h.conn_.out_buf = ares_buf_create();
  ASSERT_NE(nullptr, h.conn_.out_buf);
  std::string data(40000, 'x');
  ASSERT_EQ(ARES_SUCCESS,
            ares_buf_append(h.conn_.out_buf, (const unsigned char *)data.data(),
                            data.size()));

  EXPECT_EQ(ARES_SUCCESS, ares_conn_flush(&h.conn_));
  size_t remaining = ares_buf_len(h.conn_.out_buf);
  EXPECT_LT(remaining, data.size());
  EXPECT_GT(remaining, (size_t)0);
  EXPECT_EQ(0U, (unsigned int)ares_tlsimp_get_stateflag(h.tls_) &
                  (unsigned int)ARES_TLS_SF_WRITE);
  EXPECT_TRUE(h.conn_.state_flags & ARES_CONN_STATE_WRITE);

  ares_buf_destroy(h.conn_.out_buf);
  h.conn_.out_buf = nullptr;
}

/* Also pins that the session-cache key includes the effective verify mode, so
 * an unauthenticated (opportunistic) session is never resumed by a strict
 * connection.  ares_tls_session_get() does not consume the session. */
TEST_F(LibraryTest, CryptoTLSSessionResumption)
{
  TLSHarness h;
  ASSERT_TRUE(h.Init(true));
  ASSERT_TRUE(h.PrimeSession());

  ASSERT_EQ(ARES_TLS_VERIFY_STRICT, h.server_.tls.verify);
  h.server_.tls.verify = ARES_TLS_VERIFY_OPPORTUNISTIC;
  EXPECT_EQ(nullptr,
            ares_tls_session_get(h.channel_->crypto_ctx, &h.conn_, nullptr));
  h.server_.tls.verify = ARES_TLS_VERIFY_STRICT;

  /* A second connection to the same server consumes the cached session
   * (single-use, per TLSv1.3 guidance) and resumes */
  ASSERT_TRUE(h.Reconnect(false));
  EXPECT_EQ(nullptr,
            ares_tls_session_get(h.channel_->crypto_ctx, &h.conn_, nullptr));
  EXPECT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpHandshake());
  EXPECT_EQ(1, SSL_session_reused(h.sssl_));

  /* The resumed handshake delivers fresh tickets: the cache repopulates */
  unsigned char m[] = { 't' };
  unsigned char rbuf[16];
  size_t        rlen = sizeof(rbuf);
  ASSERT_TRUE(h.ServerWrite(m, sizeof(m)));
  EXPECT_EQ(ARES_CONN_ERR_SUCCESS, h.ClientRead(rbuf, &rlen));
  EXPECT_NE(nullptr,
            ares_tls_session_get(h.channel_->crypto_ctx, &h.conn_, nullptr));
}

/* A session expires a fixed time after the full handshake that verified the
 * server (RFC 8446 section 4.6.1).  Tickets from a resumed connection keep the
 * expiry of the session it offered, those from a full handshake start anew. */
TEST_F(LibraryTest, CryptoTLSSessionExpiry)
{
  const ares_int64_t week = 7 * 24 * 60 * 60;
  TLSHarness         h;
  ares_timeval_t     before;
  ares_timeval_t     after;
  ares_timeval_t     expire;

  ares_tvnow(&before);
  ASSERT_TRUE(h.Init(true));
  ares_tvnow(&after);
  ASSERT_TRUE(h.PrimeSession());
  ASSERT_NE(nullptr,
            ares_tls_session_get(h.channel_->crypto_ctx, &h.conn_, &expire));
  EXPECT_GE(expire.sec, before.sec + week);
  EXPECT_LE(expire.sec, after.sec + week);

  /* Resumed: the new session has the expiry of the one before it */
  ares_timeval_t soon  = after;
  soon.sec            += 1000;
  ASSERT_TRUE(h.SetSessionExpire(&soon));
  ASSERT_TRUE(h.Reconnect(false));
  ASSERT_TRUE(h.PrimeSession());
  EXPECT_EQ(1, SSL_session_reused(h.sssl_));
  ASSERT_NE(nullptr,
            ares_tls_session_get(h.channel_->crypto_ctx, &h.conn_, &expire));
  EXPECT_EQ(soon.sec, expire.sec);
  EXPECT_EQ(soon.usec, expire.usec);

  /* Offered but not accepted, so the server was verified again */
  ASSERT_TRUE(h.Reconnect(true));
  ASSERT_TRUE(h.PrimeSession());
  EXPECT_EQ(0, SSL_session_reused(h.sssl_));
  ASSERT_NE(nullptr,
            ares_tls_session_get(h.channel_->crypto_ctx, &h.conn_, &expire));
  EXPECT_GE(expire.sec, before.sec + week);

  /* Expired: dropped from the cache and not offered */
  ares_timeval_t past  = before;
  past.sec            -= 1;
  ASSERT_TRUE(h.SetSessionExpire(&past));
  ASSERT_TRUE(h.Reconnect(false));
  EXPECT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpHandshake());
  EXPECT_EQ(0, SSL_session_reused(h.sssl_));
}

/* A strict connection doesn't resume a session once the certificate it was
 * verified with has expired.  An opportunistic one never verified it. */
TEST_F(LibraryTest, CryptoTLSSessionCertExpired)
{
  TLSHarness h;
  ASSERT_TRUE(h.Init(true));
  ASSERT_TRUE(h.PrimeSession());

  /* The certificate is also kept when the session was itself resumed */
  ASSERT_TRUE(h.Reconnect(false));
  ASSERT_TRUE(h.PrimeSession());
  ASSERT_EQ(1, SSL_session_reused(h.sssl_));
  ASSERT_TRUE(h.ExpireSessionCert());
  ASSERT_TRUE(h.Reconnect(false));
  EXPECT_EQ(nullptr,
            ares_tls_session_get(h.channel_->crypto_ctx, &h.conn_, nullptr));
  EXPECT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpHandshake());
  EXPECT_EQ(0, SSL_session_reused(h.sssl_));

  h.server_.tls.verify = ARES_TLS_VERIFY_OPPORTUNISTIC;
  ASSERT_TRUE(h.Reconnect(false));
  ASSERT_TRUE(h.PrimeSession());
  ASSERT_TRUE(h.ExpireSessionCert());
  ASSERT_TRUE(h.Reconnect(false));
  EXPECT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpHandshake());
  EXPECT_EQ(1, SSL_session_reused(h.sssl_));
}

/* Strict IP-SAN mode verifies the server's IP without sending SNI (RFC 9525
 * sections 6.4 and 7.4, RFC 6066 section 3), whereas configuring a hostname
 * sends it as SNI.  Also verify fail-closed on an unknown address family. */
TEST_F(LibraryTest, CryptoTLSIPStrictNoSNI)
{
  {
    TLSHarness h;
    ASSERT_TRUE(h.Init(true, 0, nullptr, 0, kTlsCertIPv4));
    h.server_.tls.hostname[0] = '\0';
    ASSERT_TRUE(h.Reconnect(false));
    ASSERT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpHandshake());
    EXPECT_EQ(nullptr, SSL_get_servername(h.sssl_, TLSEXT_NAMETYPE_host_name));

    h.server_.addr.family = AF_UNSPEC;
    ares_tls_t *bad_tls   = nullptr;
    EXPECT_EQ(ARES_EFORMERR,
              ares_tls_create(&bad_tls, h.channel_->crypto_ctx, &h.conn_));
    EXPECT_EQ(nullptr, bad_tls);
    h.server_.addr.family = AF_INET;
  }

  {
    TLSHarness h;
    ASSERT_TRUE(h.Init(true, 0, nullptr, 0, kTlsCertValid));
    ASSERT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpHandshake());
    const char *sni = SSL_get_servername(h.sssl_, TLSEXT_NAMETYPE_host_name);
    ASSERT_NE(nullptr, sni);
    EXPECT_STREQ(kMockDoTHostname, sni);
  }
}

/* Session-cache isolation with no hostname: an opportunistic session cached
 * for an IP-only server is never looked up by a strict IP-only connection. */
TEST_F(LibraryTest, CryptoTLSSessionResumptionIPOnlyIsolation)
{
  TLSHarness h;
  ASSERT_TRUE(h.Init(true));

  /* Switch to IP-only opportunistic and prime a session */
  h.server_.tls.hostname[0] = '\0';
  h.server_.tls.verify      = ARES_TLS_VERIFY_OPPORTUNISTIC;
  ASSERT_TRUE(h.Reconnect(false));
  ASSERT_TRUE(h.PrimeSession());

  /* Strict without hostname must not see the opportunistic session */
  h.server_.tls.verify = ARES_TLS_VERIFY_STRICT;
  EXPECT_EQ(nullptr,
            ares_tls_session_get(h.channel_->crypto_ctx, &h.conn_, nullptr));
}

TEST_F(LibraryTest, CryptoTLSEarlyDataAccept)
{
  TLSHarness h;
  ASSERT_TRUE(h.Init(true, 16384));

  /* No session yet: no early-data budget */
  EXPECT_EQ((size_t)0, ares_tlsimp_get_earlydata_size(h.tls_));
  unsigned char q[] = { 0x00, 0x03, 'e', 'd', '!' };
  size_t        ql;
  unsigned char rbuf[16];
  size_t        rlen;

  /* Cache a session advertising early data */
  ASSERT_TRUE(h.PrimeSession());

  /* Reconnect: the resumed session carries the early-data budget and the
   * first flight carries the payload */
  ASSERT_TRUE(h.Reconnect(false));
  EXPECT_EQ((size_t)16384, ares_tlsimp_get_earlydata_size(h.tls_));
  ql = sizeof(q);
  EXPECT_EQ(ARES_CONN_ERR_SUCCESS, ares_tlsimp_earlydata_write(h.tls_, q, &ql));
  EXPECT_EQ(sizeof(q), ql);

  std::string early;
  EXPECT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpEarlyHandshake(&early));
  EXPECT_EQ(ARES_TRUE, ares_tlsimp_earlydata_accepted(h.tls_));
  ASSERT_EQ(sizeof(q), early.size());
  EXPECT_EQ(0, memcmp(q, early.data(), early.size()));

  /* Connection is fully usable afterwards */
  unsigned char resp[] = { 'o', 'k' };
  ASSERT_TRUE(h.ServerWrite(resp, sizeof(resp)));
  rlen = sizeof(rbuf);
  EXPECT_EQ(ARES_CONN_ERR_SUCCESS, h.ClientRead(rbuf, &rlen));
  ASSERT_EQ(sizeof(resp), rlen);
  EXPECT_EQ(0, memcmp(resp, rbuf, rlen));
}

/* An early-data flight that can't be written yet reports WOULDBLOCK; once
 * the peer is gone the retry fails instead */
TEST_F(LibraryTest, CryptoTLSEarlyDataBlockedThenFails)
{
  TLSHarness h;
  ASSERT_TRUE(h.Init(true, 16384));
  ASSERT_TRUE(h.PrimeSession());
  ASSERT_TRUE(h.Reconnect(false));
  ASSERT_EQ((size_t)16384, ares_tlsimp_get_earlydata_size(h.tls_));

  TlsTestFillSendBuffer(h.sv_[0]);
  unsigned char q[] = { 0x00, 0x03, 'e', 'd', '!' };
  size_t        ql  = sizeof(q);
  EXPECT_EQ(ARES_CONN_ERR_WOULDBLOCK,
            ares_tlsimp_earlydata_write(h.tls_, q, &ql));
  EXPECT_TRUE((unsigned int)ares_tlsimp_get_stateflag(h.tls_) &
              (unsigned int)ARES_TLS_SF_WRITE_WANTWRITE);

  h.CloseFd(1);
  ql                  = sizeof(q);
  ares_conn_err_t err = ares_tlsimp_earlydata_write(h.tls_, q, &ql);
  EXPECT_NE(ARES_CONN_ERR_SUCCESS, err);
  EXPECT_NE(ARES_CONN_ERR_WOULDBLOCK, err);
  EXPECT_EQ(ARES_TLS_STATE_ERROR, ares_tlsimp_get_state(h.tls_));
}

/* Resume a session with a QUERY followed by an UPDATE queued: only the QUERY
 * rides as early data, which the server accepts.  Leaves the client
 * established with conn_.tls_earlydata_sent covering the QUERY and returns the
 * queued buffer (QUERY length in *query_len). */
static ares_buf_t *TlsTestEarlyQueryThenUpdate(TLSHarness *h, size_t *query_len)
{
  /* TCP-framed 12-byte headers (RFC 7766 section 8): a QUERY (opcode 0) and an
   * UPDATE (opcode 5), which may not ride 0-RTT */
  static const unsigned char msgs[] = { 0x00, 0x0c, 0x12, 0x34, 0x01, 0x00, 0,
                                        0,    0,    0,    0,    0,    0,    0,
                                        0x00, 0x0c, 0x56, 0x78, 0x28, 0x00, 0,
                                        0,    0,    0,    0,    0,    0,    0 };
  size_t                     written;
  std::string                early;
  ares_buf_t                *buf;

  *query_len = 14;
  if (!h->PrimeSession() || !h->Reconnect(false)) {
    return nullptr;
  }

  buf = ares_buf_create();
  if (buf == nullptr ||
      ares_buf_append(buf, msgs, sizeof(msgs)) != ARES_SUCCESS) {
    ares_buf_destroy(buf);
    return nullptr;
  }

  /* Sends the QUERY as early data; the handshake is still in flight */
  if (ares_conn_write(&h->conn_, buf, sizeof(msgs), &written) !=
        ARES_CONN_ERR_WOULDBLOCK ||
      h->conn_.tls_earlydata_sent != *query_len ||
      h->PumpEarlyHandshake(&early) != ARES_CONN_ERR_SUCCESS ||
      early.size() != *query_len || !ares_tlsimp_earlydata_accepted(h->tls_)) {
    ares_buf_destroy(buf);
    return nullptr;
  }
  return buf;
}

/* Accepted early data whose remainder can't be written yet: the accepted
 * prefix is reported written so the rest is retried from the right offset */
TEST_F(LibraryTest, CryptoTLSEarlyDataAcceptedRemainderBlocks)
{
  TLSHarness h;
  size_t     qlen;
  size_t     written = 0;
  ASSERT_TRUE(h.Init(true, 16384));

  ares_buf_t *buf = TlsTestEarlyQueryThenUpdate(&h, &qlen);
  ASSERT_NE(nullptr, buf);

  TlsTestFillSendBuffer(h.sv_[0]);
  EXPECT_EQ(ARES_CONN_ERR_SUCCESS,
            ares_conn_write(&h.conn_, buf, ares_buf_len(buf), &written));
  EXPECT_EQ(qlen, written);
  EXPECT_EQ((size_t)0, h.conn_.tls_earlydata_sent);
  ares_buf_destroy(buf);
}

/* Accepted early data whose remainder fails to write: the connection error
 * must surface, not be hidden behind the accepted prefix */
TEST_F(LibraryTest, CryptoTLSEarlyDataAcceptedRemainderFails)
{
  TLSHarness h;
  size_t     qlen;
  size_t     written = 1;
  ASSERT_TRUE(h.Init(true, 16384));

  ares_buf_t *buf = TlsTestEarlyQueryThenUpdate(&h, &qlen);
  ASSERT_NE(nullptr, buf);

  /* Every further write on the client socket fails (EPIPE) */
  ASSERT_EQ(0, shutdown(h.sv_[0], SHUT_WR));
  ares_conn_err_t err =
    ares_conn_write(&h.conn_, buf, ares_buf_len(buf), &written);
  EXPECT_NE(ARES_CONN_ERR_SUCCESS, err);
  EXPECT_NE(ARES_CONN_ERR_WOULDBLOCK, err);
  EXPECT_EQ((size_t)0, written);
  ares_buf_destroy(buf);
}

TEST_F(LibraryTest, CryptoTLSEarlyDataReject)
{
  TLSHarness h;
  ASSERT_TRUE(h.Init(true, 16384));
  ASSERT_TRUE(h.PrimeSession());

  /* Fresh server ctx: new ticket keys, so the client's cached session
   * cannot resume and its 0-RTT flight must be rejected */
  ASSERT_TRUE(h.Reconnect(true, 16384));
  unsigned char q[] = { 0x00, 0x03, 'e', 'd', '!' };
  size_t        ql  = sizeof(q);
  EXPECT_EQ(ARES_CONN_ERR_SUCCESS, ares_tlsimp_earlydata_write(h.tls_, q, &ql));

  std::string early;
  EXPECT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpEarlyHandshake(&early));
  EXPECT_EQ(ARES_FALSE, ares_tlsimp_earlydata_accepted(h.tls_));
  EXPECT_EQ((size_t)0, early.size());

  /* The rejected flight is the caller's to replay through the normal
   * write path; it must arrive exactly once */
  ql = sizeof(q);
  EXPECT_EQ(ARES_CONN_ERR_SUCCESS, ares_tlsimp_write(h.tls_, q, &ql));
  unsigned char sbuf[64];
  size_t        sread = 0;
  ASSERT_TRUE(h.ServerRead(sbuf, sizeof(sbuf), &sread));
  ASSERT_EQ(sizeof(q), sread);
  EXPECT_EQ(0, memcmp(q, sbuf, sread));
}

/* Connection-layer I/O on a TLS session that has ended reports the end
 * instead of driving the handshake again */
TEST_F(LibraryTest, CryptoTLSConnIOAfterClose)
{
  unsigned char buf[16];
  size_t        n = 0;
  ares_buf_t   *out;

  memset(buf, 0, sizeof(buf));
  out = ares_buf_create();
  ASSERT_NE(nullptr, out);
  ASSERT_EQ(ARES_SUCCESS, ares_buf_append(out, buf, 4));

  /* Clean close: DISCONNECTED */
  {
    TLSHarness h;
    ASSERT_TRUE(h.Init(true));
    EXPECT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpHandshake());
    SSL_shutdown(h.sssl_);
    n = sizeof(buf);
    EXPECT_EQ(ARES_CONN_ERR_CONNCLOSED, h.ClientRead(buf, &n));
    EXPECT_EQ(ARES_CONN_ERR_CONNCLOSED,
              ares_conn_read(&h.conn_, buf, sizeof(buf), &n));
    EXPECT_EQ(ARES_CONN_ERR_CONNCLOSED,
              ares_conn_write(&h.conn_, out, ares_buf_len(out), &n));
  }

  /* Shutdown that can't complete yet: SHUTDOWN */
  {
    TLSHarness h;
    ASSERT_TRUE(h.Init(true));
    EXPECT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpHandshake());
    TlsTestFillSendBuffer(h.sv_[0]);
    EXPECT_EQ(ARES_CONN_ERR_WOULDBLOCK, ares_tlsimp_shutdown(h.tls_));
    EXPECT_EQ(ARES_CONN_ERR_CONNCLOSED,
              ares_conn_read(&h.conn_, buf, sizeof(buf), &n));
  }

  /* Abrupt close: ERROR */
  {
    TLSHarness h;
    ASSERT_TRUE(h.Init(true));
    EXPECT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpHandshake());
    h.CloseFd(1);
    n = sizeof(buf);
    EXPECT_NE(ARES_CONN_ERR_SUCCESS, h.ClientRead(buf, &n));
    ASSERT_EQ(ARES_TLS_STATE_ERROR, ares_tlsimp_get_state(h.tls_));
    EXPECT_EQ(ARES_CONN_ERR_CONNRESET,
              ares_conn_read(&h.conn_, buf, sizeof(buf), &n));
  }

  ares_buf_destroy(out);
}

/* A server closing an idle connection with close_notify must not cost the
 * client its cached session: the connection is torn down from the
 * DISCONNECTED state (no ares_tlsimp_shutdown()), and an SSL freed without
 * having sent its own close_notify is treated by OpenSSL as a bad session and
 * made non-resumable, losing resumption and 0-RTT on the next connection. */
TEST_F(LibraryTest, CryptoTLSPeerCloseKeepsSession)
{
  TLSHarness h;
  ASSERT_TRUE(h.Init(true, 16384));
  ASSERT_TRUE(h.PrimeSession());

  /* Server closes cleanly (close_notify): a clean close, not an error */
  unsigned char rbuf[16];
  size_t        rlen = sizeof(rbuf);
  SSL_shutdown(h.sssl_);
  EXPECT_EQ(ARES_CONN_ERR_CONNCLOSED, h.ClientRead(rbuf, &rlen));
  EXPECT_EQ(ARES_TLS_STATE_DISCONNECTED, ares_tlsimp_get_state(h.tls_));

  /* Destroy the closed connection (from DISCONNECTED, as the connection
   * layer does) and connect again: the session must still be usable */
  ASSERT_TRUE(h.Reconnect(false));
  EXPECT_EQ((size_t)16384, ares_tlsimp_get_earlydata_size(h.tls_));
  EXPECT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpHandshake());
  EXPECT_EQ(1, SSL_session_reused(h.sssl_));
}

/* A few session tickets ahead of the data are read through in one call, but a
 * server that only sends tickets is given up on: reading must not go on for as
 * long as the server keeps sending, as no timeout is processed meanwhile. */
TEST_F(LibraryTest, CryptoTLSTicketFlood)
{
  unsigned char msg[] = { 'o', 'k' };
  unsigned char buf[16];
  size_t        n;

  {
    TLSHarness h;
    ASSERT_TRUE(h.Init(true));
    ASSERT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpHandshake());
    ASSERT_TRUE(h.ServerSendTickets(8));
    ASSERT_TRUE(h.ServerWrite(msg, sizeof(msg)));
    n = sizeof(buf);
    EXPECT_EQ(ARES_CONN_ERR_SUCCESS, ares_tlsimp_read(h.tls_, buf, &n));
    ASSERT_EQ(sizeof(msg), n);
    EXPECT_EQ(0, memcmp(msg, buf, n));
    n = sizeof(buf);
    EXPECT_EQ(ARES_CONN_ERR_WOULDBLOCK, ares_tlsimp_read(h.tls_, buf, &n));
  }

  {
    TLSHarness h;
    ASSERT_TRUE(h.Init(true));
    ASSERT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpHandshake());
    /* Room for every ticket: the default AF_UNIX buffer (8 KiB on macOS)
     * holds fewer than the limit */
    int sndbuf = 256 * 1024;
    ASSERT_EQ(
      0, setsockopt(h.sv_[1], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)));
    ASSERT_TRUE(h.ServerSendTickets(64));
    n = sizeof(buf);
    EXPECT_EQ(ARES_CONN_ERR_CONNRESET, ares_tlsimp_read(h.tls_, buf, &n));
    EXPECT_EQ(ARES_TLS_STATE_ERROR, ares_tlsimp_get_state(h.tls_));
  }
}

/* A server may send HelloRequest messages during the handshake, which are
 * ignored (RFC 5246 section 7.4.1.1).  Some OpenSSL versions skip them without
 * a limit, others fail the handshake on the first one, and which one doesn't
 * follow the major version, so find out at run time.  If they are skipped, a
 * few do no harm, but a server that sends nothing else is given up on: it
 * isn't authenticated yet, and no timeout is processed while the handshake
 * reads on. */
TEST_F(LibraryTest, CryptoTLSHandshakeFlood)
{
  {
    TLSHarness      h;
    ares_conn_err_t err;
    ASSERT_TRUE(h.Init(true));
    ASSERT_EQ(ARES_CONN_ERR_WOULDBLOCK, ares_tlsimp_connect(h.tls_));
    ASSERT_NE((size_t)0, h.ServerSendHelloRequests(1));
    err = ares_tlsimp_connect(h.tls_);
    if (err != ARES_CONN_ERR_WOULDBLOCK) {
      /* This OpenSSL doesn't accept them before the ServerHello */
      EXPECT_EQ(ARES_TLS_STATE_ERROR, ares_tlsimp_get_state(h.tls_));
      return;
    }
    ASSERT_NE((size_t)0, h.ServerSendHelloRequests(15));
    ASSERT_EQ(ARES_CONN_ERR_WOULDBLOCK, ares_tlsimp_connect(h.tls_));
    EXPECT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpHandshake());
  }

  {
    TLSHarness      h;
    size_t          sent = 0;
    ares_conn_err_t err;
    ASSERT_TRUE(h.Init(true));
    err = ares_tlsimp_connect(h.tls_);
    while (err == ARES_CONN_ERR_WOULDBLOCK &&
           sent < 4 * ARES_TLS_MAX_HANDSHAKE_BYTES) {
      size_t n = h.ServerSendHelloRequests(256);
      ASSERT_NE((size_t)0, n);
      sent += n;
      err   = ares_tlsimp_connect(h.tls_);
    }
    EXPECT_EQ(ARES_CONN_ERR_CONNRESET, err);
    EXPECT_EQ(ARES_TLS_STATE_ERROR, ares_tlsimp_get_state(h.tls_));
    EXPECT_GE(sent, (size_t)ARES_TLS_MAX_HANDSHAKE_BYTES);
  }
}

/* The limit holds for the connection, not for one read call: a server sending
 * one ticket at a time, with the socket drained in between, is given up on as
 * well.  Application data starts the count again. */
TEST_F(LibraryTest, CryptoTLSTicketDrip)
{
  unsigned char msg[] = { 'o', 'k' };
  unsigned char buf[16];
  size_t        n;
  TLSHarness    h;
  ASSERT_TRUE(h.Init(true));
  ASSERT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpHandshake());

  /* PumpHandshake() may leave the tickets of the handshake unread */
  ASSERT_TRUE(h.ServerWrite(msg, sizeof(msg)));
  n = sizeof(buf);
  ASSERT_EQ(ARES_CONN_ERR_SUCCESS, ares_tlsimp_read(h.tls_, buf, &n));

  for (size_t round = 0; round < 2; round++) {
    for (size_t i = 0; i < ARES_TLS_MAX_NONAPP_RECORDS; i++) {
      ASSERT_TRUE(h.ServerSendTickets(1));
      n = sizeof(buf);
      ASSERT_EQ(ARES_CONN_ERR_WOULDBLOCK, ares_tlsimp_read(h.tls_, buf, &n))
        << "round " << round << " ticket " << i;
    }
    if (round == 0) {
      ASSERT_TRUE(h.ServerWrite(msg, sizeof(msg)));
      n = sizeof(buf);
      ASSERT_EQ(ARES_CONN_ERR_SUCCESS, ares_tlsimp_read(h.tls_, buf, &n));
      ASSERT_EQ(sizeof(msg), n);
    }
  }

  ASSERT_TRUE(h.ServerSendTickets(1));
  n = sizeof(buf);
  EXPECT_EQ(ARES_CONN_ERR_CONNRESET, ares_tlsimp_read(h.tls_, buf, &n));
  EXPECT_EQ(ARES_TLS_STATE_ERROR, ares_tlsimp_get_state(h.tls_));
}

TEST_F(LibraryTest, CryptoTLSReadPending)
{
  TLSHarness h;
  ASSERT_TRUE(h.Init(true));
  EXPECT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpHandshake());

  /* Read-ahead buffers whole TLS records inside OpenSSL: after a partial
   * read the remainder is available with nothing left in the socket, and
   * the pending indicator must say so */
  unsigned char big[2000];
  for (size_t i = 0; i < sizeof(big); i++) {
    big[i] = (unsigned char)(i & 0xFF);
  }
  ASSERT_TRUE(h.ServerWrite(big, sizeof(big)));

  unsigned char rbuf[100];
  size_t        rlen  = sizeof(rbuf);
  size_t        total = 0;
  EXPECT_EQ(ARES_CONN_ERR_SUCCESS, h.ClientRead(rbuf, &rlen));
  EXPECT_EQ(0, memcmp(big, rbuf, rlen));
  total += rlen;

  EXPECT_EQ(ARES_TRUE, ares_tlsimp_get_read_pending(h.tls_));

  /* Drain the rest without any further server or socket activity */
  int guard;
  for (guard = 0; guard < 1000 && total < sizeof(big); guard++) {
    size_t          want = sizeof(rbuf);
    ares_conn_err_t err  = ares_tlsimp_read(h.tls_, rbuf, &want);
    ASSERT_EQ(ARES_CONN_ERR_SUCCESS, err);
    ASSERT_LE(want, sizeof(big) - total);
    EXPECT_EQ(0, memcmp(big + total, rbuf, want));
    total += want;
  }
  EXPECT_EQ(sizeof(big), total);

  /* Fully drained: nothing pending, next read blocks */
  EXPECT_EQ(ARES_FALSE, ares_tlsimp_get_read_pending(h.tls_));
  rlen = sizeof(rbuf);
  EXPECT_EQ(ARES_CONN_ERR_WOULDBLOCK, ares_tlsimp_read(h.tls_, rbuf, &rlen));
}

/* Trust anchor search used where there is no native trust store (Linux, the
 * BSDs, Android, ...).  Driven through the test hook with its own paths, so it
 * also runs where the platform default comes from elsewhere (macOS). */
TEST_F(LibraryTest, CryptoCARootPaths)
{
  TlsTestPki pki;
  ASSERT_TRUE(pki.Init());
  std::string pem = pki.CaPEM();
  ASSERT_FALSE(pem.empty());

  TempFile      base("");
  std::string   emptydir = std::string(base.filename()) + ".empty";
  std::string   certdir  = std::string(base.filename()) + ".certs";
  TransientDir  empty(emptydir);
  TransientDir  certs(certdir);
  /* Neither name is what OpenSSL's hashed-directory lookup would look for
   * (Android, for one, uses the legacy subject hash), and one file holds no
   * certificate at all */
  TransientFile c1(certdir + "/1a2b3c4d.0", pem);
  TransientFile c2(certdir + "/README", "not a certificate\n");
  TempFile      bundle(pem);
  TempFile      emptyfile("");
  std::string   nofiles =
    std::string("/nonexistent/c-ares-test-ca.pem:") + emptyfile.filename();
  std::string        files = nofiles + ":" + bundle.filename();
  std::string        dirs  = emptydir + ":" + certdir;

  ares_crypto_ctx_t *ctx = nullptr;
  ASSERT_EQ(ARES_SUCCESS, ares_crypto_ctx_init(&ctx));
  /* An existing but empty directory must not count as loaded */
  EXPECT_EQ(ARES_ENOTFOUND,
            ares_tls_load_ca_paths(ctx, nullptr, emptydir.c_str()));
  /* Nor do missing or certificate-less bundle files */
  EXPECT_EQ(ARES_ENOTFOUND,
            ares_tls_load_ca_paths(ctx, nofiles.c_str(), emptydir.c_str()));
  /* A bundle anywhere in the list is found, and the empty directory does not
   * shadow it */
  EXPECT_EQ(ARES_SUCCESS,
            ares_tls_load_ca_paths(ctx, files.c_str(), emptydir.c_str()));

  /* A directory list entry that isn't a directory yields nothing */
  EXPECT_EQ(ARES_ENOTFOUND,
            ares_tls_load_ca_paths(ctx, nullptr, bundle.filename()));
  ares_crypto_ctx_destroy(ctx);

  /* With no usable bundle, the search moves past the empty directory and
   * loads the files of the next one whatever they are named */
  ctx = nullptr;
  ASSERT_EQ(ARES_SUCCESS, ares_crypto_ctx_init(&ctx));
  EXPECT_EQ(ARES_SUCCESS,
            ares_tls_load_ca_paths(ctx, nofiles.c_str(), dirs.c_str()));
  ares_crypto_ctx_destroy(ctx);
}

#  ifdef HAVE_CONTAINER
/* The test CA takes the place of the system bundle, which must not add to the
 * trust anchors selected through the environment */
static const char      kSystemBundle[] = "/etc/ssl/certs/ca-certificates.crt";
static NameContentList systemca        = {
  { kSystemBundle,         ""                    },
  { "/etc/private/README", "not a certificate\n" }
};

CONTAINED_TEST_F(LibraryTest, ContainerCASystemBundle, "myhostname",
                 "mydomainname.org", systemca)
{
  /* Inherited variables would select other trust anchors */
  if (getenv("SSL_CERT_FILE") != nullptr || getenv("SSL_CERT_DIR") != nullptr) {
    return 0;
  }
  TLSHarness h;
  EXPECT_TRUE(h.Init(false, 0, kSystemBundle));
  EXPECT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpHandshake());
  return HasFailure();
}

CONTAINED_TEST_F(LibraryTest, ContainerCAEnvDir, "myhostname",
                 "mydomainname.org", systemca)
{
  EnvValue   env("SSL_CERT_DIR", "/etc/private");
  TLSHarness h;
  EXPECT_TRUE(h.Init(false, 0, kSystemBundle));
  EXPECT_EQ(ARES_CONN_ERR_SECURITY, h.PumpHandshake());
  return HasFailure();
}

CONTAINED_TEST_F(LibraryTest, ContainerCAEnvDirNoEnv, "myhostname",
                 "mydomainname.org", systemca)
{
  /* ARES_FLAG_NOENV: the variable must not turn off the system bundle either */
  EnvValue   env("SSL_CERT_DIR", "/etc/private");
  TLSHarness h;
  EXPECT_TRUE(
    h.Init(false, 0, kSystemBundle, ARES_FLAG_EDNS | ARES_FLAG_NOENV));
  EXPECT_EQ(ARES_CONN_ERR_SUCCESS, h.PumpHandshake());
  return HasFailure();
}

CONTAINED_TEST_F(LibraryTest, ContainerCAEnvFileUnusable, "myhostname",
                 "mydomainname.org", systemca)
{
  EnvValue   envfile("SSL_CERT_FILE", "/etc/private/README");
  EnvValue   envdir("SSL_CERT_DIR", "/etc/private");
  TLSHarness h;
  EXPECT_TRUE(h.Init(false, 0, kSystemBundle));
  EXPECT_EQ(ARES_CONN_ERR_SECURITY, h.PumpHandshake());
  return HasFailure();
}
#  endif

#endif /* CARES_TEST_TLS_HARNESS */

#ifdef CARES_TEST_WINDOWS_ROOTS
/* A Windows certificate store that holds the test CA.  It is in memory.  The
 * system's own stores are not changed, and the results don't depend on them. */
class WindowsRootsTest : public LibraryTest {
public:
  void SetUp() override
  {
    TlsTestPki     pki;
    unsigned char *der = nullptr;
    int            len;

    ASSERT_TRUE(pki.Init());
    len = i2d_X509(pki.ca_cert, &der);
    ASSERT_GT(len, 0);
    store_ = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, nullptr);
    ASSERT_NE(nullptr, store_);
    EXPECT_TRUE(CertAddEncodedCertificateToStore(
      store_, X509_ASN_ENCODING, der, (DWORD)len, CERT_STORE_ADD_ALWAYS,
      &root_));
    OPENSSL_free(der);
    ASSERT_NE(nullptr, root_);
  }

  void TearDown() override
  {
    CertFreeCertificateContext(root_);
    if (store_ != nullptr) {
      CertCloseStore(store_, 0);
    }
  }

  /* Set a property that Windows keeps next to the root */
  void SetProperty(DWORD id, std::vector<unsigned char> data)
  {
    CRYPT_DATA_BLOB blob;

    blob.cbData = (DWORD)data.size();
    blob.pbData = data.data();
    EXPECT_TRUE(CertSetCertificateContextProperty(root_, id, 0, &blob));
  }

  /* Set a property that holds a list of purposes */
  void SetPurposes(DWORD id, const std::vector<int> &nids)
  {
    EXTENDED_KEY_USAGE *purposes = EXTENDED_KEY_USAGE_new();
    unsigned char      *der      = nullptr;
    int                 len;

    for (int nid : nids) {
      EXPECT_GT(sk_ASN1_OBJECT_push(purposes, OBJ_nid2obj(nid)), 0);
    }
    len = i2d_EXTENDED_KEY_USAGE(purposes, &der);
    EXTENDED_KEY_USAGE_free(purposes);
    ASSERT_GT(len, 0);
    SetProperty(id, std::vector<unsigned char>(der, der + len));
    OPENSSL_free(der);
  }

  /* Add a copy of the root, with the properties that it has now */
  void AddCopy()
  {
    EXPECT_TRUE(CertAddCertificateContextToStore(
      store_, root_, CERT_STORE_ADD_ALWAYS, nullptr));
  }

  /* Load the store into a new crypto context */
  ares_status_t Load()
  {
    ares_crypto_ctx_t *ctx = nullptr;
    ares_status_t      status;

    EXPECT_EQ(ARES_SUCCESS, ares_crypto_ctx_init(&ctx));
    status = ares_tls_load_ca_store(ctx, store_);
    ares_crypto_ctx_destroy(ctx);
    return status;
  }

private:
  HCERTSTORE     store_ = nullptr;
  PCCERT_CONTEXT root_  = nullptr;
};

/* A root is only a trust anchor if Windows trusts it for TLS servers */
TEST_F(WindowsRootsTest, Purposes)
{
  /* Not limited */
  EXPECT_EQ(ARES_SUCCESS, Load());

  SetPurposes(CERT_ENHKEY_USAGE_PROP_ID, { NID_server_auth });
  EXPECT_EQ(ARES_SUCCESS, Load());
  SetPurposes(CERT_ENHKEY_USAGE_PROP_ID, { NID_code_sign, NID_server_auth });
  EXPECT_EQ(ARES_SUCCESS, Load());
  SetPurposes(CERT_ENHKEY_USAGE_PROP_ID, { NID_anyExtendedKeyUsage });
  EXPECT_EQ(ARES_SUCCESS, Load());

  SetPurposes(CERT_ENHKEY_USAGE_PROP_ID, { NID_code_sign, NID_time_stamp });
  EXPECT_EQ(ARES_ENOTFOUND, Load());
  /* Every purpose removed */
  SetPurposes(CERT_ENHKEY_USAGE_PROP_ID, {});
  EXPECT_EQ(ARES_ENOTFOUND, Load());
  /* Not a list */
  SetProperty(CERT_ENHKEY_USAGE_PROP_ID, { 0x30, 0x7f });
  EXPECT_EQ(ARES_ENOTFOUND, Load());
}

/* Windows has a second list, of purposes that a root is not trusted for */
TEST_F(WindowsRootsTest, DisallowedPurposes)
{
  SetPurposes(CERT_ENHKEY_USAGE_PROP_ID, { NID_code_sign, NID_server_auth });
  SetPurposes(CERT_DISALLOWED_ENHKEY_USAGE_PROP_ID, { NID_code_sign });
  EXPECT_EQ(ARES_SUCCESS, Load());

  SetPurposes(CERT_DISALLOWED_ENHKEY_USAGE_PROP_ID,
              { NID_code_sign, NID_server_auth });
  EXPECT_EQ(ARES_ENOTFOUND, Load());
  /* Not a list */
  SetProperty(CERT_DISALLOWED_ENHKEY_USAGE_PROP_ID, { 0x30, 0x7f });
  EXPECT_EQ(ARES_ENOTFOUND, Load());

  /* Windows ignores this list if the root is good for every purpose */
  SetPurposes(CERT_ENHKEY_USAGE_PROP_ID, { NID_anyExtendedKeyUsage });
  EXPECT_EQ(ARES_SUCCESS, Load());
}

/* A root that Microsoft disabled stays in the store */
TEST_F(WindowsRootsTest, Disabled)
{
  /* Any date will do */
  SetProperty(CERT_DISALLOWED_FILETIME_PROP_ID,
              std::vector<unsigned char>(sizeof(FILETIME), 1));
  EXPECT_EQ(ARES_ENOTFOUND, Load());

  /* The purpose doesn't matter then */
  SetPurposes(CERT_ENHKEY_USAGE_PROP_ID, { NID_server_auth });
  EXPECT_EQ(ARES_ENOTFOUND, Load());

  /* An empty date is none */
  SetProperty(CERT_DISALLOWED_FILETIME_PROP_ID, {});
  EXPECT_EQ(ARES_SUCCESS, Load());
}

/* A root that is skipped doesn't keep the others from being loaded */
TEST_F(WindowsRootsTest, TwoRoots)
{
  SetPurposes(CERT_ENHKEY_USAGE_PROP_ID, { NID_code_sign });
  AddCopy();
  EXPECT_EQ(ARES_ENOTFOUND, Load());

  /* The copy is still limited */
  SetPurposes(CERT_ENHKEY_USAGE_PROP_ID, { NID_server_auth });
  EXPECT_EQ(ARES_SUCCESS, Load());
}
#endif /* CARES_TEST_WINDOWS_ROOTS */

#ifdef CARES_TEST_MACOS_ROOTS
/* Trust settings of a root, built by hand in the form that macOS returns them.
 * The settings of the system are neither read nor changed. */
class MacRootsTest : public LibraryTest {
public:
  /* Settings with any number of entries */
  class Settings {
  public:
    Settings()
      : array_(CFArrayCreateMutable(nullptr, 0, &kCFTypeArrayCallBacks))
    {
    }

    ~Settings()
    {
      CFRelease(array_);
    }

    Settings(const Settings &)            = delete;
    Settings &operator=(const Settings &) = delete;

    /* Add an entry.  A result of 0 and a null policy, key or value leave the
     * respective part out. */
    Settings &Add(SInt32 result, CFStringRef policy = nullptr,
                  CFStringRef key = nullptr, CFTypeRef value = nullptr)
    {
      CFMutableDictionaryRef entry =
        CFDictionaryCreateMutable(nullptr, 0, &kCFTypeDictionaryKeyCallBacks,
                                  &kCFTypeDictionaryValueCallBacks);

      if (result != 0) {
        CFNumberRef num = CFNumberCreate(nullptr, kCFNumberSInt32Type, &result);
        CFDictionarySetValue(entry, kSecTrustSettingsResult, num);
        CFRelease(num);
      }
      if (policy != nullptr) {
        SecPolicyRef ref = SecPolicyCreateWithProperties(policy, nullptr);
        EXPECT_NE(nullptr, ref);
        CFDictionarySetValue(entry, kSecTrustSettingsPolicy, ref);
        CFRelease(ref);
      }
      if (key != nullptr) {
        CFDictionarySetValue(entry, key, value);
      }
      CFArrayAppendValue(array_, entry);
      CFRelease(entry);
      return *this;
    }

    const void *get() const
    {
      return array_;
    }

  private:
    CFMutableArrayRef array_;
  };

  static const SInt32 kTrust       = kSecTrustSettingsResultTrustRoot;
  static const SInt32 kDeny        = kSecTrustSettingsResultDeny;
  static const SInt32 kUnspecified = kSecTrustSettingsResultUnspecified;

  /* Whether a root with these settings is used.  It doesn't matter who made
   * them if there are no others. */
  static bool Trusted(const Settings &settings)
  {
    ares_bool_t user  = ares_tlsimp_is_tls_server_root(settings.get(), nullptr);
    ares_bool_t admin = ares_tlsimp_is_tls_server_root(nullptr, settings.get());

    EXPECT_EQ(user, admin);
    return user == ARES_TRUE;
  }
};

/* A root is only skipped if it is distrusted for TLS servers */
TEST_F(MacRootsTest, Policies)
{
  EXPECT_TRUE(ares_tlsimp_is_tls_server_root(nullptr, nullptr));
  EXPECT_TRUE(Trusted(Settings()));

  EXPECT_FALSE(Trusted(Settings().Add(kDeny)));
  EXPECT_FALSE(Trusted(Settings().Add(kDeny, kSecPolicyAppleSSL)));
  EXPECT_TRUE(Trusted(Settings().Add(kDeny, kSecPolicyAppleSMIME)));
  EXPECT_FALSE(Trusted(Settings()
                         .Add(kDeny, kSecPolicyAppleSMIME)
                         .Add(kDeny, kSecPolicyAppleSSL)));
}

/* Entries that only concern some TLS servers or some programs are ignored */
TEST_F(MacRootsTest, LimitedEntries)
{
  SInt32      usage = kSecTrustSettingsKeyUseSignature;
  CFNumberRef num   = CFNumberCreate(nullptr, kCFNumberSInt32Type, &usage);

  EXPECT_TRUE(Trusted(Settings().Add(kDeny, kSecPolicyAppleSSL,
                                     kSecTrustSettingsPolicyString,
                                     CFSTR("dns.example.com"))));
  EXPECT_TRUE(Trusted(
    Settings().Add(kDeny, kSecPolicyAppleSSL, kSecTrustSettingsKeyUsage, num)));
  /* macOS has an object for the application here, but it is not looked at */
  EXPECT_TRUE(Trusted(Settings().Add(kDeny, kSecPolicyAppleSSL,
                                     kSecTrustSettingsApplication,
                                     CFSTR("/usr/bin/true"))));
  CFRelease(num);
}

/* The first entry that applies and has an answer counts */
TEST_F(MacRootsTest, EntryOrder)
{
  EXPECT_TRUE(Trusted(Settings().Add(kUnspecified, kSecPolicyAppleSSL)));
  EXPECT_FALSE(
    Trusted(Settings().Add(kUnspecified, kSecPolicyAppleSSL).Add(kDeny)));
  EXPECT_TRUE(Trusted(Settings().Add(kTrust, kSecPolicyAppleSSL).Add(kDeny)));
  EXPECT_FALSE(Trusted(Settings().Add(kDeny, kSecPolicyAppleSSL).Add(kTrust)));
  /* An entry without a result means trust */
  EXPECT_TRUE(Trusted(Settings().Add(0, kSecPolicyAppleSSL).Add(kDeny)));
}

/* The user's settings override those of an administrator, if they have an
 * answer for TLS servers */
TEST_F(MacRootsTest, UserOverridesAdmin)
{
  Settings none;
  Settings trust;
  Settings deny;
  Settings unspecified;
  Settings mail;

  trust.Add(kTrust, kSecPolicyAppleSSL);
  deny.Add(kDeny, kSecPolicyAppleSSL);
  unspecified.Add(kUnspecified, kSecPolicyAppleSSL);
  mail.Add(kTrust, kSecPolicyAppleSMIME);

  EXPECT_TRUE(ares_tlsimp_is_tls_server_root(trust.get(), deny.get()));
  EXPECT_TRUE(ares_tlsimp_is_tls_server_root(none.get(), deny.get()));
  EXPECT_FALSE(ares_tlsimp_is_tls_server_root(deny.get(), trust.get()));
  EXPECT_FALSE(ares_tlsimp_is_tls_server_root(deny.get(), none.get()));
  EXPECT_FALSE(ares_tlsimp_is_tls_server_root(unspecified.get(), deny.get()));
  EXPECT_FALSE(ares_tlsimp_is_tls_server_root(mail.get(), deny.get()));
}
#endif /* CARES_TEST_MACOS_ROOTS */


}  // namespace test
}  // namespace ares
