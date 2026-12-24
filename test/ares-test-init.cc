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

#include <atomic>

extern "C" {
  #include "ares_private.h"
}

// library initialization is only needed for windows builds
#ifdef WIN32
#define EXPECTED_NONINIT ARES_ENOTINITIALIZED
#else
#define EXPECTED_NONINIT ARES_SUCCESS
#endif

namespace ares {
namespace test {

TEST(LibraryInit, Basic) {
  EXPECT_EQ(EXPECTED_NONINIT, ares_library_initialized());
  EXPECT_EQ(ARES_SUCCESS, ares_library_init(ARES_LIB_INIT_ALL));
  EXPECT_EQ(ARES_SUCCESS, ares_library_initialized());
  ares_library_cleanup();
  EXPECT_EQ(EXPECTED_NONINIT, ares_library_initialized());
}

TEST(LibraryInit, UnexpectedCleanup) {
  EXPECT_EQ(EXPECTED_NONINIT, ares_library_initialized());
  ares_library_cleanup();
  EXPECT_EQ(EXPECTED_NONINIT, ares_library_initialized());
}

TEST(LibraryInit, Nested) {
  EXPECT_EQ(EXPECTED_NONINIT, ares_library_initialized());
  EXPECT_EQ(ARES_SUCCESS, ares_library_init(ARES_LIB_INIT_ALL));
  EXPECT_EQ(ARES_SUCCESS, ares_library_initialized());
  EXPECT_EQ(ARES_SUCCESS, ares_library_init(ARES_LIB_INIT_ALL));
  EXPECT_EQ(ARES_SUCCESS, ares_library_initialized());
  ares_library_cleanup();
  EXPECT_EQ(ARES_SUCCESS, ares_library_initialized());
  ares_library_cleanup();
  EXPECT_EQ(EXPECTED_NONINIT, ares_library_initialized());
}

TEST(LibraryInit, BasicChannelInit) {
  EXPECT_EQ(ARES_SUCCESS, ares_library_init(ARES_LIB_INIT_ALL));
  ares_channel_t *channel = nullptr;
  EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));
  EXPECT_NE(nullptr, channel);
  ares_destroy(channel);
  ares_library_cleanup();
}

TEST_F(LibraryTest, OptionsChannelInit) {
  struct ares_options opts;
  int optmask = 0;
  memset(&opts, 0, sizeof(opts));
  opts.flags = ARES_FLAG_USEVC | ARES_FLAG_PRIMARY;
  optmask |= ARES_OPT_FLAGS;
  opts.timeout = 2000;
  optmask |= ARES_OPT_TIMEOUTMS;
  opts.tries = 2;
  optmask |= ARES_OPT_TRIES;
  opts.ndots = 4;
  optmask |= ARES_OPT_NDOTS;
  opts.udp_port = 54;
  optmask |= ARES_OPT_MAXTIMEOUTMS;
  opts.maxtimeout = 10000;
  optmask |= ARES_OPT_UDP_PORT;
  opts.tcp_port = 54;
  optmask |= ARES_OPT_TCP_PORT;
  opts.socket_send_buffer_size = 514;
  optmask |= ARES_OPT_SOCK_SNDBUF;
  opts.socket_receive_buffer_size = 514;
  optmask |= ARES_OPT_SOCK_RCVBUF;
  opts.ednspsz = 1280;
  optmask |= ARES_OPT_EDNSPSZ;
  opts.nservers = 2;
  opts.servers = (struct in_addr *)malloc((size_t)opts.nservers * sizeof(struct in_addr));
  opts.servers[0].s_addr = htonl(0x01020304);
  opts.servers[1].s_addr = htonl(0x02030405);
  optmask |= ARES_OPT_SERVERS;
  opts.ndomains = 2;
  opts.domains = (char **)malloc((size_t)opts.ndomains * sizeof(char *));
  opts.domains[0] = strdup("example.com");
  opts.domains[1] = strdup("example2.com");
  optmask |= ARES_OPT_DOMAINS;
  opts.lookups = strdup("b");
  optmask |= ARES_OPT_LOOKUPS;
  optmask |= ARES_OPT_ROTATE;
  opts.resolvconf_path = strdup("/etc/resolv.conf");
  optmask |= ARES_OPT_RESOLVCONF;
  opts.hosts_path = strdup("/etc/hosts");
  optmask |= ARES_OPT_HOSTS_FILE;

  ares_channel_t *channel = nullptr;
  EXPECT_EQ(ARES_SUCCESS, ares_init_options(&channel, &opts, optmask));
  EXPECT_NE(nullptr, channel);

  ares_channel_t *channel2 = nullptr;
  EXPECT_EQ(ARES_SUCCESS, ares_dup(&channel2, channel));
  EXPECT_NE(nullptr, channel2);

  struct ares_options opts2;
  int optmask2 = 0;
  memset(&opts2, 0, sizeof(opts2));
  EXPECT_EQ(ARES_SUCCESS, ares_save_options(channel2, &opts2, &optmask2));

  // Note that not all opts-settable fields are saved (e.g.
  // ednspsz, socket_{send,receive}_buffer_size).
  EXPECT_EQ(opts.flags, opts2.flags);
  EXPECT_EQ(opts.timeout, opts2.timeout);
  EXPECT_EQ(opts.tries, opts2.tries);
  EXPECT_EQ(opts.ndots, opts2.ndots);
  EXPECT_EQ(opts.maxtimeout, opts2.maxtimeout);
  EXPECT_EQ(opts.udp_port, opts2.udp_port);
  EXPECT_EQ(opts.tcp_port, opts2.tcp_port);
  EXPECT_EQ(1, opts2.nservers);  // Truncated by ARES_FLAG_PRIMARY
  EXPECT_EQ(opts.servers[0].s_addr, opts2.servers[0].s_addr);
  EXPECT_EQ(opts.ndomains, opts2.ndomains);
  EXPECT_EQ(std::string(opts.domains[0]), std::string(opts2.domains[0]));
  EXPECT_EQ(std::string(opts.domains[1]), std::string(opts2.domains[1]));
  EXPECT_EQ(std::string(opts.lookups), std::string(opts2.lookups));
  EXPECT_EQ(std::string(opts.resolvconf_path), std::string(opts2.resolvconf_path));
  EXPECT_EQ(std::string(opts.hosts_path), std::string(opts2.hosts_path));

  ares_destroy_options(&opts);
  ares_destroy_options(&opts2);
  ares_destroy(channel);
  ares_destroy(channel2);
}

TEST_F(LibraryTest, DefaultQueryCacheNotSaved) {
  struct ares_options opts;
  struct ares_options saved_opts;
  ares_channel_t     *channel       = nullptr;
  int                 optmask       = ARES_OPT_TIMEOUTMS;
  int                 saved_optmask = 0;

  memset(&opts, 0, sizeof(opts));
  opts.timeout = 1000;
  ASSERT_EQ(ARES_SUCCESS, ares_init_options(&channel, &opts, optmask));
  ASSERT_NE(nullptr, channel);

  /* ares_save_options() uses the optmask to avoid writing fields that callers
   * built against an older, smaller ares_options structure cannot hold.  A
   * default value therefore must not be represented as a caller-set option. */
  EXPECT_EQ(3600U, channel->qcache_max_ttl);
  EXPECT_EQ(0U, channel->optmask & ARES_OPT_QUERY_CACHE);

  memset(&saved_opts, 0, sizeof(saved_opts));
  EXPECT_EQ(ARES_SUCCESS,
            ares_save_options(channel, &saved_opts, &saved_optmask));
  EXPECT_EQ(0, saved_optmask & ARES_OPT_QUERY_CACHE);
  EXPECT_EQ(opts.timeout, saved_opts.timeout);

  ares_destroy_options(&saved_opts);
  ares_destroy(channel);
}

TEST_F(LibraryTest, OptionsDomainOwnership)
{
  struct ares_options opts      = {};
  struct ares_options saved     = {};
  int                 mask      = 0;
  ares_channel_t     *channel   = nullptr;
  ares_channel_t     *copy      = nullptr;
  char                name[]    = "bücher.de";
  char                other[]   = "Example.Org";
  char               *domains[] = { name, other, name };

  /* Explicit options bypass system IDNA conversion and deduplication.
   * Each copy must outlive both the input strings and its source channel. */
  opts.domains  = domains;
  opts.ndomains = 3;
  ASSERT_EQ(ARES_SUCCESS, ares_init_options(&channel, &opts, ARES_OPT_DOMAINS));
  name[0]    = 'x';
  other[0]   = 'x';
  int status = ares_dup(&copy, channel);
  ares_destroy(channel);
  ASSERT_EQ(ARES_SUCCESS, status);

  status = ares_save_options(copy, &saved, &mask);
  ares_destroy(copy);
  EXPECT_EQ(ARES_SUCCESS, status);
  EXPECT_NE(0, mask & ARES_OPT_DOMAINS);
  EXPECT_EQ(3, saved.ndomains);
  if (saved.ndomains == 3 && saved.domains != nullptr) {
    EXPECT_STREQ("bücher.de", saved.domains[0]);
    EXPECT_STREQ("Example.Org", saved.domains[1]);
    EXPECT_STREQ("bücher.de", saved.domains[2]);
    EXPECT_NE(saved.domains[0], saved.domains[2]);
  }
  ares_destroy_options(&saved);
}

// Search domains beyond the cap are ignored rather than failing init.
TEST_F(LibraryTest, OptionsChannelCapsSearchDomains)
{
  struct ares_options      opts;
  struct ares_options      saved;
  int                      saved_optmask = 0;
  ares_channel_t          *channel       = nullptr;
  std::vector<std::string> names;
  std::vector<char *>      domains;

  names.reserve(100); /* domains points into names */
  for (int i = 0; i < 100; i++) {
    names.push_back("d" + std::to_string(i) + ".example");
    domains.push_back(&names.back()[0]);
  }
  memset(&opts, 0, sizeof(opts));
  opts.ndomains = (int)domains.size();
  opts.domains  = domains.data();
  ASSERT_EQ(ARES_SUCCESS, ares_init_options(&channel, &opts, ARES_OPT_DOMAINS));
  EXPECT_EQ(ARES_SUCCESS, ares_save_options(channel, &saved, &saved_optmask));
  EXPECT_EQ(64, saved.ndomains);
  EXPECT_EQ(std::string("d63.example"), saved.domains[63]);
  ares_destroy_options(&saved);
  ares_destroy(channel);
}

TEST_F(LibraryTest, ChannelAllocFail) {
  ares_channel_t *channel;
  for (int ii = 1; ii <= 25; ii++) {
    ClearFails();
    SetAllocFail(ii);
    channel = nullptr;
    int rc = ares_init(&channel);
    // The number of allocations depends on local environment, so don't expect ENOMEM.
    if (rc == ARES_ENOMEM) {
      EXPECT_EQ(nullptr, channel);
    } else {
      ares_destroy(channel);
    }
  }
}

TEST_F(LibraryTest, OptionsChannelAllocFail) {
  struct ares_options opts;
  int optmask = 0;
  memset(&opts, 0, sizeof(opts));
  opts.flags = ARES_FLAG_USEVC;
  optmask |= ARES_OPT_FLAGS;
  opts.timeout = 2;
  optmask |= ARES_OPT_TIMEOUT;
  opts.tries = 2;
  optmask |= ARES_OPT_TRIES;
  opts.ndots = 4;
  optmask |= ARES_OPT_NDOTS;
  opts.udp_port = 54;
  optmask |= ARES_OPT_UDP_PORT;
  opts.tcp_port = 54;
  optmask |= ARES_OPT_TCP_PORT;
  opts.socket_send_buffer_size = 514;
  optmask |= ARES_OPT_SOCK_SNDBUF;
  opts.socket_receive_buffer_size = 514;
  optmask |= ARES_OPT_SOCK_RCVBUF;
  opts.ednspsz = 1280;
  optmask |= ARES_OPT_EDNSPSZ;
  opts.nservers = 2;
  opts.servers = (struct in_addr *)malloc((size_t)opts.nservers * sizeof(struct in_addr));
  opts.servers[0].s_addr = htonl(0x01020304);
  opts.servers[1].s_addr = htonl(0x02030405);
  optmask |= ARES_OPT_SERVERS;
  opts.ndomains = 2;
  opts.domains = (char **)malloc((size_t)opts.ndomains * sizeof(char *));
  opts.domains[0] = strdup("example.com");
  opts.domains[1] = strdup("example2.com");
  optmask |= ARES_OPT_DOMAINS;
  opts.lookups = strdup("b");
  optmask |= ARES_OPT_LOOKUPS;
  optmask |= ARES_OPT_ROTATE;
  opts.resolvconf_path = strdup("/etc/resolv.conf");
  optmask |= ARES_OPT_RESOLVCONF;
  opts.hosts_path = strdup("/etc/hosts");
  optmask |= ARES_OPT_HOSTS_FILE;

  ares_channel_t *channel = nullptr;
  for (int ii = 1; ii <= 8; ii++) {
    ClearFails();
    SetAllocFail(ii);
    int rc = ares_init_options(&channel, &opts, optmask);
    if (rc == ARES_ENOMEM) {
      EXPECT_EQ(nullptr, channel);
    } else {
      EXPECT_EQ(ARES_SUCCESS, rc);
      ares_destroy(channel);
      channel = nullptr;
    }
  }
  ClearFails();

  EXPECT_EQ(ARES_SUCCESS, ares_init_options(&channel, &opts, optmask));
  EXPECT_NE(nullptr, channel);

  // Add some servers and a sortlist for flavour.
  EXPECT_EQ(ARES_SUCCESS,
            ares_set_servers_csv(channel, "1.2.3.4,0102:0304:0506:0708:0910:1112:1314:1516,2.3.4.5"));
  EXPECT_EQ(ARES_SUCCESS, ares_set_sortlist(channel, "1.2.3.4 2.3.4.5"));

  ares_channel_t *channel2 = nullptr;
  for (int ii = 1; ii <= 18; ii++) {
    ClearFails();
    SetAllocFail(ii);
    EXPECT_EQ(ARES_ENOMEM, ares_dup(&channel2, channel)) << ii;
    EXPECT_EQ(nullptr, channel2) << ii;
  }

  struct ares_options opts2;
  int optmask2 = 0;
  for (int ii = 1; ii <= 6; ii++) {
    memset(&opts2, 0, sizeof(opts2));
    ClearFails();
    SetAllocFail(ii);
    EXPECT_EQ(ARES_ENOMEM, ares_save_options(channel, &opts2, &optmask2)) << ii;
    // May still have allocations even after ARES_ENOMEM return code.
    ares_destroy_options(&opts2);
  }
  ares_destroy_options(&opts);
  ares_destroy(channel);
}

TEST_F(LibraryTest, SaveOptionsIpv6OnlyAndMixedServers)
{
  ares_channel_t *channel = nullptr;
  ASSERT_EQ(ARES_SUCCESS, ares_init(&channel));
  ASSERT_NE(nullptr, channel);

  /* Clearing all servers leaves the channel outside ARES_CONFIG_CHECK, so
   * ares_save_options() returns ARES_ENODATA with nulled pointers. */
  ASSERT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel, ""));
  {
    struct ares_options opts;
    int                 optmask = 0;
    memset(&opts, 0, sizeof(opts));
    EXPECT_EQ(ARES_ENODATA, ares_save_options(channel, &opts, &optmask));
    EXPECT_EQ(nullptr, opts.servers);
    ares_destroy_options(&opts);
  }

  /* IPv6-only servers: ares_options can only hold IPv4 addresses, so saving
   * must succeed with zero IPv4 servers and perform no allocation. */
  ASSERT_EQ(
    ARES_SUCCESS,
    ares_set_servers_csv(channel, "2001:4860:4860::8888,2606:4700:4700::1111"));

  struct ares_options opts;
  int                 optmask = 0;
  memset(&opts, 0, sizeof(opts));
  SetAllocFail(1);
  EXPECT_EQ(ARES_SUCCESS, ares_save_options(channel, &opts, &optmask));
  ClearFails();
  EXPECT_NE(0, optmask & ARES_OPT_SERVERS);
  EXPECT_EQ(0, opts.nservers);
  EXPECT_EQ(nullptr, opts.servers);
  ares_destroy_options(&opts);

  ares_channel_t *dup = nullptr;
  ASSERT_EQ(ARES_SUCCESS, ares_dup(&dup, channel));
  ASSERT_NE(nullptr, dup);
  char *csv = ares_get_servers_csv(dup);
  ASSERT_NE(nullptr, csv);
  EXPECT_STREQ("[2001:4860:4860::8888]:53,[2606:4700:4700::1111]:53", csv);
  ares_free_string(csv);
  ares_destroy(dup);

  /* Mixed IPv4 and IPv6 servers: only IPv4 entries are saved, in order. */
  ASSERT_EQ(ARES_SUCCESS,
            ares_set_servers_csv(
              channel, "2001:4860:4860::8888,1.2.3.4,2606:4700:4700::1111,"
                       "5.6.7.8,9.10.11.12,13.14.15.16,17.18.19.20"));
  optmask = 0;
  memset(&opts, 0, sizeof(opts));
  EXPECT_EQ(ARES_SUCCESS, ares_save_options(channel, &opts, &optmask));
  EXPECT_NE(0, optmask & ARES_OPT_SERVERS);
  ASSERT_EQ(5, opts.nservers);
  ASSERT_NE(nullptr, opts.servers);
  EXPECT_EQ(htonl(0x01020304), opts.servers[0].s_addr);
  EXPECT_EQ(htonl(0x05060708), opts.servers[1].s_addr);
  EXPECT_EQ(htonl(0x090a0b0c), opts.servers[2].s_addr);
  EXPECT_EQ(htonl(0x0d0e0f10), opts.servers[3].s_addr);
  EXPECT_EQ(htonl(0x11121314), opts.servers[4].s_addr);
  ares_destroy_options(&opts);

  ares_destroy(channel);
}

TEST_F(LibraryTest, SaveOptionsDomainsAndSortlistRoundTripAndOom)
{
  ares_channel_t     *channel = nullptr;
  ares_channel_t     *reinit  = nullptr;
  struct ares_options opts;
  struct ares_options saved;
  struct ares_options saved2;
  int                 optmask       = 0;
  int                 saved_optmask = 0;
  int                 saved2_mask   = 0;
  const char *domain_names[] = { "d0.example", "d1.example", "d2.example",
                                 "d3.example", "d4.example", "d5.example" };
  char       *domains[6];

  for (size_t i = 0; i < 6; i++) {
    domains[i] = const_cast<char *>(domain_names[i]);
  }

  memset(&opts, 0, sizeof(opts));
  opts.domains  = domains;
  opts.ndomains = 6;
  optmask       = ARES_OPT_DOMAINS;

  ASSERT_EQ(ARES_SUCCESS, ares_init_options(&channel, &opts, optmask));
  ASSERT_NE(nullptr, channel);
  ASSERT_EQ(
    ARES_SUCCESS,
    ares_set_servers_csv(channel, "1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4,5.5.5.5"));
  ASSERT_EQ(
    ARES_SUCCESS,
    ares_set_sortlist(
      channel,
      "10.0.0.0/8 192.168.0.0/16 172.16.0.0/12 127.0.0.0/8 2001:db8::/32"));

  /* Save, re-initialize a fresh channel from the saved options, and save again
   * to confirm servers, domains, and sortlist survive both directions. */
  memset(&saved, 0, sizeof(saved));
  ASSERT_EQ(ARES_SUCCESS, ares_save_options(channel, &saved, &saved_optmask));
  EXPECT_NE(0, saved_optmask & ARES_OPT_SERVERS);
  EXPECT_NE(0, saved_optmask & ARES_OPT_DOMAINS);
  EXPECT_NE(0, saved_optmask & ARES_OPT_SORTLIST);
  EXPECT_EQ(5, saved.nservers);
  EXPECT_EQ(6, saved.ndomains);
  EXPECT_EQ(5, saved.nsort);

  ASSERT_EQ(ARES_SUCCESS, ares_init_options(&reinit, &saved, saved_optmask));
  ASSERT_NE(nullptr, reinit);
  memset(&saved2, 0, sizeof(saved2));
  ASSERT_EQ(ARES_SUCCESS, ares_save_options(reinit, &saved2, &saved2_mask));
  ASSERT_EQ(saved.nservers, saved2.nservers);
  ASSERT_EQ(saved.ndomains, saved2.ndomains);
  ASSERT_EQ(saved.nsort, saved2.nsort);
  for (int i = 0; i < saved.nservers; i++) {
    EXPECT_EQ(saved.servers[i].s_addr, saved2.servers[i].s_addr);
  }
  for (int i = 0; i < saved.ndomains; i++) {
    EXPECT_STREQ(saved.domains[i], saved2.domains[i]);
  }
  for (int i = 0; i < saved.nsort; i++) {
    EXPECT_EQ(0, memcmp(&saved.sortlist[i], &saved2.sortlist[i],
                        sizeof(struct apattern)));
  }
  ares_destroy_options(&saved);
  ares_destroy_options(&saved2);
  ares_destroy(reinit);

  /* Exhaustively fail every allocation inside ares_save_options() and confirm
   * clean ARES_ENOMEM handling and safe cleanup with ares_destroy_options(). */
  bool succeeded = false;
  for (int ii = 1; ii <= 63; ii++) {
    struct ares_options oom_opts;
    int                 oom_mask = 0;
    memset(&oom_opts, 0, sizeof(oom_opts));
    ClearFails();
    SetAllocFail(ii);
    int rc = ares_save_options(channel, &oom_opts, &oom_mask);
    ares_destroy_options(&oom_opts);
    if (rc == ARES_SUCCESS) {
      succeeded = true;
      break;
    }
    EXPECT_EQ(ARES_ENOMEM, rc) << ii;
  }
  ClearFails();
  EXPECT_TRUE(succeeded);

  /* Empty sortlist saves cleanly with a NULL pointer. */
  ASSERT_EQ(ARES_SUCCESS, ares_set_sortlist(channel, ""));
  memset(&saved, 0, sizeof(saved));
  saved_optmask = 0;
  EXPECT_EQ(ARES_SUCCESS, ares_save_options(channel, &saved, &saved_optmask));
  EXPECT_NE(0, saved_optmask & ARES_OPT_SORTLIST);
  EXPECT_EQ(0, saved.nsort);
  EXPECT_EQ(nullptr, saved.sortlist);
  ares_destroy_options(&saved);

#ifndef CARES_SYMBOL_HIDING
  /* Empty domain list saves cleanly with a NULL pointer. */
  ares_array_destroy(channel->domains);
  channel->domains = nullptr;
  memset(&saved, 0, sizeof(saved));
  saved_optmask = 0;
  EXPECT_EQ(ARES_SUCCESS, ares_save_options(channel, &saved, &saved_optmask));
  EXPECT_NE(0, saved_optmask & ARES_OPT_DOMAINS);
  EXPECT_EQ(0, saved.ndomains);
  EXPECT_EQ(nullptr, saved.domains);
  ares_destroy_options(&saved);
#endif

  ares_destroy(channel);

  /* ares_destroy_options() handles NULL, zero, and negative ndomains safely. */
  ares_destroy_options(nullptr);
  memset(&saved, 0, sizeof(saved));
  saved.domains = (char **)malloc(sizeof(char *));
  ASSERT_NE(nullptr, saved.domains);
  saved.ndomains = 0;
  ares_destroy_options(&saved);

  memset(&saved, 0, sizeof(saved));
  saved.domains = (char **)malloc(sizeof(char *));
  ASSERT_NE(nullptr, saved.domains);
  saved.ndomains = -1;
  ares_destroy_options(&saved);
}

TEST_F(LibraryTest, FailChannelInit) {
  EXPECT_EQ(ARES_SUCCESS,
            ares_library_init_mem(ARES_LIB_INIT_ALL,
                                  &LibraryTest::amalloc,
                                  &LibraryTest::afree,
                                  &LibraryTest::arealloc));
  SetAllocFail(1);
  ares_channel_t *channel = nullptr;
  EXPECT_EQ(ARES_ENOMEM, ares_init(&channel));
  EXPECT_EQ(nullptr, channel);
  ares_library_cleanup();
}

// CARES_THREADS implies ares_threadsafety() is true
#ifdef CARES_THREADS
// Build a CSV list of n distinct IPv4 servers.
static std::string ConfigRaceServerCsv(size_t n)
{
  std::string csv;
  for (size_t i = 0; i < n; i++) {
    if (i != 0) {
      csv += ",";
    }
    csv += "127.0." + std::to_string((i / 250) + 1) + "." +
           std::to_string((i % 250) + 1) + ":5353";
  }
  return csv;
}

// Readers snapshot the channel configuration (via ares_dup() or
// ares_save_options()) while a writer thread keeps swapping the server list
// between a short and a long one.  The configuration must only be read under
// the channel lock; otherwise the saved server array is sized from one list
// and filled from another (heap-buffer-overflow under ASAN).
static void ConfigRaceRun(bool use_dup, size_t reader_loops)
{
  const size_t        nreaders  = 4;
  const std::string   small_csv = ConfigRaceServerCsv(4);
  const std::string   large_csv = ConfigRaceServerCsv(400);
  ares_channel_t     *channel   = nullptr;
  std::atomic<size_t> readers_done(0);

  EXPECT_EQ(ARES_SUCCESS, ares_init_options(&channel, nullptr, 0));
  ASSERT_NE(nullptr, channel);
  EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel, small_csv.c_str()));

  // Writer runs until every reader finished; readers are bounded so the
  // whole test is bounded.
  std::thread              writer([&]() {
    size_t i = 0;
    while (readers_done.load() < nreaders) {
      ares_set_servers_csv(channel,
                           (i++ & 1) ? large_csv.c_str() : small_csv.c_str());
    }
  });

  std::vector<std::thread> readers;
  for (size_t r = 0; r < nreaders; r++) {
    readers.emplace_back([&]() {
      for (size_t i = 0; i < reader_loops; i++) {
        if (use_dup) {
          ares_channel_t *dup = nullptr;
          EXPECT_EQ(ARES_SUCCESS, ares_dup(&dup, channel));
          if (dup != nullptr) {
            ares_destroy(dup);
          }
        } else {
          struct ares_options opts;
          int                 optmask = 0;
          memset(&opts, 0, sizeof(opts));
          EXPECT_EQ(ARES_SUCCESS, ares_save_options(channel, &opts, &optmask));
          EXPECT_NE(0, optmask & ARES_OPT_SERVERS);
          EXPECT_TRUE(opts.nservers == 4 || opts.nservers == 400);
          ares_destroy_options(&opts);
        }
      }
      readers_done++;
    });
  }

  for (auto &t : readers) {
    t.join();
  }
  writer.join();
  ares_destroy(channel);
}

TEST_F(LibraryTest, DupConcurrentSetServers)
{
  ConfigRaceRun(true, 20);
}

TEST_F(LibraryTest, SaveOptionsConcurrentSetServers)
{
  ConfigRaceRun(false, 20000);
}
#endif

#ifndef WIN32
TEST_F(LibraryTest, EnvInit) {
  ares_channel_t *channel = nullptr;
  EnvValue v1("LOCALDOMAIN", "this.is.local");
  EnvValue v2("RES_OPTIONS", "options debug ndots:3 retry:3 rotate retrans:2");
  EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));
  ares_destroy(channel);
}

/* Container tests also run with internal symbols hidden. */
static const char *ChannelDomainAt(const ares_channel_t *channel, size_t idx)
{
  auto entry =
    static_cast<char * const *>(ares_array_at_const(channel->domains, idx));
  return entry ? *entry : nullptr;
}

static bool ChannelHasDomain(const ares_channel_t *channel, const char *domain)
{
  for (size_t i = 0; i < ares_array_len(channel->domains); i++) {
    const char *entry = ChannelDomainAt(channel, i);
    if (entry && strcmp(entry, domain) == 0) {
      return true;
    }
  }
  return false;
}

TEST_F(LibraryTest, EnvInitNoEnv)
{
  ares_channel_t *channel = nullptr;
  EnvValue        v1("LOCALDOMAIN", "this.is.local");
  EnvValue        v2("RES_OPTIONS", "options ndots:7");

  /* The environment is honored by default */
  EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));
  EXPECT_EQ(7, (int)channel->ndots);
  EXPECT_TRUE(ChannelHasDomain(channel, "this.is.local"));
  ares_destroy(channel);
  channel = nullptr;

  /* ... but not with ARES_FLAG_NOENV */
  struct ares_options opts;
  memset(&opts, 0, sizeof(opts));
  opts.flags = ARES_FLAG_NOENV;
  EXPECT_EQ(ARES_SUCCESS, ares_init_options(&channel, &opts, ARES_OPT_FLAGS));
  EXPECT_NE(7, (int)channel->ndots);
  EXPECT_FALSE(ChannelHasDomain(channel, "this.is.local"));

#  ifndef CARES_SYMBOL_HIDING
  /* and it stays ignored across a reinit */
  EXPECT_EQ(ARES_SUCCESS, ares_reinit(channel));
  /* The reinit runs on its own thread when threading is available, wait for
   * it before looking at the result */
  if (channel->reinit_thread != NULL) {
    void *rv;
    EXPECT_EQ(ARES_SUCCESS, ares_thread_join(channel->reinit_thread, &rv));
    channel->reinit_thread = NULL;
  }
  EXPECT_NE(7, (int)channel->ndots);
  EXPECT_FALSE(ChannelHasDomain(channel, "this.is.local"));
#  endif
  ares_destroy(channel);
}

TEST_F(LibraryTest, EnvInitBogusAttempts)
{
  ares_channel_t *channel = nullptr;
  EnvValue v1("RES_OPTIONS", "options attempts:4294967295");
  EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));

  channel->optmask |= ARES_OPT_TRIES;

  struct ares_options opts;
  memset(&opts, 0, sizeof(opts));
  int optmask = 0;
  EXPECT_EQ(ARES_SUCCESS, ares_save_options(channel, &opts, &optmask));
  /* The absurd attempt count must be ignored rather than turned into an
   * effectively unbounded retry loop. */
  EXPECT_EQ(3, opts.tries);

  ares_destroy(channel);
}

TEST_F(LibraryTest, EnvInitModernOptions) {
  ares_channel_t *channel = nullptr;
  EnvValue v1("LOCALDOMAIN", "this.is.local");
  EnvValue v2("RES_OPTIONS", "options debug retrans:2 ndots:3 attempts:4 timeout:5 rotate");
  EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));

  channel->optmask |= ARES_OPT_TRIES;
  channel->optmask |= ARES_OPT_TIMEOUTMS;

  struct ares_options opts;
  memset(&opts, 0, sizeof(opts));
  int optmask = 0;
  EXPECT_EQ(ARES_SUCCESS, ares_save_options(channel, &opts, &optmask));
  EXPECT_EQ(5000, opts.timeout);
  EXPECT_EQ(4, opts.tries);

  ares_destroy(channel);
}

TEST_F(LibraryTest, EnvInitLocalDomainSearchList)
{
  /* resolv.conf(5): LOCALDOMAIN is a list of search domains, all of which must
   * be used, not just the first.  glibc splits it on space or tab; LOCALDOMAIN
   * doesn't go through the resolv.conf line handling that converts tabs. */
  static const char *values[] = { "first.example.com second.example.com",
                                  "first.example.com\tsecond.example.com" };
  size_t             i;

  for (i = 0; i < sizeof(values) / sizeof(*values); i++) {
    SCOPED_TRACE(values[i]);
    ares_channel_t *channel = nullptr;
    EnvValue        v1("LOCALDOMAIN", values[i]);
    EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));

    channel->optmask |= ARES_OPT_DOMAINS;

    struct ares_options opts;
    memset(&opts, 0, sizeof(opts));
    int optmask = 0;
    EXPECT_EQ(ARES_SUCCESS, ares_save_options(channel, &opts, &optmask));
    EXPECT_EQ(2, opts.ndomains);
    if (opts.ndomains == 2) {
      EXPECT_EQ(std::string("first.example.com"), std::string(opts.domains[0]));
      EXPECT_EQ(std::string("second.example.com"),
                std::string(opts.domains[1]));
    }
    ares_destroy_options(&opts);
    ares_destroy(channel);
  }
}

// A LOCALDOMAIN with no usable entry carries no search domain.  It used to be
// taken for an allocation failure, which makes ares_init_by_sysconfig() drop
// the whole system resolver configuration: RES_OPTIONS, read right after it,
// and the system servers were silently lost and the channel fell back to
// 127.0.0.1 (or ARES_ENOSERVER with ARES_FLAG_NO_DFLT_SVR).
TEST_F(LibraryTest, EnvInitEmptyLocalDomain)
{
  static const char *values[] = {
    "",         /* empty */
    " ",        /* whitespace only */
    "\t",       /* a tab, which also separates entries */
    ",",        /* delimiters only */
    " ,\t ",    /* delimiters and whitespace */
    "\xff\xfe", /* not UTF8 */
    "a\x01b",   /* control byte */
  };

  for (size_t i = 0; i < sizeof(values) / sizeof(*values); i++) {
    SCOPED_TRACE(i);
    ares_channel_t *channel = nullptr;
    EnvValue        v1("LOCALDOMAIN", values[i]);
    EnvValue        v2("RES_OPTIONS", "options ndots:7");
    EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));
    /* The rest of the environment was still applied */
    EXPECT_EQ(7, (int)channel->ndots);
    ares_destroy(channel);
  }
}

// The same for an empty RES_OPTIONS: it holds no option, but used to be taken
// for an allocation failure, dropping LOCALDOMAIN and the system servers.
TEST_F(LibraryTest, EnvInitEmptyResOptions)
{
  static const char *values[] = { "", " ", "\t" };
  ares_channel_t    *channel  = nullptr;
  char              *servers;
  std::string        expected_servers;

  {
    EnvValue v1("LOCALDOMAIN", "example.com");
    EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));
    servers = ares_get_servers_csv(channel);
    ASSERT_NE(nullptr, servers);
    expected_servers = servers;
    ares_free_string(servers);
    ares_destroy(channel);
  }

  for (size_t i = 0; i < sizeof(values) / sizeof(*values); i++) {
    SCOPED_TRACE(i);
    channel = nullptr;
    EnvValue v1("LOCALDOMAIN", "example.com");
    EnvValue v2("RES_OPTIONS", values[i]);
    EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));

    channel->optmask |= ARES_OPT_DOMAINS;

    struct ares_options opts;
    memset(&opts, 0, sizeof(opts));
    int optmask = 0;
    EXPECT_EQ(ARES_SUCCESS, ares_save_options(channel, &opts, &optmask));
    EXPECT_EQ(1, opts.ndomains);
    if (opts.ndomains == 1) {
      EXPECT_EQ(std::string("example.com"), std::string(opts.domains[0]));
    }
    ares_destroy_options(&opts);

    /* The system servers were kept */
    servers = ares_get_servers_csv(channel);
    ASSERT_NE(nullptr, servers);
    EXPECT_EQ(expected_servers, std::string(servers));
    ares_free_string(servers);
    ares_destroy(channel);
  }
}

TEST_F(LibraryTest, EnvInitAllocFail) {
  ares_channel_t *channel;
  EnvValue v1("LOCALDOMAIN", "this.is.local");
  EnvValue v2("RES_OPTIONS", "options debug ndots:3 retry:3 rotate retrans:2");
  for (int ii = 1; ii <= 10; ii++) {
    ClearFails();
    SetAllocFail(ii);
    channel = nullptr;
    int rc = ares_init(&channel);
    if (rc == ARES_SUCCESS) {
      ares_destroy(channel);
    } else {
      EXPECT_EQ(ARES_ENOMEM, rc);
    }
  }
}
#endif

TEST_F(DefaultChannelTest, SetAddresses) {
  ares_set_local_ip4(channel_, 0x01020304);
  byte addr6[16] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10};
  ares_set_local_ip6(channel_, addr6);
  ares_set_local_dev(channel_, "dummy");
}

TEST_F(DefaultChannelTest, SetSortlistFailures) {
  EXPECT_EQ(ARES_ENODATA, ares_set_sortlist(nullptr, "1.2.3.4"));
  EXPECT_EQ(ARES_EBADSTR, ares_set_sortlist(channel_, "111.111.111.111*/16"));
  EXPECT_EQ(ARES_EBADSTR, ares_set_sortlist(channel_, "111.111.111.111/255.255.255.240*"));
  EXPECT_EQ(ARES_EBADSTR, ares_set_sortlist(channel_, "1 0123456789012345"));
  EXPECT_EQ(ARES_EBADSTR, ares_set_sortlist(channel_, "1 /01234567890123456789012345678901"));
  EXPECT_EQ(ARES_EBADSTR, ares_set_sortlist(channel_, "xyzzy ; lwk"));
  EXPECT_EQ(ARES_EBADSTR, ares_set_sortlist(channel_, "xyzzy ; 0x123"));
}

TEST_F(DefaultChannelTest, SetSortlistVariants) {
  EXPECT_EQ(ARES_SUCCESS, ares_set_sortlist(channel_, "1.2.3.4"));
  EXPECT_EQ(ARES_SUCCESS, ares_set_sortlist(channel_, "1.2.3.4 ; 2.3.4.5"));
  EXPECT_EQ(ARES_SUCCESS, ares_set_sortlist(channel_, "1.2.3.4/26;1234::5678/126;4.5.6.7;5678::1234"));
  EXPECT_EQ(ARES_SUCCESS, ares_set_sortlist(channel_, " 1.2.3.4/26 1234::5678/126   4.5.6.7 5678::1234  "));
  EXPECT_EQ(ARES_SUCCESS, ares_set_sortlist(channel_, "129.1.1.1"));
  EXPECT_EQ(ARES_SUCCESS, ares_set_sortlist(channel_, "192.1.1.1"));
  EXPECT_EQ(ARES_SUCCESS, ares_set_sortlist(channel_, "224.1.1.1"));
  EXPECT_EQ(ARES_SUCCESS, ares_set_sortlist(channel_, "225.1.1.1"));
}

TEST_F(DefaultChannelTest, SetSortlistEmptyReplaces) {
  // ares_set_sortlist(3) replaces the configured sortlist with the one given,
  // so a string with no entries leaves the channel with no sortlist.  An
  // empty string is not an allocation failure.
  const char *empty[] = { "", " ", " ; " };

  for (const char *sortstr : empty) {
    struct ares_options opts;
    int                 optmask = 0;

    SCOPED_TRACE(std::string("sortstr \"") + sortstr + "\"");
    EXPECT_EQ(ARES_SUCCESS,
              ares_set_sortlist(channel_, "1.2.3.0/24 1234::5678"));
    EXPECT_EQ(ARES_SUCCESS, ares_set_sortlist(channel_, sortstr));

    memset(&opts, 0, sizeof(opts));
    EXPECT_EQ(ARES_SUCCESS, ares_save_options(channel_, &opts, &optmask));
    EXPECT_NE(0, optmask & ARES_OPT_SORTLIST);
    EXPECT_EQ(0, opts.nsort);
    EXPECT_EQ(nullptr, opts.sortlist);
    ares_destroy_options(&opts);
  }
}

TEST_F(DefaultChannelTest, SetSortlistAllocFail) {
  for (int ii = 1; ii <= 3; ii++) {
    ClearFails();
    SetAllocFail(ii);
    EXPECT_EQ(ARES_ENOMEM, ares_set_sortlist(channel_, "12.13.0.0/16 1234::5678/40 1.2.3.4")) << ii;
  }
}

#ifdef USE_WINSOCK
TEST(Init, NoLibraryInit) {
  ares_channel_t *channel = nullptr;
  EXPECT_EQ(ARES_ENOTINITIALIZED, ares_init(&channel));
}
#endif

#ifdef HAVE_CONTAINER
// These tests rely on the ability of non-root users to create a chroot
// using Linux namespaces.


// The library uses a variety of information sources to initialize a channel,
// in particular to determine:
//  - search: the search domains to use
//  - servers: the name servers to use
//  - lookup: whether to check files or DNS or both (e.g. "fb")
//  - options: various resolver options
//  - sortlist: the order of preference for IP addresses
//
// The first source from the following list is used:
//  - init_by_options(): explicitly specified values in struct ares_options
//  - init_by_environment(): values from the environment:
//     - LOCALDOMAIN -> search (space-separated list)
//     - RES_OPTIONS -> options
//  - init_by_resolv_conf(): values from various config files:
//     - /etc/resolv.conf -> search, lookup, servers, sortlist, options
//     - /etc/nsswitch.conf -> lookup
//     - /etc/host.conf -> lookup
//     - /etc/svc.conf -> lookup
//  - init_by_defaults(): fallback values:
//     - gethostname(3) -> domain
//     - "fb" -> lookup

NameContentList filelist = {
  {"/etc/resolv.conf", "nameserver 1.2.3.4\n"
                       "sortlist 1.2.3.4/16 2.3.4.5\n"
                       "search first.com second.com\n"},
  {"/etc/hosts", "3.4.5.6 ahostname.com\n"},
  {"/etc/nsswitch.conf", "hosts: files\n"}};
CONTAINED_TEST_F(LibraryTest, ContainerChannelInit,
                 "myhostname", "mydomainname.org", filelist) {
  ares_channel_t *channel = nullptr;
  EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));
  std::string actual = GetNameServers(channel);
  std::string expected = "1.2.3.4:53";
  EXPECT_EQ(expected, actual);
  EXPECT_EQ(2U, ares_array_len(channel->domains));
  EXPECT_STREQ("first.com", ChannelDomainAt(channel, 0));
  EXPECT_STREQ("second.com", ChannelDomainAt(channel, 1));

  HostResult result;
  ares_gethostbyname(channel, "ahostname.com", AF_INET, HostCallback, &result);
  ProcessWork(channel, NoExtraFDs, nullptr);
  EXPECT_TRUE(result.done_);
  std::stringstream ss;
  ss << result.host_;

  EXPECT_EQ("{'ahostname.com' aliases=[] addrs=[3.4.5.6]}", ss.str());

  ares_destroy(channel);
  return HasFailure();
}

CONTAINED_TEST_F(LibraryTest, ContainerSortlistOptionInit,
                 "myhostname", "mydomainname.org", filelist) {
  ares_channel_t *channel = nullptr;
  struct ares_options opts;
  memset(&opts, 0, sizeof(opts));
  int optmask = 0;
  optmask |= ARES_OPT_SORTLIST;
  opts.nsort = 0;
  // Explicitly specifying an empty sortlist in the options should override the
  // environment.
  EXPECT_EQ(ARES_SUCCESS, ares_init_options(&channel, &opts, optmask));
  EXPECT_EQ(0, channel->nsort);
  EXPECT_EQ(nullptr, channel->sortlist);
  EXPECT_EQ(ARES_OPT_SORTLIST, (channel->optmask & ARES_OPT_SORTLIST));

  ares_destroy(channel);
  return HasFailure();
}

NameContentList fullresolv = {
  {"/etc/resolv.conf", " nameserver   1.2.3.4 \n"
                       "search   first.com second.com\n"
                       "lookup bind\n"
                       "options debug ndots:5\n"
                       "sortlist 1.2.3.4/16 2.3.4.5\n"}};
CONTAINED_TEST_F(LibraryTest, ContainerFullResolvInit,
                 "myhostname", "mydomainname.org", fullresolv) {
  ares_channel_t *channel = nullptr;
  EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));

  EXPECT_EQ(std::string("b"), std::string(channel->lookups));
  EXPECT_EQ(5, channel->ndots);

  ares_destroy(channel);
  return HasFailure();
}

// A "search" or "domain" line with no domain in it is not an allocation
// failure.  It used to make the rest of resolv.conf be dropped, leaving the
// channel with the loopback fallback server only.
NameContentList emptysearch = {
  { "/etc/resolv.conf", "nameserver 1.2.3.4\n"
                        "search first.com\n"
                        "search ,\n"
                        "options ndots:5\n" }
};

CONTAINED_TEST_F(LibraryTest, ContainerEmptySearchInit, "myhostname",
                 "mydomainname.org", emptysearch)
{
  ares_channel_t *channel = nullptr;
  EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));

  std::string actual   = GetNameServers(channel);
  std::string expected = "1.2.3.4:53";
  EXPECT_EQ(expected, actual);
  EXPECT_EQ(5, channel->ndots);
  EXPECT_EQ(0U, ares_array_len(channel->domains));

  ares_destroy(channel);
  return HasFailure();
}

// Unicode (IDN) search domains from resolv.conf are converted to their
// punycode form; entries that cannot be converted are dropped.
NameContentList idnresolv = {
  {"/etc/resolv.conf", "nameserver 1.2.3.4\n"
                       "search bücher.de first.com \xF0\x9F\x98\x80.com"
                       " münchen.example\n"}};
CONTAINED_TEST_F(LibraryTest, ContainerIDNResolvInit,
                 "myhostname", "mydomainname.org", idnresolv) {
  ares_channel_t *channel = nullptr;
  EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));
  /* Fail cleanly rather than crash the container child on a regression
   * (ASSERT_* can't be used in the non-void test body); the nullptr check
   * must precede any dereference, including the length check below */
  if (channel == nullptr) {
    return true;
  }

  EXPECT_EQ((size_t)3, ares_array_len(channel->domains));
  EXPECT_STREQ("xn--bcher-kva.de", ChannelDomainAt(channel, 0));
  EXPECT_STREQ("first.com", ChannelDomainAt(channel, 1));
  EXPECT_STREQ("xn--mnchen-3ya.example", ChannelDomainAt(channel, 2));

  ares_destroy(channel);
  return HasFailure();
}

// Allow path for resolv.conf to be configurable
NameContentList myresolvconf = {
  {"/tmp/myresolv.cnf", " nameserver   1.2.3.4 \n"
                       "search   first.com second.com\n"
                       "lookup bind\n"
                       "options debug ndots:5\n"
                       "sortlist 1.2.3.4/16 2.3.4.5\n"}};
CONTAINED_TEST_F(LibraryTest, ContainerMyResolvConfInit,
                 "myhostname", "mydomain.org", myresolvconf) {
  char filename[] = "/tmp/myresolv.cnf";
  ares_channel_t *channel = nullptr;
  struct ares_options options;
  memset(&options, 0, sizeof(options));
  options.resolvconf_path = strdup(filename);
  int optmask = ARES_OPT_RESOLVCONF;
  EXPECT_EQ(ARES_SUCCESS, ares_init_options(&channel, &options, optmask));

  optmask = 0;
  free(options.resolvconf_path);
  options.resolvconf_path = NULL;

  EXPECT_EQ(ARES_SUCCESS, ares_save_options(channel, &options, &optmask));
  EXPECT_EQ(ARES_OPT_RESOLVCONF, (optmask & ARES_OPT_RESOLVCONF));
  EXPECT_EQ(std::string(filename), std::string(options.resolvconf_path));

  ares_destroy_options(&options);
  ares_destroy(channel);
  return HasFailure();
}

// Allow hosts path to be configurable
NameContentList myhosts = {
  {"/tmp/hosts", "10.0.12.26     foobar\n"
                 "2001:A0:C::1A  foobar\n"}};
CONTAINED_TEST_F(LibraryTest, ContainerMyHostsInit,
                 "myhostname", "mydomain.org", myhosts) {
  char filename[] = "/tmp/hosts";
  ares_channel_t *channel = nullptr;
  struct ares_options options;

  options.hosts_path = strdup(filename);
  int optmask = ARES_OPT_HOSTS_FILE;
  EXPECT_EQ(ARES_SUCCESS, ares_init_options(&channel, &options, optmask));
  memset(&options, 0, sizeof(options));
  optmask = 0;
  free(options.hosts_path);
  options.hosts_path = NULL;

  EXPECT_EQ(ARES_SUCCESS, ares_save_options(channel, &options, &optmask));
  EXPECT_EQ(ARES_OPT_HOSTS_FILE, (optmask & ARES_OPT_HOSTS_FILE));
  EXPECT_EQ(std::string(filename), std::string(options.hosts_path));

  ares_destroy_options(&options);
  ares_destroy(channel);
  return HasFailure();
}

NameContentList svcconf = {
  {"/etc/resolv.conf", "nameserver 1.2.3.4\n"
                       "search first.com second.com\n"},
  {"/etc/svc.conf", "hosts= bind\n"}};
CONTAINED_TEST_F(LibraryTest, ContainerSvcConfInit,
                 "myhostname", "mydomainname.org", svcconf) {
  ares_channel_t *channel = nullptr;
  EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));

  EXPECT_EQ(std::string("b"), std::string(channel->lookups));

  ares_destroy(channel);
  return HasFailure();
}

// AIX /etc/netsvc.conf uses address-family-suffixed tokens (bind4/bind6,
// local4/local6).  Ensure these are recognized rather than dropped.
NameContentList netsvcconf = {
  {"/etc/resolv.conf", "nameserver 1.2.3.4\n"
                       "search first.com second.com\n"},
  {"/etc/netsvc.conf", "hosts = bind4, local4\n"}};
CONTAINED_TEST_F(LibraryTest, ContainerNetsvcConfAIXSuffix,
                 "myhostname", "mydomainname.org", netsvcconf) {
  ares_channel_t *channel = nullptr;
  EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));

  /* "bf" (not the default "fb") proves the bind4/local4 tokens were parsed. */
  EXPECT_EQ(std::string("bf"), std::string(channel->lookups));

  ares_destroy(channel);
  return HasFailure();
}

NameContentList malformedresolvconflookup = {
  {"/etc/resolv.conf", "nameserver 1.2.3.4\n"
                       "lookup garbage\n"}};  // malformed line
CONTAINED_TEST_F(LibraryTest, ContainerMalformedResolvConfLookup,
                 "myhostname", "mydomainname.org", malformedresolvconflookup) {
  ares_channel_t *channel = nullptr;
  EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));

  EXPECT_EQ(std::string("fb"), std::string(channel->lookups));

  ares_destroy(channel);
  return HasFailure();
}

// Failures when expected config filenames are inaccessible.
class MakeUnreadable {
 public:
  explicit MakeUnreadable(const std::string& filename)
    : filename_(filename) {
    chmod(filename_.c_str(), 0000);
  }
  ~MakeUnreadable() { chmod(filename_.c_str(), 0644); }
 private:
  std::string filename_;
};

CONTAINED_TEST_F(LibraryTest, ContainerResolvConfNotReadable,
                 "myhostname", "mydomainname.org", filelist) {
  ares_channel_t *channel = nullptr;
  MakeUnreadable hide("/etc/resolv.conf");
  // Unavailable /etc/resolv.conf falls back to defaults
  EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));
  return HasFailure();
}
CONTAINED_TEST_F(LibraryTest, ContainerNsswitchConfNotReadable,
                 "myhostname", "mydomainname.org", filelist) {
  ares_channel_t *channel = nullptr;
  // Unavailable /etc/nsswitch.conf falls back to defaults.
  MakeUnreadable hide("/etc/nsswitch.conf");
  EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));

  EXPECT_EQ(std::string("fb"), std::string(channel->lookups));

  ares_destroy(channel);
  return HasFailure();
}

CONTAINED_TEST_F(LibraryTest, ContainerSvcConfNotReadable,
                 "myhostname", "mydomainname.org", svcconf) {
  ares_channel_t *channel = nullptr;
  // Unavailable /etc/svc.conf falls back to defaults.
  MakeUnreadable hide("/etc/svc.conf");
  EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));
  ares_destroy(channel);
  return HasFailure();
}

NameContentList rotateenv = {
  {"/etc/resolv.conf", "nameserver 1.2.3.4\n"
                       "search first.com second.com\n"
                       "options rotate\n"}};
CONTAINED_TEST_F(LibraryTest, ContainerRotateInit,
                 "myhostname", "mydomainname.org", rotateenv) {
  ares_channel_t *channel = nullptr;
  EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));

  EXPECT_EQ(ARES_TRUE, channel->rotate);

  ares_destroy(channel);
  return HasFailure();
}

CONTAINED_TEST_F(LibraryTest, ContainerRotateOverride,
                 "myhostname", "mydomainname.org", rotateenv) {
  ares_channel_t *channel = nullptr;
  struct ares_options opts;
  memset(&opts, 0, sizeof(opts));
  int optmask = ARES_OPT_NOROTATE;
  EXPECT_EQ(ARES_SUCCESS, ares_init_options(&channel, &opts, optmask));
  optmask = 0;
  ares_save_options(channel, &opts, &optmask);
  EXPECT_EQ(ARES_OPT_NOROTATE, (optmask & ARES_OPT_NOROTATE));
  ares_destroy_options(&opts);

  ares_destroy(channel);
  return HasFailure();
}

// Test that blacklisted IPv6 resolves are ignored.  They're filtered from any
// source, so resolv.conf is as good as any.
NameContentList blacklistedIpv6 = {
  {"/etc/resolv.conf", " nameserver 254.192.1.1\n" // 0xfe.0xc0.0x01.0x01
                       " nameserver fec0::dead\n"  // Blacklisted
                       " nameserver ffc0::c001\n"  // Not blacklisted
                       " domain first.com\n"},
  {"/etc/nsswitch.conf", "hosts: files\n"}};
CONTAINED_TEST_F(LibraryTest, ContainerBlacklistedIpv6,
                 "myhostname", "mydomainname.org", blacklistedIpv6) {
  ares_channel_t *channel = nullptr;
  EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));
  std::string actual = GetNameServers(channel);
  std::string expected = "254.192.1.1:53,"
                         "[ffc0::c001]:53";
  EXPECT_EQ(expected, actual);

  EXPECT_EQ(1U, ares_array_len(channel->domains));
  EXPECT_STREQ("first.com", ChannelDomainAt(channel, 0));

  ares_destroy(channel);
  return HasFailure();
}

NameContentList multiresolv = {
  {"/etc/resolv.conf", " nameserver 1::2 ;  ;;\n"
                       " domain first.com\n"},
  {"/etc/nsswitch.conf", "hosts: files\n"}};
CONTAINED_TEST_F(LibraryTest, ContainerMultiResolvInit,
                 "myhostname", "mydomainname.org", multiresolv) {
  ares_channel_t *channel = nullptr;
  EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));
  std::string actual = GetNameServers(channel);
  std::string expected = "[1::2]:53";
  EXPECT_EQ(expected, actual);

  EXPECT_EQ(1U, ares_array_len(channel->domains));
  EXPECT_STREQ("first.com", ChannelDomainAt(channel, 0));

  ares_destroy(channel);
  return HasFailure();
}

NameContentList systemdresolv = {
  {"/etc/resolv.conf", "nameserver 1.2.3.4\n"
                       "domain first.com\n"},
  {"/etc/nsswitch.conf", "hosts: junk resolve files\n"}};
CONTAINED_TEST_F(LibraryTest, ContainerSystemdResolvInit,
                 "myhostname", "mydomainname.org", systemdresolv) {
  ares_channel_t *channel = nullptr;
  EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));

  EXPECT_EQ(std::string("bf"), std::string(channel->lookups));

  ares_destroy(channel);
  return HasFailure();
}

NameContentList empty = {};  // no files
CONTAINED_TEST_F(LibraryTest, ContainerEmptyInit,
                 "host.domain.org", "domain.org", empty) {
  ares_channel_t *channel = nullptr;
  EXPECT_EQ(ARES_SUCCESS, ares_init(&channel));
  std::string actual = GetNameServers(channel);
  std::string expected = "127.0.0.1:53";
  EXPECT_EQ(expected, actual);

  EXPECT_EQ(1U, ares_array_len(channel->domains));
  EXPECT_STREQ("domain.org", ChannelDomainAt(channel, 0));
  EXPECT_EQ(std::string("fb"), std::string(channel->lookups));

  ares_destroy(channel);
  return HasFailure();
}

// Test that init fails if the flag to not use a default local named server is
// enabled and no other nameservers are available.
CONTAINED_TEST_F(LibraryTest, ContainerNoDfltSvrEmptyInit,
                 "myhostname", "mydomainname.org", empty) {
  ares_channel_t *channel = nullptr;
  struct ares_options opts;
  memset(&opts, 0, sizeof(opts));
  int optmask = ARES_OPT_FLAGS;
  opts.flags = ARES_FLAG_NO_DFLT_SVR;
  EXPECT_EQ(ARES_ENOSERVER, ares_init_options(&channel, &opts, optmask));

  EXPECT_EQ(nullptr, channel);
  return HasFailure();
}
// Test that init succeeds if the flag to not use a default local named server
// is enabled but other nameservers are available.
CONTAINED_TEST_F(LibraryTest, ContainerNoDfltSvrFullInit,
                 "myhostname", "mydomainname.org", filelist) {
  ares_channel_t *channel = nullptr;
  struct ares_options opts;
  memset(&opts, 0, sizeof(opts));
  int optmask = ARES_OPT_FLAGS;
  opts.flags = ARES_FLAG_NO_DFLT_SVR;
  EXPECT_EQ(ARES_SUCCESS, ares_init_options(&channel, &opts, optmask));

  std::string actual = GetNameServers(channel);
  std::string expected = "1.2.3.4:53";
  EXPECT_EQ(expected, actual);

  ares_destroy(channel);
  return HasFailure();
}

#endif

}  // namespace test
}  // namespace ares
