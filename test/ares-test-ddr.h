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
/* Discovery of Designated Resolvers: what its tests have in common */
#ifndef ARES_TEST_DDR_H
#define ARES_TEST_DDR_H

#include "ares-test.h"
#include "dns-proto.h"

#include <functional>
#include <set>
#include <string>
#include <vector>

namespace ares {
namespace test {

static const char * const kDiscovery = "_dns.resolver.arpa";

/* The DNS over TLS port of the loopback address, where nothing of the machine
 * that runs the tests is ever contacted: a connection is refused, unless there
 * is a mock server to send it to */
class DDRSocket {
public:
  DDRSocket();

  /* Whether there is a connection to a DNS over TLS service */
  bool TLSOpen() const
  {
    return !tls_.empty();
  }

  void Install(ares_channel_t *channel)
  {
    ares_set_socket_functions(channel, &funcs_, this);
  }

  /* Port of the mock server, 0 to refuse connections */
  unsigned short        port = 0;
  /* Number of connections that were tried */
  int                   attempts = 0;
  /* Number of sends until one fails, on any connection.  1 is the next. */
  int                   fail_send = 0;
  /* Fail everything that is sent to the mock server */
  bool                  fail_tls_send = false;
  /* Fail everything that is sent in plain text */
  bool                  fail_plain_send = false;
  /* Called before a connection is tried and before something is sent on it */
  std::function<void()> on_connect;
  std::function<void()> on_tls_send;

  /* Number of connections to a mock server for TLS that are still open */
  size_t Open() const
  {
    return tls_.size();
  }

private:
  static int Connect(ares_socket_t sock, const struct sockaddr *addr,
                     ares_socklen_t len, void *arg);
  static ares_ssize_t Send(ares_socket_t sock, const struct iovec *vec, int len,
                           void *arg);
  static int Close(ares_socket_t sock, void *arg);

  struct ares_socket_functions funcs_;
  std::set<ares_socket_t>      tls_;
};

/* One server, or more, that answer an address query for name.test and have no
 * designation */
class DDRMockTest : public MockChannelOptsTest {
public:
  explicit DDRMockTest(int count = 1,
                       int flags = ARES_FLAG_DNS_DDR | ARES_FLAG_EDNS,
                       int tries = 1, int family = AF_INET,
                       unsigned int cache_ttl = 0);
  ~DDRMockTest();

  void Start(QueryResult *result);
  void Lookup();
  /* The servers answer all that was sent */
  void ProcessServers();
  /* One step of Process(), except that the servers answer all that was sent
   * before c-ares reads, so it handles the answers together */
  void ProcessTogether();

protected:
  struct ServerStates {
    int good;
    int failed;
    /* How the last one was contacted */
    int flags;
  } states_ = { 0, 0, 0 };

  DNSPacket answer_;
  DNSPacket nodata_;
  DDRSocket socket_;

private:
  static struct ares_options *FillOptions(struct ares_options *opts, int flags,
                                          int tries, unsigned int cache_ttl);

  struct ares_options opts_;
};

/* A response with a designation: DNS over TLS at the loopback address, or an
 * alias if the port is 0 */
void SetDesignation(DNSPacket *rsp, const std::string &name,
                    const std::string &target, int port);

}  // namespace test
}  // namespace ares

#endif
