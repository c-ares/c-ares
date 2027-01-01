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

/* Request queue: one request for each lookup entry point, for the whole of the
 * lookup. */

#include "ares-test.h"
#include "dns-proto.h"

#include <algorithm>
#include <memory>
#include <string>
#include <vector>

extern "C" {
#include "ares_private.h"
}

using testing::DoAll;

namespace ares {
namespace test {

namespace {

#ifndef CARES_SYMBOL_HIDING
// Every lookup entry point creates one request.  A composite lookup
// (getaddrinfo, search, gethostbyname, gethostbyaddr, getnameinfo) is one
// request that owns its wire queries for the life of the lookup, and a lookup
// answered without the network creates a request too, completed through the
// deferred path like any other.  The exception is a getnameinfo result that
// needs no DNS, which is delivered without a request before the call returns.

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

// getnameinfo results that need no DNS.  They are delivered before the call
// returns, also from inside a callback, and use no request ID.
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
// the call that started it.  A getnameinfo result that needs no DNS changes no
// channel state, so it is delivered inline here too.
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

    const bool        no_request = EntryAnsweredWithoutRequest(kind);
    const std::string event =
      std::string("inner:") + ares_strerror(kind->status);
    std::vector<std::string> expected;
    if (no_request) {
      expected = { "outer-begin", event, "returned-after-inner", "outer-end" };
    } else {
      expected = { "outer-begin", "returned", "outer-end", event };
    }
    EXPECT_EQ(expected, events);
    EXPECT_EQ(1, inner.calls);
    EXPECT_EQ(std::string(kind->node), inner.node);
    EXPECT_EQ(std::string(EntryExpectedService(kind)), inner.service);
    EXPECT_EQ((ares_uint64_t)(no_request ? 0 : 1), outer.ids_used);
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
    &entry_sync_kinds[2], &entry_sync_kinds[4],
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

// Fails every allocation of a lookup started from inside a callback.
static void EntryNoAllocOuterCallback(void *arg, ares_status_t status,
                                      size_t                   timeouts,
                                      const ares_dns_record_t *dnsrec)
{
  EntryOuterArg *outer = static_cast<EntryOuterArg *>(arg);
  ares_uint64_t  id    = outer->inner->channel->next_request_id;
  (void)timeouts;
  (void)dnsrec;
  EXPECT_EQ(ARES_SUCCESS, status);

  LibraryTest::ClearFails();
  for (int ii = 1; ii <= 16; ii++) {
    LibraryTest::SetAllocFail(ii);
  }
  outer->kind->start(outer->inner);
  LibraryTest::ClearFails();

  EXPECT_EQ(1, outer->inner->calls);
  outer->ids_used = outer->inner->channel->next_request_id - id;
}

// A getnameinfo result that needs no DNS allocates nothing, so out of memory
// does not change it, also from inside a callback.
TEST_P(MockEntryRequestTest, NameInfoWithoutDnsNeedsNoMemory)
{
  size_t tested = 0;

  Answer();

  for (size_t i = 0; i < sizeof(entry_sync_kinds) / sizeof(*entry_sync_kinds);
       i++) {
    const EntryKind *kind = &entry_sync_kinds[i];
    if (!EntryAnsweredWithoutRequest(kind)) {
      continue;
    }
    SCOPED_TRACE(kind->name);
    tested++;

    EntryResult   inner(channel_);
    EntryOuterArg outer = { &inner, kind, 0 };
    ares_query_dnsrec(channel_, "cancel.example.com", ARES_CLASS_IN,
                      ARES_REC_TYPE_A, EntryNoAllocOuterCallback, &outer, NULL);
    Process();

    EXPECT_EQ(1, inner.calls);
    EXPECT_EQ(kind->status, inner.status);
    EXPECT_EQ(std::string(kind->node), inner.node);
    EXPECT_EQ(std::string(EntryExpectedService(kind)), inner.service);
    EXPECT_EQ((ares_uint64_t)0, outer.ids_used);
  }
  EXPECT_EQ((size_t)4, tested);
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

} /* namespace */

} /* namespace test */
} /* namespace ares */
