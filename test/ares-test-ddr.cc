/* MIT License
 *
 * Copyright (c) 2026 The c-ares project and its contributors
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

/* Independent behaviour tests for opt-in Verified DDR (RFC 9462).
 *
 * Each plaintext resolver is a MockServer configured on the channel via the
 * public server APIs (UDP + plain TCP).  Discovered DoT endpoints are separate
 * MockServer instances on the same loopback IP with distinct TLS ports,
 * advertised only through _dns.resolver.arpa SVCB replies.  Keeping plaintext
 * and TLS listeners on distinct ports lets tests observe UDP, plaintext TCP
 * (USEVC / truncation retry), and DDR TLS traffic independently without
 * mutating private server state. */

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

#include <atomic>
#include <chrono>
#include <functional>
#include <memory>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace ares {
namespace test {

namespace {

const char * const kDdrQname = "_dns.resolver.arpa";

/* Encode a DNS name in uncompressed wire format (empty or "." -> root). */
std::vector<byte> EncodeDnsName(const std::string &name)
{
  std::vector<byte> out;
  if (name.empty() || name == ".") {
    out.push_back(0);
    return out;
  }
  size_t pos = 0;
  while (pos < name.size()) {
    size_t dot = name.find('.', pos);
    if (dot == std::string::npos) {
      dot = name.size();
    }
    size_t len = dot - pos;
    if (len == 0) {
      break;
    }
    out.push_back(static_cast<byte>(len));
    out.insert(out.end(), name.begin() + (ptrdiff_t)pos,
               name.begin() + (ptrdiff_t)dot);
    pos = dot + 1;
  }
  out.push_back(0);
  return out;
}

void AppendU16(std::vector<byte> *out, unsigned short val)
{
  out->push_back(static_cast<byte>((val >> 8) & 0xFF));
  out->push_back(static_cast<byte>(val & 0xFF));
}

void AppendParam(std::vector<byte> *out, unsigned short key,
                 const std::vector<byte> &val)
{
  AppendU16(out, key);
  AppendU16(out, static_cast<unsigned short>(val.size()));
  out->insert(out->end(), val.begin(), val.end());
}

/* Build wire-format SVCB RDATA with keys in strictly increasing order
 * (alpn=1, port=3, ipv4hint=4, ipv6hint=6). */
std::vector<byte> BuildSvcbRdata(unsigned short           priority,
                                 const std::string       &target,
                                 const std::vector<byte> &alpn,
                                 unsigned short           port,
                                 const std::vector<byte> &ipv4hint,
                                 const std::vector<byte> &ipv6hint)
{
  std::vector<byte> rdata;
  AppendU16(&rdata, priority);
  std::vector<byte> t = EncodeDnsName(target);
  rdata.insert(rdata.end(), t.begin(), t.end());
  if (!alpn.empty()) {
    AppendParam(&rdata, 1, alpn);
  }
  if (port != 0) {
    std::vector<byte> p;
    AppendU16(&p, port);
    AppendParam(&rdata, 3, p);
  }
  if (!ipv4hint.empty()) {
    AppendParam(&rdata, 4, ipv4hint);
  }
  if (!ipv6hint.empty()) {
    AppendParam(&rdata, 6, ipv6hint);
  }
  return rdata;
}

std::vector<byte> LoopbackHint(int family)
{
  if (family == AF_INET) {
    return { 127, 0, 0, 1 };
  }
  std::vector<byte> v6(16, 0);
  v6[15] = 1;
  return v6;
}

std::unique_ptr<DNSPacket>
  MakeAPacket(const char *name, const std::vector<byte> &addr, int ttl = 100)
{
  std::unique_ptr<DNSPacket> pkt(new DNSPacket());
  pkt->set_response()
    .set_aa()
    .add_question(new DNSQuestion(name, T_A))
    .add_answer(new DNSARR(name, ttl, addr));
  return pkt;
}

std::unique_ptr<DNSPacket> MakeErrorPacket(const char *name, int rrtype,
                                           int rcode)
{
  std::unique_ptr<DNSPacket> pkt(new DNSPacket());
  pkt->set_response().set_aa().set_rcode(rcode).add_question(
    new DNSQuestion(name, rrtype));
  return pkt;
}

std::unique_ptr<DNSPacket>
  MakeSvcbReply(const char *qname, unsigned short priority,
                const std::string &target, unsigned short port, int family,
                int ttl = 120, bool include_hint = true,
                const std::vector<byte> &custom_hint = std::vector<byte>())
{
  std::vector<byte> alpn = { 3, 'd', 'o', 't' };
  std::vector<byte> v4;
  std::vector<byte> v6;
  if (include_hint) {
    std::vector<byte> hint =
      custom_hint.empty() ? LoopbackHint(family) : custom_hint;
    if (family == AF_INET) {
      v4 = hint;
    } else {
      v6 = hint;
    }
  }
  std::vector<byte> rdata =
    BuildSvcbRdata(priority, target, alpn, port, v4, v6);
  std::unique_ptr<DNSPacket> pkt(new DNSPacket());
  pkt->set_response()
    .set_aa()
    .add_question(new DNSQuestion(qname, ARES_REC_TYPE_SVCB))
    .add_answer(new DNSAddressRR(qname, ARES_REC_TYPE_SVCB, ttl, rdata));
  return pkt;
}

std::unique_ptr<DNSPacket> MakeAliasSvcbReply(const char        *qname,
                                              const std::string &target,
                                              int                ttl = 120)
{
  std::vector<byte>          rdata = BuildSvcbRdata(0, target, {}, 0, {}, {});
  std::unique_ptr<DNSPacket> pkt(new DNSPacket());
  pkt->set_response()
    .set_aa()
    .add_question(new DNSQuestion(qname, ARES_REC_TYPE_SVCB))
    .add_answer(new DNSAddressRR(qname, ARES_REC_TYPE_SVCB, ttl, rdata));
  return pkt;
}

/* HostResult with atomic call counter so event-thread tests stay race-free
 * and every test can assert callbacks run exactly once. */
struct CountedHostResult {
  std::atomic<int>         calls{ 0 };
  std::atomic<bool>        done{ false };
  int                      status   = 0;
  int                      timeouts = 0;
  HostEnt                  host;
  std::function<void(int)> on_callback;
};

void CountedHostCallback(void *data, int status, int timeouts,
                         struct hostent *hostent)
{
  CountedHostResult *res = static_cast<CountedHostResult *>(data);
  res->status            = status;
  res->timeouts          = timeouts;
  if (hostent != nullptr) {
    res->host = HostEnt(hostent);
  }
  res->calls.fetch_add(1, std::memory_order_relaxed);
  res->done.store(true, std::memory_order_release);
  if (res->on_callback) {
    res->on_callback(status);
  }
}

struct ServerStateRecord {
  std::string server;
  bool        success = false;
  int         flags   = 0;
};

void RecordServerStateCallback(const char *server_string, ares_bool_t success,
                               int flags, void *data)
{
  auto *records = static_cast<std::vector<ServerStateRecord> *>(data);
  ServerStateRecord rec;
  rec.server  = server_string != nullptr ? server_string : "";
  rec.success = (success == ARES_TRUE);
  rec.flags   = flags;
  records->push_back(rec);
}

std::string PlainServerCsv(int family, const MockServer &srv)
{
  std::stringstream ss;
  ss << "dns://" << (family == AF_INET ? "127.0.0.1" : "[::1]") << ":"
     << srv.udpport() << "?tcpport=" << srv.tcpport();
  return ss.str();
}

}  // namespace

#if !defined(CARES_USE_CRYPTO)

/* Without a TLS backend, ARES_FLAG_DNS_DDR must be a no-op: no discovery
 * query is sent and ordinary plaintext lookups work as usual. */
TEST_F(LibraryTest, DDROffSwitchNoCrypto)
{
  testing::NiceMock<MockServer> server(AF_INET, mock_port);
  struct ares_options           opts;
  memset(&opts, 0, sizeof(opts));
  opts.ndomains       = 0;
  opts.timeout        = 500;
  opts.tries          = 1;
  opts.qcache_max_ttl = 0;
  opts.flags          = ARES_FLAG_EDNS | ARES_FLAG_DNS_DDR;
  int optmask         = ARES_OPT_DOMAINS | ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES |
                        ARES_OPT_QUERY_CACHE | ARES_OPT_FLAGS;

  ares_channel_t *channel = nullptr;
  ASSERT_EQ(ARES_SUCCESS, ares_init_options(&channel, &opts, optmask));

  struct ares_addr_port_node node;
  memset(&node, 0, sizeof(node));
  node.family            = AF_INET;
  node.udp_port          = server.udpport();
  node.tcp_port          = server.tcpport();
  node.addr.addr4.s_addr = htonl(0x7F000001);
  ASSERT_EQ(ARES_SUCCESS, ares_set_servers_ports(channel, &node));

  auto rsp = MakeAPacket("nocrypto.test", { 1, 2, 3, 4 });
  EXPECT_CALL(server, OnRequest(kDdrQname, ARES_REC_TYPE_SVCB)).Times(0);
  EXPECT_CALL(server, OnRequest("nocrypto.test", T_A))
    .WillOnce(SetReply(&server, rsp.get()));

  HostResult result;
  ares_gethostbyname(channel, "nocrypto.test", AF_INET, HostCallback, &result);
  ProcessWork(
    channel, [&]() { return server.fds(); },
    [&](ares_socket_t fd) { server.ProcessFD(fd); });
  EXPECT_TRUE(result.done_);
  EXPECT_EQ(ARES_SUCCESS, result.status_);
  EXPECT_EQ(1u, server.UDPQueries());

  ares_destroy(channel);
}

#elif !defined(CARES_SYMBOL_HIDING)

/* Fixture for opt-in Verified DDR behaviour tests.
 *
 * Manages an arbitrary set of plaintext MockServers (configured on channel_)
 * and DoT MockServers (each with its own TlsServerCtx, advertised via SVCB
 * records rather than channel configuration). */
class DDRTest : public LibraryTest {
public:
  typedef testing::NiceMock<MockServer> NiceMockServer;

  struct Config {
    int          family         = AF_INET;
    int          flags          = ARES_FLAG_EDNS | ARES_FLAG_DNS_DDR;
    unsigned int timeout_ms     = 500;
    int          tries          = 2;
    unsigned int qcache_max_ttl = 0;
    bool         rotate         = false;
    bool         event_thread   = false;
    unsigned int retry_chance   = 0;
    unsigned int retry_delay_ms = 0;
    size_t       plain_count    = 1;
  };

  ~DDRTest() override
  {
    DestroyChannel();
  }

  void DestroyChannel()
  {
    if (channel_ != nullptr) {
      JoinReinitThread();
      ares_destroy(channel_);
      channel_ = nullptr;
    }
  }

  void InitChannel(const Config &cfg)
  {
    DestroyChannel();
    plain_servers_.clear();
    dot_servers_.clear();
    dot_ctxs_.clear();
    family_       = cfg.family;
    event_thread_ = cfg.event_thread;

    struct ares_options opts;
    memset(&opts, 0, sizeof(opts));
    opts.ndomains       = 0;
    opts.timeout        = (int)cfg.timeout_ms;
    opts.tries          = cfg.tries;
    opts.qcache_max_ttl = cfg.qcache_max_ttl;
    opts.flags          = cfg.flags;
    int optmask  = ARES_OPT_DOMAINS | ARES_OPT_TIMEOUTMS | ARES_OPT_TRIES |
                   ARES_OPT_QUERY_CACHE | ARES_OPT_FLAGS;
    optmask     |= cfg.rotate ? ARES_OPT_ROTATE : ARES_OPT_NOROTATE;
    if (cfg.retry_chance > 0) {
      opts.server_failover_opts.retry_chance =
        static_cast<unsigned short>(cfg.retry_chance);
      opts.server_failover_opts.retry_delay  = cfg.retry_delay_ms;
      optmask                               |= ARES_OPT_SERVER_FAILOVER;
    }
#  ifdef CARES_THREADS
    if (cfg.event_thread) {
      opts.evsys  = ARES_EVSYS_DEFAULT;
      optmask    |= ARES_OPT_EVENT_THREAD;
    }
#  endif

    ASSERT_EQ(ARES_SUCCESS, ares_init_options(&channel_, &opts, optmask));
    ASSERT_NE(nullptr, channel_);

    for (size_t i = 0; i < cfg.plain_count; i++) {
      plain_servers_.emplace_back(new NiceMockServer(cfg.family, mock_port));
    }
    ConfigurePlainServers();
  }

  void ConfigurePlainServers()
  {
    if (plain_servers_.empty()) {
      return;
    }
    std::vector<struct ares_addr_port_node> nodes(plain_servers_.size());
    for (size_t i = 0; i < plain_servers_.size(); i++) {
      memset(&nodes[i], 0, sizeof(nodes[i]));
      nodes[i].next     = (i + 1 < nodes.size()) ? &nodes[i + 1] : nullptr;
      nodes[i].family   = family_;
      nodes[i].udp_port = plain_servers_[i]->udpport();
      nodes[i].tcp_port = plain_servers_[i]->tcpport();
      if (family_ == AF_INET) {
        nodes[i].addr.addr4.s_addr = htonl(0x7F000001);
      } else {
        nodes[i].addr.addr6._S6_un._S6_u8[15] = 1;
      }
    }
    ASSERT_EQ(ARES_SUCCESS, ares_set_servers_ports(channel_, nodes.data()));
  }

  /* Add a mock DoT listener on the same loopback IP and optionally trust its
   * CA in channel_->crypto_ctx.  Returns the server index in dot_servers_. */
  size_t AddDoTServer(TlsCertKind kind, bool trust = true,
                      TlsServerCtx::Alpn alpn = TlsServerCtx::Dot)
  {
    std::shared_ptr<TlsServerCtx> ctx = TlsServerCtx::Create(kind);
    if (ctx == nullptr) {
      ADD_FAILURE() << "TlsServerCtx::Create failed for cert kind " << kind;
      return 0;
    }
    ctx->alpn = alpn;
    std::unique_ptr<NiceMockServer> srv(new NiceMockServer(family_, mock_port));
    srv->SetTLSCtx(ctx);
    if (trust) {
      TrustCA(channel_, *ctx);
    }
    dot_ctxs_.push_back(ctx);
    dot_servers_.push_back(std::move(srv));
    return dot_servers_.size() - 1;
  }

  /* Inject a mock server's CA into a channel's trust store.
   * Uses internal ares_tls_set_cadata() because c-ares has no public API to
   * load an in-memory test CA without touching the host trust store. */
  void TrustCA(ares_channel_t *chan, const TlsServerCtx &ctx)
  {
    std::string ca = ctx.CaPEM();
    ASSERT_EQ(ARES_SUCCESS,
              ares_tls_set_cadata(
                chan->crypto_ctx,
                reinterpret_cast<const unsigned char *>(ca.data()), ca.size()));
  }

  NiceMockServer &Plain(size_t idx = 0)
  {
    return *plain_servers_[idx];
  }

  NiceMockServer &Dot(size_t idx = 0)
  {
    return *dot_servers_[idx];
  }

  TlsServerCtx &DotCtx(size_t idx = 0)
  {
    return *dot_ctxs_[idx];
  }

  std::set<ares_socket_t> AllMockFDs() const
  {
    std::set<ares_socket_t> fds;
    for (const auto &s : plain_servers_) {
      auto sfds = s->fds();
      fds.insert(sfds.begin(), sfds.end());
    }
    for (const auto &s : dot_servers_) {
      auto sfds = s->fds();
      fds.insert(sfds.begin(), sfds.end());
    }
    return fds;
  }

  void ProcessMockFD(ares_socket_t fd)
  {
    for (auto &s : plain_servers_) {
      s->ProcessFD(fd);
    }
    for (auto &s : dot_servers_) {
      s->ProcessFD(fd);
    }
  }

  /* Pump manual or event-thread loop until stop_pred() returns true, the
   * channel has no more work, or max_ms elapses (preventing any hang). */
  void ProcessUntil(const std::function<bool()> &stop_pred,
                    unsigned int max_ms = 4500, ares_channel_t *chan = nullptr)
  {
    if (chan == nullptr) {
      chan = channel_;
    }
    auto deadline =
      std::chrono::steady_clock::now() + std::chrono::milliseconds(max_ms);

    if (event_thread_ && chan == channel_) {
      while (!stop_pred()) {
        if (ares_queue_active_queries(chan) == 0) {
          break;
        }
        auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
          break;
        }
        auto rem_ms =
          std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
            .count();
        struct timeval tv;
        long           slice_ms = rem_ms < 10 ? (long)rem_ms : 10;
        tv.tv_sec               = slice_ms / 1000;
        tv.tv_usec              = (slice_ms % 1000) * 1000;
        PumpMockFDsOnly(&tv);
      }
      return;
    }

    while (!stop_pred()) {
      auto now = std::chrono::steady_clock::now();
      if (now >= deadline) {
        break;
      }
      fd_set readers;
      fd_set writers;
      fd_set excepts;
      FD_ZERO(&readers);
      FD_ZERO(&writers);
      FD_ZERO(&excepts);
      int nfds = ares_fds(chan, &readers, &writers);
      if (nfds == 0) {
        break;
      }
      /* On Winsock, a failed non-blocking connect() is reported via exceptfds
       * rather than writefds.  Watch every writable socket in exceptfds too
       * and forward ready exceptions as writable to ares_process(). */
      excepts = writers;
      struct timeval tv;
      struct timeval cap;
      auto           rem_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
          .count();
      long slice_ms       = rem_ms < 25 ? (long)rem_ms : 25;
      cap.tv_sec          = slice_ms / 1000;
      cap.tv_usec         = (slice_ms % 1000) * 1000;
      struct timeval *tvp = ares_timeout(chan, &cap, &tv);
      if (tvp == nullptr) {
        break;
      }
      std::set<ares_socket_t> mfds = AllMockFDs();
      for (ares_socket_t fd : mfds) {
        FD_SET(fd, &readers);
        if ((int)fd + 1 > nfds) {
          nfds = (int)fd + 1;
        }
      }
      int rc = select(nfds, &readers, &writers, &excepts, tvp);
      if (rc < 0) {
        break;
      }
#  ifdef _WIN32
      for (u_int i = 0; i < excepts.fd_count; i++) {
        FD_SET(excepts.fd_array[i], &writers);
      }
#  else
      for (int fd = 0; fd < nfds; fd++) {
        if (FD_ISSET(fd, &excepts)) {
          FD_SET(fd, &writers);
        }
      }
#  endif
      ares_process(chan, &readers, &writers);
      for (ares_socket_t fd : mfds) {
        if (FD_ISSET(fd, &readers)) {
          ProcessMockFD(fd);
        }
      }
    }
  }

  void Process(unsigned int max_ms = 4500, ares_channel_t *chan = nullptr)
  {
    ProcessUntil([]() { return false; }, max_ms, chan);
  }

  /* Wait for the background ares_reinit() thread to finish.
   * Uses internal channel_->reinit_thread because c-ares has no public
   * synchronization API to await completion of ares_reinit(). */
  void JoinReinitThread()
  {
#  ifdef CARES_THREADS
    if (channel_ != nullptr && channel_->reinit_thread != NULL) {
      void *rv = NULL;
      EXPECT_EQ(ARES_SUCCESS, ares_thread_join(channel_->reinit_thread, &rv));
      channel_->reinit_thread = NULL;
    }
#  endif
  }

  void ReinitAndWait()
  {
    ASSERT_EQ(ARES_SUCCESS, ares_reinit(channel_));
    JoinReinitThread();
  }

  /* Store packets kept alive for the duration of the test so MockServer's
   * raw DNSPacket* pointer stays valid. */
  DNSPacket *Keep(std::unique_ptr<DNSPacket> pkt)
  {
    DNSPacket *raw = pkt.get();
    packets_.push_back(std::move(pkt));
    return raw;
  }

  /* Helper: set up a single plain server + valid DoT server ready to upgrade
   * on discovery, returning {discovery_pkt, confirm_pkt}. */
  std::pair<DNSPacket *, DNSPacket *> SetupStandardUpgrade(size_t plain_idx = 0,
                                                           size_t dot_idx   = 0,
                                                           int    ttl = 120)
  {
    DNSPacket *disc = Keep(MakeSvcbReply(kDdrQname, 1, "dot.test",
                                         Dot(dot_idx).tcpport(), family_, ttl));
    DNSPacket *conf =
      Keep(MakeErrorPacket(kDdrQname, ARES_REC_TYPE_SVCB, NOERROR));
    ON_CALL(Plain(plain_idx), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
      .WillByDefault(SetReply(&Plain(plain_idx), disc));
    ON_CALL(Dot(dot_idx), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
      .WillByDefault(SetReply(&Dot(dot_idx), conf));
    return std::make_pair(disc, conf);
  }

protected:
  void PumpMockFDsOnly(struct timeval *tv)
  {
    fd_set                  readers;
    int                     nfds = 0;
    std::set<ares_socket_t> mfds = AllMockFDs();
    FD_ZERO(&readers);
    for (ares_socket_t fd : mfds) {
      FD_SET(fd, &readers);
      if ((int)fd + 1 > nfds) {
        nfds = (int)fd + 1;
      }
    }
    if (nfds == 0) {
      ares_sleep_time(5);
      return;
    }
    if (select(nfds, &readers, nullptr, nullptr, tv) > 0) {
      for (ares_socket_t fd : mfds) {
        if (FD_ISSET(fd, &readers)) {
          ProcessMockFD(fd);
        }
      }
    }
  }

  int                                          family_       = AF_INET;
  bool                                         event_thread_ = false;
  ares_channel_t                              *channel_      = nullptr;
  std::vector<std::unique_ptr<NiceMockServer>> plain_servers_;
  std::vector<std::unique_ptr<NiceMockServer>> dot_servers_;
  std::vector<std::shared_ptr<TlsServerCtx>>   dot_ctxs_;
  std::vector<std::unique_ptr<DNSPacket>>      packets_;
};

/* ========================================================================= *
 * Group 0: Harness self-checks (must pass today without DDR implementation)
 * ========================================================================= */

/* Verify per-transport query counters (UDP vs plain TCP vs TLS) and multiple
 * servers returning distinct answers on ordinary plaintext channels. */
TEST_F(DDRTest, HarnessPlainAndMultiServerCounters)
{
  Config cfg;
  cfg.flags       = ARES_FLAG_EDNS;
  cfg.plain_count = 2;
  cfg.tries       = 2;
  InitChannel(cfg);

  DNSPacket *s0 = Keep(MakeAPacket("s0.test", { 1, 1, 1, 1 }));
  DNSPacket *sf = Keep(MakeErrorPacket("s1.test", T_A, SERVFAIL));
  DNSPacket *s1 = Keep(MakeAPacket("s1.test", { 2, 2, 2, 2 }));
  ON_CALL(Plain(0), OnRequest("s0.test", T_A))
    .WillByDefault(SetReply(&Plain(0), s0));
  ON_CALL(Plain(0), OnRequest("s1.test", T_A))
    .WillByDefault(SetReply(&Plain(0), sf));
  ON_CALL(Plain(1), OnRequest("s1.test", T_A))
    .WillByDefault(SetReply(&Plain(1), s1));

  CountedHostResult res0;
  ares_gethostbyname(channel_, "s0.test", AF_INET, CountedHostCallback, &res0);
  Process();
  EXPECT_EQ(1, res0.calls.load());
  EXPECT_EQ(ARES_SUCCESS, res0.status);
  ASSERT_EQ(1u, res0.host.addrs_.size());
  EXPECT_EQ("1.1.1.1", res0.host.addrs_[0]);
  EXPECT_EQ(1u, Plain(0).UDPQueries());
  EXPECT_EQ(0u, Plain(0).PlainTCPQueries());
  EXPECT_EQ(0u, Plain(0).TLSQueries());
  EXPECT_EQ(0u, Plain(1).UDPQueries());

  CountedHostResult res1;
  ares_gethostbyname(channel_, "s1.test", AF_INET, CountedHostCallback, &res1);
  Process();
  EXPECT_EQ(1, res1.calls.load());
  EXPECT_EQ(ARES_SUCCESS, res1.status);
  ASSERT_EQ(1u, res1.host.addrs_.size());
  EXPECT_EQ("2.2.2.2", res1.host.addrs_[0]);
  EXPECT_EQ(2u, Plain(0).UDPQueries());
  EXPECT_EQ(1u, Plain(1).UDPQueries());

  /* Also verify plain TCP counting with USEVC. */
  Config tcp_cfg;
  tcp_cfg.flags = ARES_FLAG_EDNS | ARES_FLAG_USEVC;
  InitChannel(tcp_cfg);
  DNSPacket *rtcp = Keep(MakeAPacket("tcp.test", { 3, 3, 3, 3 }));
  ON_CALL(Plain(0), OnRequest("tcp.test", T_A))
    .WillByDefault(SetReply(&Plain(0), rtcp));
  CountedHostResult restcp;
  ares_gethostbyname(channel_, "tcp.test", AF_INET, CountedHostCallback,
                     &restcp);
  Process();
  EXPECT_EQ(1, restcp.calls.load());
  EXPECT_EQ(ARES_SUCCESS, restcp.status);
  EXPECT_EQ(0u, Plain(0).UDPQueries());
  EXPECT_EQ(1u, Plain(0).PlainTCPQueries());
  EXPECT_EQ(0u, Plain(0).TLSQueries());
  EXPECT_EQ(1u, Plain(0).TCPAccepted());
}

/* Verify MockServer::StopTCP() and TLSQueries() against an ordinary dns+tls://
 * channel: first query succeeds over TLS, then StopTCP() causes prompt refusal.
 */
TEST_F(DDRTest, HarnessDoTStopTCP)
{
  Config cfg;
  cfg.flags       = ARES_FLAG_EDNS;
  cfg.tries       = 1;
  cfg.timeout_ms  = 3500;
  cfg.plain_count = 0;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);

  std::stringstream csv;
  csv << "dns+tls://127.0.0.1:" << Dot(0).tcpport() << "?verify=strict";
  ASSERT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel_, csv.str().c_str()));

  DNSPacket *ok = Keep(MakeAPacket("ok.test", { 1, 2, 3, 4 }));
  ON_CALL(Dot(0), OnRequest("ok.test", T_A))
    .WillByDefault(SetReply(&Dot(0), ok));

  CountedHostResult r1;
  ares_gethostbyname(channel_, "ok.test", AF_INET, CountedHostCallback, &r1);
  Process();
  ASSERT_EQ(1, r1.calls.load());
  ASSERT_EQ(ARES_SUCCESS, r1.status);
  EXPECT_EQ(1u, Dot(0).TLSQueries());
  EXPECT_EQ(0u, Dot(0).UDPQueries());
  EXPECT_EQ(0u, Dot(0).PlainTCPQueries());
  EXPECT_EQ(1u, Dot(0).TCPAccepted());

  Dot(0).StopTCP();
  CountedHostResult r2;
  auto              t0 = std::chrono::steady_clock::now();
  ares_gethostbyname(channel_, "ok.test", AF_INET, CountedHostCallback, &r2);
  Process();
  auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - t0)
                   .count();
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_ECONNREFUSED, r2.status);
  EXPECT_LT(elapsed, 3000);
}

/* Verify MockServer::SetTCPAcceptSilent(true) accepts the TCP connection and
 * stays silent until the client times out. */
TEST_F(DDRTest, HarnessDoTTCPAcceptSilent)
{
  Config cfg;
  cfg.flags       = ARES_FLAG_EDNS;
  cfg.tries       = 1;
  cfg.timeout_ms  = 250;
  cfg.plain_count = 0;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);
  Dot(0).SetTCPAcceptSilent(true);

  std::stringstream csv;
  csv << "dns+tls://127.0.0.1:" << Dot(0).tcpport() << "?verify=strict";
  ASSERT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel_, csv.str().c_str()));

  CountedHostResult r;
  ares_gethostbyname(channel_, "silent.test", AF_INET, CountedHostCallback, &r);
  Process();
  EXPECT_EQ(1, r.calls.load());
  EXPECT_EQ(ARES_ETIMEOUT, r.status);
  EXPECT_GE(Dot(0).TCPAccepted(), 1u);
  EXPECT_EQ(0u, Dot(0).TLSQueries());
}

/* Verify strict IP verification rejects certs without the resolver's address
 * (wrong IP, DNS-name-only, and untrusted CA) on an ordinary dns+tls:// channel
 * today. */
TEST_F(DDRTest, HarnessDoTBadCertsRefused)
{
  struct BadCertCase {
    TlsCertKind kind;
    bool        trust;
  };

  const BadCertCase cases[] = {
    { kTlsCertIPv4Wrong, true  },
    { kTlsCertValid,     true  },
    { kTlsCertIPv4,      false },
  };
  for (const auto &c : cases) {
    Config cfg;
    cfg.flags       = ARES_FLAG_EDNS;
    cfg.tries       = 1;
    cfg.timeout_ms  = 2000;
    cfg.plain_count = 0;
    InitChannel(cfg);
    AddDoTServer(c.kind, c.trust, TlsServerCtx::Dot);

    std::stringstream csv;
    csv << "dns+tls://127.0.0.1:" << Dot(0).tcpport() << "?verify=strict";
    ASSERT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel_, csv.str().c_str()));

    CountedHostResult r;
    ares_gethostbyname(channel_, "badcert.test", AF_INET, CountedHostCallback,
                       &r);
    Process();
    EXPECT_EQ(1, r.calls.load());
    EXPECT_EQ(ARES_ECONNREFUSED, r.status);
    EXPECT_GE(Dot(0).TCPAccepted(), 1u);
    EXPECT_EQ(0u, Dot(0).TLSQueries());
  }
}

/* ========================================================================= *
 * Group 1: Off switch (flag off, already DoT, cache hit) — passes today
 * ========================================================================= */

TEST_F(DDRTest, OffSwitchFlagDisabled)
{
  Config cfg;
  cfg.flags = ARES_FLAG_EDNS; /* ARES_FLAG_DNS_DDR intentionally omitted */
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);
  SetupStandardUpgrade();

  DNSPacket *ok = Keep(MakeAPacket("plain.test", { 1, 2, 3, 4 }));
  EXPECT_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB)).Times(0);
  EXPECT_CALL(Plain(0), OnRequest("plain.test", T_A))
    .WillOnce(SetReply(&Plain(0), ok));

  CountedHostResult r;
  ares_gethostbyname(channel_, "plain.test", AF_INET, CountedHostCallback, &r);
  Process();
  EXPECT_EQ(1, r.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r.status);
  EXPECT_EQ(1u, Plain(0).UDPQueries());
  EXPECT_EQ(0u, Dot(0).TCPAccepted());
}

TEST_F(DDRTest, OffSwitchServerAlreadyDoT)
{
  Config cfg;
  cfg.flags       = ARES_FLAG_EDNS | ARES_FLAG_DNS_DDR;
  cfg.plain_count = 0;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);

  std::stringstream csv;
  csv << "dns+tls://127.0.0.1:" << Dot(0).tcpport() << "?verify=strict";
  ASSERT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel_, csv.str().c_str()));

  DNSPacket *ok = Keep(MakeAPacket("already-dot.test", { 1, 2, 3, 4 }));
  EXPECT_CALL(Dot(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB)).Times(0);
  EXPECT_CALL(Dot(0), OnRequest("already-dot.test", T_A))
    .WillOnce(SetReply(&Dot(0), ok));

  CountedHostResult r;
  ares_gethostbyname(channel_, "already-dot.test", AF_INET, CountedHostCallback,
                     &r);
  Process();
  EXPECT_EQ(1, r.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r.status);
  EXPECT_EQ(1u, Dot(0).TLSQueries());
  EXPECT_EQ(0u, Dot(0).UDPQueries());
}

/* Discovery must not probe a lower tier when configured DoT fails. */
TEST_F(DDRTest, NoDiscoveryBelowConfiguredDoT)
{
  Config cfg;
  cfg.timeout_ms = 5000; /* a slow handshake must not use up a try */
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, false);
  std::stringstream csv;
  csv << PlainServerCsv(cfg.family, Plain())
      << ",dns+tls://127.0.0.1:" << Dot().tcpport() << "?verify=strict";
  ASSERT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel_, csv.str().c_str()));

  EXPECT_CALL(Plain(), OnRequest(testing::_, testing::_)).Times(0);
  CountedHostResult result;
  ares_gethostbyname(channel_, "tier.test", AF_INET, CountedHostCallback,
                     &result);
  Process();
  EXPECT_EQ(1, result.calls.load());
  EXPECT_EQ(ARES_ECONNREFUSED, result.status);
  EXPECT_EQ(2u, Dot().TCPAccepted());
  EXPECT_EQ(0u, Plain().PlaintextQueries());
}

/* With downgrade allowed, the plaintext tier is still upgraded when used. */
TEST_F(DDRTest, DiscoveryAfterAllowedDowngrade)
{
  Config cfg;
  cfg.flags      |= ARES_FLAG_DNS_ALLOW_DOWNGRADE;
  cfg.timeout_ms  = 5000; /* as above */
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, false);
  AddDoTServer(kTlsCertIPv4);
  SetupStandardUpgrade(0, 1);
  std::stringstream csv;
  csv << "dns+tls://127.0.0.1:" << Dot(0).tcpport() << "?verify=strict,"
      << PlainServerCsv(cfg.family, Plain());
  ASSERT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel_, csv.str().c_str()));

  auto a = Keep(MakeAPacket("tier.test", { 1, 2, 3, 4 }));
  ON_CALL(Dot(1), OnRequest("tier.test", T_A))
    .WillByDefault(SetReply(&Dot(1), a));
  CountedHostResult result;
  ares_gethostbyname(channel_, "tier.test", AF_INET, CountedHostCallback,
                     &result);
  Process();
  EXPECT_EQ(1, result.calls.load());
  EXPECT_EQ(ARES_SUCCESS, result.status);
  EXPECT_EQ(1u, Dot(0).TCPAccepted());
  EXPECT_EQ(0u, Dot(0).TLSQueries());
  EXPECT_EQ(1u, Plain().PlaintextQueries());
  EXPECT_EQ(2u, Dot(1).TLSQueries());
}

TEST_F(DDRTest, OffSwitchCacheHit)
{
  Config cfg;
  cfg.flags          = ARES_FLAG_EDNS | ARES_FLAG_DNS_DDR;
  cfg.qcache_max_ttl = 300;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);
  SetupStandardUpgrade();

  /* Pre-populate the query cache without sending a network query, so the
   * server stays completely unexplored.  Uses internal ares_qcache_insert()
   * because there is no public API to seed the query cache. */
  ares_dns_record_t *req  = NULL;
  ares_dns_record_t *resp = NULL;
  ares_dns_rr_t     *rr   = NULL;
  struct in_addr     addr;
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_create_query(&req, "cached.test", ARES_CLASS_IN,
                                         ARES_REC_TYPE_A, 0, ARES_FLAG_RD, 0));
  char *key = ares_qcache_calc_key(req);
  ASSERT_NE(nullptr, key);
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_create(&resp, 0, ARES_FLAG_QR, ARES_OPCODE_QUERY,
                                   ARES_RCODE_NOERROR));
  ASSERT_EQ(ARES_SUCCESS,
            ares_dns_record_query_add(resp, "cached.test", ARES_REC_TYPE_A,
                                      ARES_CLASS_IN));
  ASSERT_EQ(ARES_SUCCESS, ares_dns_record_rr_add(&rr, resp, ARES_SECTION_ANSWER,
                                                 "cached.test", ARES_REC_TYPE_A,
                                                 ARES_CLASS_IN, 300));
  addr.s_addr = htonl(0x01020304);
  ASSERT_EQ(ARES_SUCCESS, ares_dns_rr_set_addr(rr, ARES_RR_A_ADDR, &addr));

  ares_timeval_t now;
  ares_tvnow(&now);
  ares_query_t dummy_query;
  memset(&dummy_query, 0, sizeof(dummy_query));
  dummy_query.qcache_key = key;
  ASSERT_EQ(ARES_SUCCESS,
            ares_qcache_insert(channel_, &now, &dummy_query, resp));
  ares_free(key);
  ares_dns_record_destroy(resp);

  EXPECT_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB)).Times(0);
  EXPECT_CALL(Plain(0), OnRequest("cached.test", T_A)).Times(0);
  EXPECT_CALL(Dot(0), OnRequest(::testing::_, ::testing::_)).Times(0);

  QueryResult qr;
  ASSERT_EQ(ARES_SUCCESS,
            ares_send_dnsrec(channel_, req, QueryCallback, &qr, nullptr));
  ares_dns_record_destroy(req);
  Process();
  EXPECT_TRUE(qr.done_);
  EXPECT_EQ(ARES_SUCCESS, qr.status_);
  EXPECT_EQ(0u, Plain(0).PlaintextQueries());
  EXPECT_EQ(0u, Dot(0).TCPAccepted());
}

/* ========================================================================= *
 * Group 2: Normal upgrade (IPv4 & IPv6, confirm rcodes, concurrent, priority
 *          fallback, alias following, USEVC / truncation separation)
 * ========================================================================= */

class DDRFamilyTest : public DDRTest,
                      public ::testing::WithParamInterface<int> {};

TEST_P(DDRFamilyTest, UpgradeBasic)
{
  const int fam = GetParam();
  Config    cfg;
  cfg.family = fam;
  cfg.tries  = 1;
  InitChannel(cfg);
  AddDoTServer(fam == AF_INET ? kTlsCertIPv4 : kTlsCertIPv6, true,
               TlsServerCtx::Dot);
  auto       up = SetupStandardUpgrade();

  DNSPacket *r1 = Keep(MakeAPacket("first.test", { 1, 2, 3, 4 }));
  DNSPacket *r2 = Keep(MakeAPacket("second.test", { 5, 6, 7, 8 }));
  ON_CALL(Plain(0), OnRequest("first.test", T_A))
    .WillByDefault(SetReply(&Plain(0), r1));
  ON_CALL(Plain(0), OnRequest("second.test", T_A))
    .WillByDefault(SetReply(&Plain(0), r2));
  ON_CALL(Dot(0), OnRequest("first.test", T_A))
    .WillByDefault(SetReply(&Dot(0), r1));
  ON_CALL(Dot(0), OnRequest("second.test", T_A))
    .WillByDefault(SetReply(&Dot(0), r2));

  size_t plain_svcb = 0;
  size_t plain_user = 0;
  size_t dot_svcb   = 0;
  size_t dot_user   = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      plain_svcb++;
      EXPECT_FALSE(Plain(0).LastRequestTCP());
      Plain(0).SetReply(up.first);
    });
  ON_CALL(Plain(0), OnRequest("first.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      plain_user++;
      Plain(0).SetReply(r1);
    });
  ON_CALL(Dot(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      dot_svcb++;
      EXPECT_TRUE(Dot(0).LastRequestTLS());
      Dot(0).SetReply(up.second);
    });
  ON_CALL(Dot(0), OnRequest("first.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      dot_user++;
      EXPECT_TRUE(Dot(0).LastRequestTLS());
      Dot(0).SetReply(r1);
    });

  /* First user query: plaintext carries only discovery; user query rides TLS
   * on the same connection used for confirmation. */
  CountedHostResult res1;
  ares_gethostbyname(channel_, "first.test", AF_INET, CountedHostCallback,
                     &res1);
  Process();
  EXPECT_EQ(1, res1.calls.load());
  EXPECT_EQ(ARES_SUCCESS, res1.status);
  EXPECT_EQ(0, res1.timeouts);
  ASSERT_EQ(1u, res1.host.addrs_.size());
  EXPECT_EQ("1.2.3.4", res1.host.addrs_[0]);
  EXPECT_EQ(1u, plain_svcb);
  EXPECT_EQ(0u, plain_user);
  EXPECT_EQ(1u, Plain(0).UDPQueries());
  EXPECT_EQ(0u, Plain(0).PlainTCPQueries());
  EXPECT_EQ(1u, dot_svcb);
  EXPECT_EQ(1u, dot_user);
  EXPECT_EQ(1, Dot(0).TLSFullHandshakes());
  EXPECT_EQ(0, Dot(0).TLSResumedHandshakes());
  EXPECT_TRUE(DotCtx(0).saw_dot);

  /* Second lookup must reuse the verified state without discovering again. */
  CountedHostResult res2;
  ares_gethostbyname(channel_, "second.test", AF_INET, CountedHostCallback,
                     &res2);
  Process();
  EXPECT_EQ(1, res2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, res2.status);
  ASSERT_EQ(1u, res2.host.addrs_.size());
  EXPECT_EQ("5.6.7.8", res2.host.addrs_[0]);
  EXPECT_EQ(1u, plain_svcb);
  EXPECT_EQ(1u, dot_svcb);
  EXPECT_EQ(3u, Dot(0).TLSQueries());
  EXPECT_EQ(1u, Plain(0).PlaintextQueries());
}

INSTANTIATE_TEST_SUITE_P(AddressFamilies, DDRFamilyTest,
                         ::testing::ValuesIn(ares::test::families),
                         PrintFamily);

/* Per plan revision 1 (D7): any DNS reply (including SERVFAIL / REFUSED) on
 * the strict-verified candidate TLS connection confirms the endpoint. */
class DDRConfirmRcodeTest : public DDRTest,
                            public ::testing::WithParamInterface<int> {};

TEST_P(DDRConfirmRcodeTest, UpgradeConfirmErrorRcode)
{
  Config cfg;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);

  DNSPacket *disc =
    Keep(MakeSvcbReply(kDdrQname, 1, "dot.test", Dot(0).tcpport(), AF_INET));
  DNSPacket *conf =
    Keep(MakeErrorPacket(kDdrQname, ARES_REC_TYPE_SVCB, GetParam()));
  DNSPacket *ans = Keep(MakeAPacket("confirm.test", { 1, 2, 3, 4 }));

  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&Plain(0), disc));
  ON_CALL(Plain(0), OnRequest("confirm.test", T_A))
    .WillByDefault(SetReply(&Plain(0), ans));
  ON_CALL(Dot(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&Dot(0), conf));
  ON_CALL(Dot(0), OnRequest("confirm.test", T_A))
    .WillByDefault(SetReply(&Dot(0), ans));

  CountedHostResult r;
  ares_gethostbyname(channel_, "confirm.test", AF_INET, CountedHostCallback,
                     &r);
  Process();
  EXPECT_EQ(1, r.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r.status);
  EXPECT_EQ(2u, Dot(0).TLSQueries());
  EXPECT_EQ(1u, Plain(0).UDPQueries());
  EXPECT_EQ(1, Dot(0).TLSFullHandshakes());
}

INSTANTIATE_TEST_SUITE_P(ConfirmRcodes, DDRConfirmRcodeTest,
                         ::testing::Values(SERVFAIL, REFUSED),
                         [](const testing::TestParamInfo<int> &info) {
                           return info.param == SERVFAIL ? "SERVFAIL"
                                                         : "REFUSED";
                         });

TEST_F(DDRTest, UpgradeConcurrentQueries)
{
  Config cfg;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);
  SetupStandardUpgrade();

  const char *names[3] = { "c1.test", "c2.test", "c3.test" };
  for (int i = 0; i < 3; i++) {
    DNSPacket *p = Keep(MakeAPacket(names[i], { 1, 2, 3, (byte)(i + 1) }));
    ON_CALL(Plain(0), OnRequest(names[i], T_A))
      .WillByDefault(SetReply(&Plain(0), p));
    ON_CALL(Dot(0), OnRequest(names[i], T_A))
      .WillByDefault(SetReply(&Dot(0), p));
  }

  CountedHostResult res[3];
  for (int i = 0; i < 3; i++) {
    ares_gethostbyname(channel_, names[i], AF_INET, CountedHostCallback,
                       &res[i]);
  }
  Process();
  for (int i = 0; i < 3; i++) {
    EXPECT_EQ(1, res[i].calls.load());
    EXPECT_EQ(ARES_SUCCESS, res[i].status);
    EXPECT_EQ(0, res[i].timeouts);
  }
  /* Only one discovery query in plaintext; all three user queries + confirm
   * ride one TLS connection. */
  EXPECT_EQ(1u, Plain(0).PlaintextQueries());
  EXPECT_EQ(4u, Dot(0).TLSQueries());
  EXPECT_EQ(1, Dot(0).TLSFullHandshakes());
}

/* Priority 1 fails certificate verification; client falls back to priority 2
 * and upgrades cleanly without leaking the user query to plaintext. */
TEST_F(DDRTest, UpgradePriorityFallback)
{
  Config cfg;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4Wrong, true, TlsServerCtx::Dot); /* idx 0: bad */
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);      /* idx 1: good */

  std::vector<byte>          alpn = { 3, 'd', 'o', 't' };
  std::vector<byte>          hint = { 127, 0, 0, 1 };
  std::unique_ptr<DNSPacket> disc(new DNSPacket());
  disc->set_response()
    .set_aa()
    .add_question(new DNSQuestion(kDdrQname, ARES_REC_TYPE_SVCB))
    .add_answer(new DNSAddressRR(
      kDdrQname, ARES_REC_TYPE_SVCB, 120,
      BuildSvcbRdata(1, "bad.test", alpn, Dot(0).tcpport(), hint, {})))
    .add_answer(new DNSAddressRR(
      kDdrQname, ARES_REC_TYPE_SVCB, 120,
      BuildSvcbRdata(2, "good.test", alpn, Dot(1).tcpport(), hint, {})));
  DNSPacket *disc_ptr = Keep(std::move(disc));
  DNSPacket *conf =
    Keep(MakeErrorPacket(kDdrQname, ARES_REC_TYPE_SVCB, NOERROR));
  DNSPacket *ans = Keep(MakeAPacket("prio.test", { 1, 2, 3, 4 }));

  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&Plain(0), disc_ptr));
  ON_CALL(Plain(0), OnRequest("prio.test", T_A))
    .WillByDefault(SetReply(&Plain(0), ans));
  ON_CALL(Dot(1), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&Dot(1), conf));
  ON_CALL(Dot(1), OnRequest("prio.test", T_A))
    .WillByDefault(SetReply(&Dot(1), ans));

  CountedHostResult r;
  ares_gethostbyname(channel_, "prio.test", AF_INET, CountedHostCallback, &r);
  Process();
  EXPECT_EQ(1, r.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r.status);
  EXPECT_GE(Dot(0).TCPAccepted(), 1u);
  EXPECT_EQ(0u, Dot(0).TLSQueries());
  EXPECT_EQ(2u, Dot(1).TLSQueries());
  EXPECT_EQ(1u, Plain(0).PlaintextQueries());
}

/* AliasMode 1 hop: _dns.resolver.arpa -> alias.test, where TargetName="." is
 * legal after leaving resolver.arpa (RFC 9460 §2.5.2, RFC 9462 §4).  Per plan
 * revision 2 (D7), confirmation on the candidate TLS connection always queries
 * _dns.resolver.arpa SVCB, not the alias target. */
TEST_F(DDRTest, UpgradeAliasOneHop)
{
  Config cfg;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);

  DNSPacket *hop1 = Keep(MakeAliasSvcbReply(kDdrQname, "alias.test"));
  DNSPacket *hop2 =
    Keep(MakeSvcbReply("alias.test", 1, ".", Dot(0).tcpport(), AF_INET));
  DNSPacket *conf =
    Keep(MakeErrorPacket(kDdrQname, ARES_REC_TYPE_SVCB, NOERROR));
  DNSPacket *ans = Keep(MakeAPacket("aliased.test", { 1, 2, 3, 4 }));
  size_t     dot_confirm_svcb = 0;

  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&Plain(0), hop1));
  ON_CALL(Plain(0), OnRequest("alias.test", ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&Plain(0), hop2));
  ON_CALL(Plain(0), OnRequest("aliased.test", T_A))
    .WillByDefault(SetReply(&Plain(0), ans));
  EXPECT_CALL(Dot(0), OnRequest(::testing::_, ::testing::_))
    .Times(::testing::AnyNumber());
  EXPECT_CALL(Dot(0), OnRequest("alias.test", ARES_REC_TYPE_SVCB)).Times(0);
  ON_CALL(Dot(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      dot_confirm_svcb++;
      Dot(0).SetReply(conf);
    });
  ON_CALL(Dot(0), OnRequest("aliased.test", T_A))
    .WillByDefault(SetReply(&Dot(0), ans));

  CountedHostResult r;
  ares_gethostbyname(channel_, "aliased.test", AF_INET, CountedHostCallback,
                     &r);
  Process();
  EXPECT_EQ(1, r.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r.status);
  EXPECT_EQ(2u, Plain(0).UDPQueries()); /* _dns.resolver.arpa + alias.test */
  EXPECT_EQ(1u, dot_confirm_svcb);      /* confirm uses _dns.resolver.arpa */
  EXPECT_EQ(2u, Dot(0).TLSQueries());   /* confirm + aliased.test */
}

/* AliasMode chain exceeding 4 hops must abort and fall back to plaintext
 * (plan D3). */
TEST_F(DDRTest, UpgradeAliasTooManyHops)
{
  Config cfg;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);

  DNSPacket *h0 = Keep(MakeAliasSvcbReply(kDdrQname, "a1.test"));
  DNSPacket *h1 = Keep(MakeAliasSvcbReply("a1.test", "a2.test"));
  DNSPacket *h2 = Keep(MakeAliasSvcbReply("a2.test", "a3.test"));
  DNSPacket *h3 = Keep(MakeAliasSvcbReply("a3.test", "a4.test"));
  DNSPacket *h4 = Keep(MakeAliasSvcbReply("a4.test", "a5.test"));
  DNSPacket *h5 =
    Keep(MakeSvcbReply("a5.test", 1, ".", Dot(0).tcpport(), AF_INET));
  DNSPacket *ans = Keep(MakeAPacket("deepalias.test", { 1, 2, 3, 4 }));

  size_t     svcb_count = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      svcb_count++;
      Plain(0).SetReply(h0);
    });
  ON_CALL(Plain(0), OnRequest("a1.test", ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&Plain(0), h1));
  ON_CALL(Plain(0), OnRequest("a2.test", ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&Plain(0), h2));
  ON_CALL(Plain(0), OnRequest("a3.test", ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&Plain(0), h3));
  ON_CALL(Plain(0), OnRequest("a4.test", ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&Plain(0), h4));
  ON_CALL(Plain(0), OnRequest("a5.test", ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&Plain(0), h5));
  ON_CALL(Plain(0), OnRequest("deepalias.test", T_A))
    .WillByDefault(SetReply(&Plain(0), ans));

  CountedHostResult r;
  ares_gethostbyname(channel_, "deepalias.test", AF_INET, CountedHostCallback,
                     &r);
  Process();
  EXPECT_EQ(1, r.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r.status);
  EXPECT_EQ(1u, svcb_count);
  EXPECT_EQ(0u, Dot(0).TCPAccepted());
}

/* AliasMode loop must stop safely and fall back to plaintext. */
TEST_F(DDRTest, UpgradeAliasLoop)
{
  Config cfg;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);

  DNSPacket *h0  = Keep(MakeAliasSvcbReply(kDdrQname, "loop.test"));
  DNSPacket *h1  = Keep(MakeAliasSvcbReply("loop.test", kDdrQname));
  DNSPacket *ans = Keep(MakeAPacket("looped.test", { 1, 2, 3, 4 }));

  size_t     svcb_count = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      svcb_count++;
      Plain(0).SetReply(h0);
    });
  ON_CALL(Plain(0), OnRequest("loop.test", ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&Plain(0), h1));
  ON_CALL(Plain(0), OnRequest("looped.test", T_A))
    .WillByDefault(SetReply(&Plain(0), ans));

  CountedHostResult r;
  ares_gethostbyname(channel_, "looped.test", AF_INET, CountedHostCallback, &r);
  Process();
  EXPECT_EQ(1, r.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r.status);
  EXPECT_GE(svcb_count, 1u);
  EXPECT_LE(svcb_count, 5u);
  EXPECT_EQ(0u, Dot(0).TCPAccepted());
}

/* AliasMode targeting root "." signals no service: fall back to plaintext and
 * suppress further discovery. */
TEST_F(DDRTest, UpgradeAliasRoot)
{
  Config cfg;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);

  DNSPacket *root_alias = Keep(MakeAliasSvcbReply(kDdrQname, "."));
  DNSPacket *a1         = Keep(MakeAPacket("r1.test", { 1, 2, 3, 4 }));
  DNSPacket *a2         = Keep(MakeAPacket("r2.test", { 5, 6, 7, 8 }));

  size_t     svcb_count = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      svcb_count++;
      Plain(0).SetReply(root_alias);
    });
  ON_CALL(Plain(0), OnRequest("r1.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a1));
  ON_CALL(Plain(0), OnRequest("r2.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a2));

  CountedHostResult res1;
  ares_gethostbyname(channel_, "r1.test", AF_INET, CountedHostCallback, &res1);
  Process();
  EXPECT_EQ(1, res1.calls.load());
  EXPECT_EQ(ARES_SUCCESS, res1.status);
  EXPECT_EQ(1u, svcb_count);
  EXPECT_EQ(0u, Dot(0).TCPAccepted());

  CountedHostResult res2;
  ares_gethostbyname(channel_, "r2.test", AF_INET, CountedHostCallback, &res2);
  Process();
  EXPECT_EQ(1, res2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, res2.status);
  EXPECT_EQ(1u, svcb_count);
}

/* ARES_FLAG_USEVC: upgrades to DDR TLS, and when the DDR endpoint disappears
 * falls back to plaintext TCP (not UDP), never mixing tcp_conn and verified. */
TEST_F(DDRTest, UsevcUpgradesToDDRAndFallsBackToPlainTCP)
{
  Config cfg;
  cfg.flags = ARES_FLAG_EDNS | ARES_FLAG_USEVC | ARES_FLAG_DNS_DDR;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);
  SetupStandardUpgrade();

  DNSPacket *a1 = Keep(MakeAPacket("vc1.test", { 1, 2, 3, 4 }));
  DNSPacket *a2 = Keep(MakeAPacket("vc2.test", { 5, 6, 7, 8 }));
  ON_CALL(Plain(0), OnRequest("vc1.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a1));
  ON_CALL(Plain(0), OnRequest("vc2.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a2));
  ON_CALL(Dot(0), OnRequest("vc1.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a1));
  ON_CALL(Dot(0), OnRequest("vc2.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a2));

  CountedHostResult r1;
  ares_gethostbyname(channel_, "vc1.test", AF_INET, CountedHostCallback, &r1);
  Process();
  EXPECT_EQ(1, r1.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r1.status);
  ASSERT_EQ(2u, Dot(0).TLSQueries());
  /* The flag covers discovery too: UDP may not be usable at all. */
  EXPECT_EQ(0u, Plain(0).UDPQueries());
  EXPECT_EQ(1u, Plain(0).PlainTCPQueries());

  Dot(0).StopTCP();

  CountedHostResult r2;
  ares_gethostbyname(channel_, "vc2.test", AF_INET, CountedHostCallback, &r2);
  Process();
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r2.status);
  EXPECT_EQ(0u, Plain(0).UDPQueries());
  EXPECT_EQ(2u, Plain(0).PlainTCPQueries());
}

/* Truncated UDP replies before upgrade (discovery TC=1 -> plain TCP) and after
 * fallback (user TC=1 -> plain TCP) keep plaintext TCP separate from DDR TLS.
 */
TEST_F(DDRTest, TruncationRetryBeforeAndAfterUpgrade)
{
  Config cfg;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);

  std::unique_ptr<DNSPacket> tc_disc(new DNSPacket());
  tc_disc->set_response().set_aa().set_tc().add_question(
    new DNSQuestion(kDdrQname, ARES_REC_TYPE_SVCB));
  DNSPacket *tc_disc_ptr = Keep(std::move(tc_disc));
  DNSPacket *full_disc =
    Keep(MakeSvcbReply(kDdrQname, 1, "dot.test", Dot(0).tcpport(), AF_INET));
  DNSPacket *conf =
    Keep(MakeErrorPacket(kDdrQname, ARES_REC_TYPE_SVCB, NOERROR));
  DNSPacket                 *a1 = Keep(MakeAPacket("tc1.test", { 1, 2, 3, 4 }));

  std::unique_ptr<DNSPacket> tc_a2(new DNSPacket());
  tc_a2->set_response().set_aa().set_tc().add_question(
    new DNSQuestion("tc2.test", T_A));
  DNSPacket *tc_a2_ptr = Keep(std::move(tc_a2));
  DNSPacket *full_a2   = Keep(MakeAPacket("tc2.test", { 5, 6, 7, 8 }));

  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      Plain(0).SetReply(Plain(0).LastRequestTCP() ? full_disc : tc_disc_ptr);
    });
  ON_CALL(Plain(0), OnRequest("tc1.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a1));
  ON_CALL(Dot(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&Dot(0), conf));
  ON_CALL(Dot(0), OnRequest("tc1.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a1));
  ON_CALL(Plain(0), OnRequest("tc2.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      Plain(0).SetReply(Plain(0).LastRequestTCP() ? full_a2 : tc_a2_ptr);
    });

  CountedHostResult r1;
  ares_gethostbyname(channel_, "tc1.test", AF_INET, CountedHostCallback, &r1);
  Process();
  EXPECT_EQ(1, r1.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r1.status);
  ASSERT_EQ(2u, Dot(0).TLSQueries());
  EXPECT_EQ(1u, Plain(0).UDPQueries());
  EXPECT_EQ(1u, Plain(0).PlainTCPQueries());

  Dot(0).StopTCP();
  CountedHostResult r2;
  ares_gethostbyname(channel_, "tc2.test", AF_INET, CountedHostCallback, &r2);
  Process();
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r2.status);
  EXPECT_EQ(2u, Plain(0).UDPQueries());
  EXPECT_EQ(2u, Plain(0).PlainTCPQueries());
}

/* ========================================================================= *
 * Group 3: Refusal & suppression
 * ========================================================================= */

TEST_F(DDRTest, RefusalCertWrongIP)
{
  Config cfg;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4Wrong, true, TlsServerCtx::Dot);

  DNSPacket *disc =
    Keep(MakeSvcbReply(kDdrQname, 1, "dot.test", Dot(0).tcpport(), AF_INET));
  DNSPacket *a1   = Keep(MakeAPacket("w1.test", { 1, 2, 3, 4 }));
  DNSPacket *a2   = Keep(MakeAPacket("w2.test", { 5, 6, 7, 8 }));
  size_t     svcb = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      svcb++;
      Plain(0).SetReply(disc);
    });
  ON_CALL(Plain(0), OnRequest("w1.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a1));
  ON_CALL(Plain(0), OnRequest("w2.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a2));

  CountedHostResult r1;
  ares_gethostbyname(channel_, "w1.test", AF_INET, CountedHostCallback, &r1);
  Process();
  EXPECT_EQ(1, r1.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r1.status);
  EXPECT_EQ(1u, svcb);
  EXPECT_GE(Dot(0).TCPAccepted(), 1u);
  EXPECT_EQ(0u, Dot(0).TLSQueries());

  size_t            accepts_after_first = Dot(0).TCPAccepted();
  CountedHostResult r2;
  ares_gethostbyname(channel_, "w2.test", AF_INET, CountedHostCallback, &r2);
  Process();
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r2.status);
  EXPECT_EQ(1u, svcb);
  EXPECT_EQ(accepts_after_first, Dot(0).TCPAccepted());
  EXPECT_EQ(0u, Dot(0).TLSQueries());
}

TEST_F(DDRTest, RefusalCertDNSNameOnly)
{
  Config cfg;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertValid, true, TlsServerCtx::Dot);

  DNSPacket *disc = Keep(
    MakeSvcbReply(kDdrQname, 1, kMockDoTHostname, Dot(0).tcpport(), AF_INET));
  DNSPacket *a1   = Keep(MakeAPacket("dns1.test", { 1, 2, 3, 4 }));
  DNSPacket *a2   = Keep(MakeAPacket("dns2.test", { 5, 6, 7, 8 }));
  size_t     svcb = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      svcb++;
      Plain(0).SetReply(disc);
    });
  ON_CALL(Plain(0), OnRequest("dns1.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a1));
  ON_CALL(Plain(0), OnRequest("dns2.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a2));

  CountedHostResult r1;
  ares_gethostbyname(channel_, "dns1.test", AF_INET, CountedHostCallback, &r1);
  Process();
  EXPECT_EQ(1, r1.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r1.status);
  EXPECT_EQ(1u, svcb);
  EXPECT_GE(Dot(0).TCPAccepted(), 1u);
  EXPECT_EQ(0u, Dot(0).TLSQueries());

  size_t            accepts_after_first = Dot(0).TCPAccepted();
  CountedHostResult r2;
  ares_gethostbyname(channel_, "dns2.test", AF_INET, CountedHostCallback, &r2);
  Process();
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r2.status);
  EXPECT_EQ(1u, svcb);
  EXPECT_EQ(accepts_after_first, Dot(0).TCPAccepted());
}

TEST_F(DDRTest, RefusalCertUntrustedCA)
{
  Config cfg;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, false /* untrusted */, TlsServerCtx::Dot);

  DNSPacket *disc =
    Keep(MakeSvcbReply(kDdrQname, 1, "dot.test", Dot(0).tcpport(), AF_INET));
  DNSPacket *a1   = Keep(MakeAPacket("untr1.test", { 1, 2, 3, 4 }));
  DNSPacket *a2   = Keep(MakeAPacket("untr2.test", { 5, 6, 7, 8 }));
  size_t     svcb = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      svcb++;
      Plain(0).SetReply(disc);
    });
  ON_CALL(Plain(0), OnRequest("untr1.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a1));
  ON_CALL(Plain(0), OnRequest("untr2.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a2));

  CountedHostResult r1;
  ares_gethostbyname(channel_, "untr1.test", AF_INET, CountedHostCallback, &r1);
  Process();
  EXPECT_EQ(1, r1.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r1.status);
  EXPECT_EQ(1u, svcb);
  EXPECT_GE(Dot(0).TCPAccepted(), 1u);
  EXPECT_EQ(0u, Dot(0).TLSQueries());

  size_t            accepts_after_first = Dot(0).TCPAccepted();
  CountedHostResult r2;
  ares_gethostbyname(channel_, "untr2.test", AF_INET, CountedHostCallback, &r2);
  Process();
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r2.status);
  EXPECT_EQ(1u, svcb);
  EXPECT_EQ(accepts_after_first, Dot(0).TCPAccepted());
}

TEST_F(DDRTest, RefusalHintDifferentAddress)
{
  Config cfg;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);

  DNSPacket *disc =
    Keep(MakeSvcbReply(kDdrQname, 1, "dot.test", Dot(0).tcpport(), AF_INET, 120,
                       true, { 192, 0, 2, 99 }));
  DNSPacket *a1   = Keep(MakeAPacket("diff1.test", { 1, 2, 3, 4 }));
  DNSPacket *a2   = Keep(MakeAPacket("diff2.test", { 5, 6, 7, 8 }));
  size_t     svcb = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      svcb++;
      Plain(0).SetReply(disc);
    });
  ON_CALL(Plain(0), OnRequest("diff1.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a1));
  ON_CALL(Plain(0), OnRequest("diff2.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a2));

  CountedHostResult r1;
  ares_gethostbyname(channel_, "diff1.test", AF_INET, CountedHostCallback, &r1);
  Process();
  EXPECT_EQ(1, r1.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r1.status);
  EXPECT_EQ(1u, svcb);
  EXPECT_EQ(0u, Dot(0).TCPAccepted());

  CountedHostResult r2;
  ares_gethostbyname(channel_, "diff2.test", AF_INET, CountedHostCallback, &r2);
  Process();
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r2.status);
  EXPECT_EQ(1u, svcb);
  EXPECT_EQ(0u, Dot(0).TCPAccepted());
}

TEST_F(DDRTest, RefusalNoHintNoAdditional)
{
  Config cfg;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);

  DNSPacket *disc = Keep(MakeSvcbReply(kDdrQname, 1, "dot.test",
                                       Dot(0).tcpport(), AF_INET, 120, false));
  DNSPacket *a1   = Keep(MakeAPacket("nohint1.test", { 1, 2, 3, 4 }));
  DNSPacket *a2   = Keep(MakeAPacket("nohint2.test", { 5, 6, 7, 8 }));
  size_t     svcb = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      svcb++;
      Plain(0).SetReply(disc);
    });
  ON_CALL(Plain(0), OnRequest("nohint1.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a1));
  ON_CALL(Plain(0), OnRequest("nohint2.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a2));

  CountedHostResult r1;
  ares_gethostbyname(channel_, "nohint1.test", AF_INET, CountedHostCallback,
                     &r1);
  Process();
  EXPECT_EQ(1, r1.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r1.status);
  EXPECT_EQ(1u, svcb);
  EXPECT_EQ(0u, Dot(0).TCPAccepted());

  CountedHostResult r2;
  ares_gethostbyname(channel_, "nohint2.test", AF_INET, CountedHostCallback,
                     &r2);
  Process();
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r2.status);
  EXPECT_EQ(1u, svcb);
  EXPECT_EQ(0u, Dot(0).TCPAccepted());
}

/* Per RFC 9460 §7.3 / plan D2: Additional A takes precedence over ipv4hint, so
 * a mismatched Additional A must cause the record to be skipped even when
 * ipv4hint lists 127.0.0.1. */
TEST_F(DDRTest, RefusalAdditionalWrongAddressOverridesValidHint)
{
  Config cfg;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);

  auto disc =
    MakeSvcbReply(kDdrQname, 1, "dot.test", Dot(0).tcpport(), AF_INET);
  disc->add_additional(new DNSARR("dot.test", 120, { 192, 0, 2, 99 }));
  DNSPacket *disc_ptr = Keep(std::move(disc));
  DNSPacket *a1       = Keep(MakeAPacket("add1.test", { 1, 2, 3, 4 }));
  DNSPacket *a2       = Keep(MakeAPacket("add2.test", { 5, 6, 7, 8 }));
  size_t     svcb     = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      svcb++;
      Plain(0).SetReply(disc_ptr);
    });
  ON_CALL(Plain(0), OnRequest("add1.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a1));
  ON_CALL(Plain(0), OnRequest("add2.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a2));

  CountedHostResult r1;
  ares_gethostbyname(channel_, "add1.test", AF_INET, CountedHostCallback, &r1);
  Process();
  EXPECT_EQ(1, r1.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r1.status);
  EXPECT_EQ(1u, svcb);
  EXPECT_EQ(0u, Dot(0).TCPAccepted());

  CountedHostResult r2;
  ares_gethostbyname(channel_, "add2.test", AF_INET, CountedHostCallback, &r2);
  Process();
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r2.status);
  EXPECT_EQ(1u, svcb);
}

/* ========================================================================= *
 * Group 4: No result (error rcodes, malformed, silence) & 2s pause cap
 * ========================================================================= */

enum class NoResultKind {
  kNxdomain,
  kNodata,
  kServfail,
  kNotimp,
  kFormerr,
  kMalformedSvcb,
  kMalformedPacket
};

struct NoResultCase {
  const char  *name;
  NoResultKind kind;
};

class DDRNoResultTest : public DDRTest,
                        public ::testing::WithParamInterface<NoResultCase> {};

TEST_P(DDRNoResultTest, PlaintextAndSuppressed)
{
  const NoResultCase &c = GetParam();
  Config              cfg;
  cfg.tries      = 1;
  cfg.timeout_ms = 300;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);

  std::vector<ServerStateRecord> states;
  ares_set_server_state_callback(channel_, RecordServerStateCallback, &states);

  DNSPacket        *disc_pkt = nullptr;
  std::vector<byte> raw_malformed;

  switch (c.kind) {
    case NoResultKind::kNxdomain:
      disc_pkt = Keep(MakeErrorPacket(kDdrQname, ARES_REC_TYPE_SVCB, NXDOMAIN));
      break;
    case NoResultKind::kNodata:
      disc_pkt = Keep(MakeErrorPacket(kDdrQname, ARES_REC_TYPE_SVCB, NOERROR));
      break;
    case NoResultKind::kServfail:
      disc_pkt = Keep(MakeErrorPacket(kDdrQname, ARES_REC_TYPE_SVCB, SERVFAIL));
      break;
    case NoResultKind::kNotimp:
      disc_pkt = Keep(MakeErrorPacket(kDdrQname, ARES_REC_TYPE_SVCB, NOTIMP));
      break;
    case NoResultKind::kFormerr:
      disc_pkt = Keep(MakeErrorPacket(kDdrQname, ARES_REC_TYPE_SVCB, FORMERR));
      break;
    case NoResultKind::kMalformedSvcb:
      {
        /* Valid DNS framing, malformed SVCB port param (1 byte instead of 2).
         */
        std::vector<byte> bad_rdata;
        AppendU16(&bad_rdata, 1);
        auto t = EncodeDnsName("dot.test");
        bad_rdata.insert(bad_rdata.end(), t.begin(), t.end());
        AppendParam(&bad_rdata, 1, { 3, 'd', 'o', 't' });
        AppendParam(&bad_rdata, 3, { 0x03 });
        AppendParam(&bad_rdata, 4, { 127, 0, 0, 1 });
        std::unique_ptr<DNSPacket> p(new DNSPacket());
        p->set_response()
          .set_aa()
          .add_question(new DNSQuestion(kDdrQname, ARES_REC_TYPE_SVCB))
          .add_answer(
            new DNSAddressRR(kDdrQname, ARES_REC_TYPE_SVCB, 120, bad_rdata));
        disc_pkt = Keep(std::move(p));
        break;
      }
    case NoResultKind::kMalformedPacket:
      {
        /* Valid header + question, ANCOUNT=1 followed by truncated garbage. */
        auto base     = MakeErrorPacket(kDdrQname, ARES_REC_TYPE_SVCB, NOERROR);
        raw_malformed = base->data();
        raw_malformed[7] = 1;          /* ANCOUNT = 1 */
        raw_malformed.push_back(0xC0);
        raw_malformed.push_back(0xFF); /* dangling compression pointer */
        break;
      }
  }

  DNSPacket *a1   = Keep(MakeAPacket("nr1.test", { 1, 2, 3, 4 }));
  DNSPacket *a2   = Keep(MakeAPacket("nr2.test", { 5, 6, 7, 8 }));
  size_t     svcb = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      svcb++;
      if (disc_pkt != nullptr) {
        Plain(0).SetReply(disc_pkt);
      } else {
        Plain(0).SetReplyData(raw_malformed);
      }
    });
  ON_CALL(Plain(0), OnRequest("nr1.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a1));
  ON_CALL(Plain(0), OnRequest("nr2.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a2));

  CountedHostResult r1;
  ares_gethostbyname(channel_, "nr1.test", AF_INET, CountedHostCallback, &r1);
  Process();
  EXPECT_EQ(1, r1.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r1.status);
  EXPECT_EQ(0, r1.timeouts);
  EXPECT_EQ(1u, svcb);
  EXPECT_EQ(0u, Dot(0).TCPAccepted());
  /* Discovery error must not pollute server_state_callback (plan D11). */
  ASSERT_EQ(1u, states.size());
  EXPECT_TRUE(states[0].success);

  CountedHostResult r2;
  ares_gethostbyname(channel_, "nr2.test", AF_INET, CountedHostCallback, &r2);
  Process();
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r2.status);
  EXPECT_EQ(1u, svcb);
  EXPECT_EQ(2u, states.size());
}

static const NoResultCase kNoResultCases[] = {
  { "NXDOMAIN",        NoResultKind::kNxdomain        },
  { "NODATA",          NoResultKind::kNodata          },
  { "SERVFAIL",        NoResultKind::kServfail        },
  { "NOTIMP",          NoResultKind::kNotimp          },
  { "FORMERR",         NoResultKind::kFormerr         },
  { "MalformedSVCB",   NoResultKind::kMalformedSvcb   },
  { "MalformedPacket", NoResultKind::kMalformedPacket },
};

INSTANTIATE_TEST_SUITE_P(NoResult, DDRNoResultTest,
                         ::testing::ValuesIn(kNoResultCases),
                         [](const testing::TestParamInfo<NoResultCase> &info) {
                           return std::string(info.param.name);
                         });

/* Silence with short timeout: first query completes after timeout, discovery
 * finishes as timed out and suppresses subsequent queries (no second wait). */
TEST_F(DDRTest, SilenceShortTimeoutSuppresses)
{
  Config cfg;
  cfg.timeout_ms = 250;
  cfg.tries      = 1;
  InitChannel(cfg);

  DNSPacket *a1   = Keep(MakeAPacket("sil1.test", { 1, 2, 3, 4 }));
  DNSPacket *a2   = Keep(MakeAPacket("sil2.test", { 5, 6, 7, 8 }));
  size_t     svcb = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      svcb++;
      /* Silent: do not call SetReply(). */
    });
  ON_CALL(Plain(0), OnRequest("sil1.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a1));
  ON_CALL(Plain(0), OnRequest("sil2.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a2));

  CountedHostResult r1;
  ares_gethostbyname(channel_, "sil1.test", AF_INET, CountedHostCallback, &r1);
  Process(); /* Wait for both user query and 250ms background discovery. */
  EXPECT_EQ(1, r1.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r1.status);
  EXPECT_EQ(0, r1.timeouts);
  EXPECT_EQ(1u, svcb);

  CountedHostResult r2;
  auto              t0 = std::chrono::steady_clock::now();
  ares_gethostbyname(channel_, "sil2.test", AF_INET, CountedHostCallback, &r2);
  Process();
  auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - t0)
                   .count();
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r2.status);
  EXPECT_EQ(1u, svcb);
  EXPECT_LT(elapsed, 200);
}

/* Silence with a 5-second server timeout in the manual loop: the paused user
 * query must go out in plaintext within 2 seconds (+ slack), not 5 seconds,
 * with timeouts == 0. */
TEST_F(DDRTest, SilenceFiveSecondTimeoutManualLoop)
{
  Config cfg;
  cfg.timeout_ms = 5000;
  cfg.tries      = 1;
  InitChannel(cfg);

  DNSPacket *a1      = Keep(MakeAPacket("sil5m.test", { 1, 2, 3, 4 }));
  size_t     svcb    = 0;
  bool       ordered = false;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) { svcb++; });
  ON_CALL(Plain(0), OnRequest("sil5m.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      ordered = (svcb >= 1u);
      Plain(0).SetReply(a1);
    });

  CountedHostResult r;
  auto              t0 = std::chrono::steady_clock::now();
  ares_gethostbyname(channel_, "sil5m.test", AF_INET, CountedHostCallback, &r);
  ProcessUntil([&]() { return r.done.load(std::memory_order_acquire); }, 4500);
  auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - t0)
                   .count();
  EXPECT_EQ(1, r.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r.status);
  EXPECT_EQ(0, r.timeouts);
  EXPECT_EQ(1u, svcb);
  EXPECT_TRUE(ordered);
  EXPECT_LE(elapsed, 3000);
  DestroyChannel(); /* May still call back into the results above. */
}

/* Per plan revision 2 (D6): once a server's initial wait cap expires, it must
 * not pause later queries even while the original discovery is still
 * outstanding in the background. */
TEST_F(DDRTest, SilenceSecondQueryDoesNotWait)
{
  Config cfg;
  cfg.timeout_ms = 5000;
  cfg.tries      = 1;
  InitChannel(cfg);

  DNSPacket *a1      = Keep(MakeAPacket("sil2a.test", { 1, 2, 3, 4 }));
  DNSPacket *a2      = Keep(MakeAPacket("sil2b.test", { 5, 6, 7, 8 }));
  size_t     svcb    = 0;
  bool       ordered = false;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) { svcb++; });
  ON_CALL(Plain(0), OnRequest("sil2a.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      ordered = (svcb >= 1u);
      Plain(0).SetReply(a1);
    });
  ON_CALL(Plain(0), OnRequest("sil2b.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a2));

  CountedHostResult r1;
  auto              t0 = std::chrono::steady_clock::now();
  ares_gethostbyname(channel_, "sil2a.test", AF_INET, CountedHostCallback, &r1);
  ProcessUntil([&]() { return r1.done.load(std::memory_order_acquire); }, 4500);
  auto elapsed1 = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - t0)
                    .count();
  EXPECT_EQ(1, r1.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r1.status);
  EXPECT_EQ(0, r1.timeouts);
  ASSERT_EQ(1u, svcb);
  EXPECT_TRUE(ordered);
  EXPECT_LE(elapsed1, 3000);

  /* Discovery (5 s timeout) is still in flight; second query must go out in
   * plaintext immediately without pausing again. */
  CountedHostResult r2;
  auto              t1 = std::chrono::steady_clock::now();
  ares_gethostbyname(channel_, "sil2b.test", AF_INET, CountedHostCallback, &r2);
  ProcessUntil([&]() { return r2.done.load(std::memory_order_acquire); }, 2000);
  auto elapsed2 = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - t1)
                    .count();
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r2.status);
  EXPECT_EQ(0, r2.timeouts);
  EXPECT_LT(elapsed2, 500);
  EXPECT_EQ(1u, svcb);
  EXPECT_EQ(3u, Plain(0).UDPQueries());
}

#  ifdef CARES_THREADS
/* Silence with a 5-second server timeout under the event thread: same <= 2s
 * (+ slack) bound, verifying query_enqueue_cb wakes the event thread for the
 * pause deadline. */
TEST_F(DDRTest, SilenceFiveSecondTimeoutEventThread)
{
  Config cfg;
  cfg.timeout_ms   = 5000;
  cfg.tries        = 1;
  cfg.event_thread = true;
  InitChannel(cfg);

  DNSPacket *a1      = Keep(MakeAPacket("sil5et.test", { 1, 2, 3, 4 }));
  size_t     svcb    = 0;
  bool       ordered = false;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) { svcb++; });
  ON_CALL(Plain(0), OnRequest("sil5et.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      ordered = (svcb >= 1u);
      Plain(0).SetReply(a1);
    });

  CountedHostResult r;
  auto              t0 = std::chrono::steady_clock::now();
  ares_gethostbyname(channel_, "sil5et.test", AF_INET, CountedHostCallback, &r);
  ProcessUntil([&]() { return r.done.load(std::memory_order_acquire); }, 4500);
  auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - t0)
                   .count();
  EXPECT_EQ(1, r.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r.status);
  EXPECT_EQ(0, r.timeouts);
  EXPECT_EQ(1u, svcb);
  EXPECT_TRUE(ordered);
  EXPECT_LE(elapsed, 3000);
  DestroyChannel(); /* May still call back into the results above. */
}
#  endif

/* Discovery succeeds, but the candidate TLS handshake stalls with a 5s server
 * timeout (manual loop): user query still releases to plaintext within 2s. */
TEST_F(DDRTest, HandshakeStallFiveSecondTimeoutManualLoop)
{
  Config cfg;
  cfg.timeout_ms = 5000;
  cfg.tries      = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);
  Dot(0).SetTCPAcceptSilent(true);

  DNSPacket *disc =
    Keep(MakeSvcbReply(kDdrQname, 1, "dot.test", Dot(0).tcpport(), AF_INET));
  DNSPacket *a1   = Keep(MakeAPacket("hs5m.test", { 1, 2, 3, 4 }));
  size_t     svcb = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      svcb++;
      Plain(0).SetReply(disc);
    });
  ON_CALL(Plain(0), OnRequest("hs5m.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a1));

  CountedHostResult r;
  auto              t0 = std::chrono::steady_clock::now();
  ares_gethostbyname(channel_, "hs5m.test", AF_INET, CountedHostCallback, &r);
  ProcessUntil([&]() { return r.done.load(std::memory_order_acquire); }, 4500);
  auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - t0)
                   .count();
  EXPECT_EQ(1, r.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r.status);
  EXPECT_EQ(0, r.timeouts);
  EXPECT_EQ(1u, svcb);
  EXPECT_GE(Dot(0).TCPAccepted(), 1u);
  EXPECT_LE(elapsed, 3000);
  DestroyChannel(); /* May still call back into the results above. */
}

#  ifdef CARES_THREADS
/* Same handshake stall under the event thread. */
TEST_F(DDRTest, HandshakeStallFiveSecondTimeoutEventThread)
{
  Config cfg;
  cfg.timeout_ms   = 5000;
  cfg.tries        = 1;
  cfg.event_thread = true;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);
  Dot(0).SetTCPAcceptSilent(true);

  DNSPacket *disc =
    Keep(MakeSvcbReply(kDdrQname, 1, "dot.test", Dot(0).tcpport(), AF_INET));
  DNSPacket *a1   = Keep(MakeAPacket("hs5et.test", { 1, 2, 3, 4 }));
  size_t     svcb = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      svcb++;
      Plain(0).SetReply(disc);
    });
  ON_CALL(Plain(0), OnRequest("hs5et.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a1));

  CountedHostResult r;
  auto              t0 = std::chrono::steady_clock::now();
  ares_gethostbyname(channel_, "hs5et.test", AF_INET, CountedHostCallback, &r);
  ProcessUntil([&]() { return r.done.load(std::memory_order_acquire); }, 4500);
  auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - t0)
                   .count();
  EXPECT_EQ(1, r.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r.status);
  EXPECT_EQ(0, r.timeouts);
  EXPECT_EQ(1u, svcb);
  EXPECT_GE(Dot(0).TCPAccepted(), 1u);
  EXPECT_LE(elapsed, 3000);
  DestroyChannel(); /* May still call back into the results above. */
}
#  endif

/* Two rotating servers both silent on discovery with 5s timeout: whichever
 * server receives the user query first returns SERVFAIL after the 2s pause
 * cap, failing over to the second server; total pause across both servers must
 * not exceed one 2s cap (D6). */
TEST_F(DDRTest, SilenceRotateTotalCap)
{
  Config cfg;
  cfg.timeout_ms  = 5000;
  cfg.tries       = 2;
  cfg.plain_count = 2;
  cfg.rotate      = true;
  InitChannel(cfg);

  DNSPacket *sf        = Keep(MakeErrorPacket("rotcap.test", T_A, SERVFAIL));
  DNSPacket *ok        = Keep(MakeAPacket("rotcap.test", { 1, 2, 3, 4 }));
  size_t     sv0       = 0;
  size_t     sv1       = 0;
  size_t     user_hits = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) { sv0++; });
  ON_CALL(Plain(1), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) { sv1++; });
  ON_CALL(Plain(0), OnRequest("rotcap.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      Plain(0).SetReply(user_hits++ == 0 ? sf : ok);
    });
  ON_CALL(Plain(1), OnRequest("rotcap.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      Plain(1).SetReply(user_hits++ == 0 ? sf : ok);
    });

  CountedHostResult r;
  auto              t0 = std::chrono::steady_clock::now();
  ares_gethostbyname(channel_, "rotcap.test", AF_INET, CountedHostCallback, &r);
  ProcessUntil([&]() { return r.done.load(std::memory_order_acquire); }, 4500);
  auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::steady_clock::now() - t0)
                   .count();
  EXPECT_EQ(1, r.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r.status);
  EXPECT_EQ(2u, user_hits);
  EXPECT_GE(sv0, 1u);
  EXPECT_GE(sv1, 1u);
  EXPECT_LE(elapsed, 3200);
}

/* ========================================================================= *
 * Group 5: Endpoint lost after upgrade (port closed, accept-silent, idle close)
 * ========================================================================= */

TEST_F(DDRTest, EndpointLostPortClosed)
{
  Config cfg;
  cfg.tries      = 1;
  cfg.timeout_ms = 3500;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);
  auto       up = SetupStandardUpgrade();

  DNSPacket *a1   = Keep(MakeAPacket("ep1.test", { 1, 2, 3, 4 }));
  DNSPacket *a2   = Keep(MakeAPacket("ep2.test", { 5, 6, 7, 8 }));
  DNSPacket *a3   = Keep(MakeAPacket("ep3.test", { 9, 10, 11, 12 }));
  size_t     svcb = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      svcb++;
      Plain(0).SetReply(up.first);
    });
  ON_CALL(Plain(0), OnRequest("ep1.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a1));
  ON_CALL(Plain(0), OnRequest("ep2.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a2));
  ON_CALL(Plain(0), OnRequest("ep3.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a3));
  ON_CALL(Dot(0), OnRequest("ep1.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a1));

  /* Upgrade first. */
  CountedHostResult r1;
  ares_gethostbyname(channel_, "ep1.test", AF_INET, CountedHostCallback, &r1);
  Process();
  EXPECT_EQ(1, r1.calls.load());
  ASSERT_EQ(ARES_SUCCESS, r1.status);
  ASSERT_EQ(2u, Dot(0).TLSQueries());
  ASSERT_EQ(1u, svcb);

  /* Close the DoT port completely (ECONNREFUSED). */
  Dot(0).StopTCP();

  /* Must succeed over plaintext UDP (not TCP) even with tries=1. */
  CountedHostResult r2;
  ares_gethostbyname(channel_, "ep2.test", AF_INET, CountedHostCallback, &r2);
  Process();
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r2.status);
  EXPECT_EQ(2u, Plain(0).UDPQueries()); /* 1 initial svcb + ep2.test */
  EXPECT_EQ(0u, Plain(0).PlainTCPQueries());

  /* Suppressed: no new discovery query on the next lookup. */
  CountedHostResult r3;
  ares_gethostbyname(channel_, "ep3.test", AF_INET, CountedHostCallback, &r3);
  Process();
  EXPECT_EQ(1, r3.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r3.status);
  EXPECT_EQ(1u, svcb);
  EXPECT_EQ(3u, Plain(0).UDPQueries());
  EXPECT_EQ(0u, Plain(0).PlainTCPQueries());
}

TEST_F(DDRTest, EndpointLostAcceptSilent)
{
  Config cfg;
  cfg.tries      = 1;
  cfg.timeout_ms = 350;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);
  auto       up = SetupStandardUpgrade();

  DNSPacket *a1   = Keep(MakeAPacket("st1.test", { 1, 2, 3, 4 }));
  DNSPacket *a2   = Keep(MakeAPacket("st2.test", { 5, 6, 7, 8 }));
  DNSPacket *a3   = Keep(MakeAPacket("st3.test", { 9, 10, 11, 12 }));
  size_t     svcb = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      svcb++;
      Plain(0).SetReply(up.first);
    });
  ON_CALL(Plain(0), OnRequest("st1.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a1));
  ON_CALL(Plain(0), OnRequest("st2.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a2));
  ON_CALL(Plain(0), OnRequest("st3.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a3));
  ON_CALL(Dot(0), OnRequest("st1.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a1));

  CountedHostResult r1;
  ares_gethostbyname(channel_, "st1.test", AF_INET, CountedHostCallback, &r1);
  Process();
  EXPECT_EQ(1, r1.calls.load());
  ASSERT_EQ(ARES_SUCCESS, r1.status);
  ASSERT_EQ(2u, Dot(0).TLSQueries());

  /* Drop established conn and turn DoT listener into accept-then-silent. */
  Dot(0).Disconnect();
  Dot(0).SetTCPAcceptSilent(true);
  size_t            accepts_before = Dot(0).TCPAccepted();

  CountedHostResult r2;
  ares_gethostbyname(channel_, "st2.test", AF_INET, CountedHostCallback, &r2);
  Process();
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r2.status);
  EXPECT_GT(Dot(0).TCPAccepted(), accepts_before);
  EXPECT_EQ(2u, Plain(0).UDPQueries());
  EXPECT_EQ(0u, Plain(0).PlainTCPQueries());

  /* Suppressed: no new discovery and no new TCP attempt to DoT port. */
  size_t            accepts_after = Dot(0).TCPAccepted();
  CountedHostResult r3;
  ares_gethostbyname(channel_, "st3.test", AF_INET, CountedHostCallback, &r3);
  Process();
  EXPECT_EQ(1, r3.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r3.status);
  EXPECT_EQ(1u, svcb);
  EXPECT_EQ(accepts_after, Dot(0).TCPAccepted());
  EXPECT_EQ(3u, Plain(0).UDPQueries());
  EXPECT_EQ(0u, Plain(0).PlainTCPQueries());
}

TEST_F(DDRTest, PaddingOnUpgrade)
{
  Config cfg;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4);
  auto up = SetupStandardUpgrade();
  auto a  = Keep(MakeAPacket("pad.test", { 1, 2, 3, 4 }));
  ON_CALL(Dot(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      EXPECT_EQ(128u, Dot(0).LastRequest().size());
      Dot(0).SetReply(up.second);
    });
  ON_CALL(Dot(0), OnRequest("pad.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a));

  CountedHostResult result;
  ares_gethostbyname(channel_, "pad.test", AF_INET, CountedHostCallback,
                     &result);
  Process();
  EXPECT_EQ(ARES_SUCCESS, result.status);
  EXPECT_EQ(36u, Plain(0).LastRequest().size());
  EXPECT_EQ(2u, Dot(0).TLSQueries());
  EXPECT_EQ(128u, Dot(0).LastRequest().size());
}

TEST_F(DDRTest, NoPaddingWithoutEDNS)
{
  Config cfg;
  cfg.flags = ARES_FLAG_DNS_DDR;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4);
  auto up = SetupStandardUpgrade();
  auto a  = Keep(MakeAPacket("pad.test", { 1, 2, 3, 4 }));
  ON_CALL(Dot(), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      EXPECT_EQ(36u, Dot().LastRequest().size());
      Dot().SetReply(up.second);
    });
  ON_CALL(Dot(), OnRequest("pad.test", T_A)).WillByDefault(SetReply(&Dot(), a));

  CountedHostResult result;
  ares_gethostbyname(channel_, "pad.test", AF_INET, CountedHostCallback,
                     &result);
  Process();
  ASSERT_EQ(1, result.calls.load());
  EXPECT_EQ(ARES_SUCCESS, result.status);
  EXPECT_EQ(2u, Dot().TLSQueries());
  EXPECT_EQ(26u, Dot().LastRequest().size());
}

/* A case mismatch requires a TCP retry only on the plaintext UDP leg. */
TEST_F(DDRTest, DNS0x20OnUpgrade)
{
  Config cfg;
  cfg.flags |= ARES_FLAG_DNS0x20 | ARES_FLAG_STAYOPEN;
  cfg.tries  = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4);
  auto up = SetupStandardUpgrade();
  auto a  = Keep(MakeAPacket("case.test", { 1, 2, 3, 4 }));
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      auto reply = up.first->data();
      reply[14]  = Plain(0).LastRequest()[14] ^ 0x20; /* d in _dns */
      Plain(0).SetReplyData(reply);
    });
  ON_CALL(Dot(0), OnRequest("case.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      auto reply = a->data();
      reply[13]  = Dot(0).LastRequest()[13] ^ 0x20; /* c in case */
      Dot(0).SetReplyData(reply);
    });

  CountedHostResult result;
  ares_gethostbyname(channel_, "case.test", AF_INET, CountedHostCallback,
                     &result);
  ProcessUntil([&]() { return result.done.load(); }, 2000);
  EXPECT_EQ(1, result.calls.load());
  EXPECT_EQ(ARES_SUCCESS, result.status);
  EXPECT_EQ(1u, Plain(0).UDPQueries());
  EXPECT_EQ(1u, Plain(0).PlainTCPQueries());
  EXPECT_EQ(2u, Dot(0).TLSQueries());
  auto server =
    static_cast<ares_server_t *>(ares_slist_first_val(channel_->servers));
  EXPECT_EQ(1u, ares_llist_len(server->connections));
}

TEST_F(DDRTest, ResumeWithoutEarlyData)
{
  Config cfg;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4);
  if (!DotCtx().SetEarlyData(16384)) {
    GTEST_SKIP() << "no server-side early data for this crypto build";
  }
  SetupStandardUpgrade();
  for (const char *name : { "first.test", "second.test" }) {
    auto a = Keep(MakeAPacket(name, { 1, 2, 3, 4 }));
    ON_CALL(Dot(), OnRequest(name, T_A)).WillByDefault(SetReply(&Dot(), a));
    CountedHostResult result;
    ares_gethostbyname(channel_, name, AF_INET, CountedHostCallback, &result);
    Process();
    ASSERT_EQ(1, result.calls.load());
    ASSERT_EQ(ARES_SUCCESS, result.status);
  }
  EXPECT_EQ(1, Dot().TLSFullHandshakes());
  EXPECT_EQ(1, Dot().TLSResumedHandshakes());
  EXPECT_EQ(0u, Dot().TLSEarlyDataQueries());
  EXPECT_EQ(3u, Dot().TLSQueries());
  EXPECT_EQ(1u, Plain().PlaintextQueries());
}

/* Server closes an established TLS connection after answering a query: the next
 * query simply reconnects over TLS without degrading to plaintext (D9 rev 1).
 */
TEST_F(DDRTest, EndpointIdleCloseReconnects)
{
  Config cfg;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);
  SetupStandardUpgrade();

  DNSPacket *a1 = Keep(MakeAPacket("id1.test", { 1, 2, 3, 4 }));
  DNSPacket *a2 = Keep(MakeAPacket("id2.test", { 5, 6, 7, 8 }));
  ON_CALL(Plain(0), OnRequest("id1.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a1));
  ON_CALL(Plain(0), OnRequest("id2.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a2));
  ON_CALL(Dot(0), OnRequest("id1.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      Dot(0).DisconnectAfterReply();
      Dot(0).SetReply(a1);
    });
  ON_CALL(Dot(0), OnRequest("id2.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a2));

  CountedHostResult r1;
  ares_gethostbyname(channel_, "id1.test", AF_INET, CountedHostCallback, &r1);
  Process();
  EXPECT_EQ(1, r1.calls.load());
  ASSERT_EQ(ARES_SUCCESS, r1.status);
  ASSERT_EQ(2u, Dot(0).TLSQueries());

  CountedHostResult r2;
  ares_gethostbyname(channel_, "id2.test", AF_INET, CountedHostCallback, &r2);
  Process();
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r2.status);
  EXPECT_EQ(3u, Dot(0).TLSQueries());
  EXPECT_EQ(2, Dot(0).TLSFullHandshakes() + Dot(0).TLSResumedHandshakes());
  EXPECT_EQ(1u, Plain(0).PlaintextQueries());
}

/* Per plan revision 2 (D9): with STAYOPEN keeping the verified DDR connection
 * open, the server closes its side after answering query 1 and query 2 is
 * written to that peer-closed connection BEFORE the client processes the FIN.
 * Even with tries=1, the first close must not consume try_count: the client
 * reconnects over TLS and answers query 2 with zero plaintext user queries. */
TEST_F(DDRTest, EndpointStaleConnNotCounted)
{
  Config cfg;
  cfg.flags = ARES_FLAG_EDNS | ARES_FLAG_STAYOPEN | ARES_FLAG_DNS_DDR;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);
  SetupStandardUpgrade();

  DNSPacket *a1 = Keep(MakeAPacket("stale1.test", { 1, 2, 3, 4 }));
  DNSPacket *a2 = Keep(MakeAPacket("stale2.test", { 5, 6, 7, 8 }));
  ON_CALL(Plain(0), OnRequest("stale1.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a1));
  ON_CALL(Plain(0), OnRequest("stale2.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a2));
  ON_CALL(Dot(0), OnRequest("stale1.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a1));
  ON_CALL(Dot(0), OnRequest("stale2.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a2));

  CountedHostResult r1;
  ares_gethostbyname(channel_, "stale1.test", AF_INET, CountedHostCallback,
                     &r1);
  ProcessUntil([&]() { return r1.done.load(std::memory_order_acquire); }, 2000);
  EXPECT_EQ(1, r1.calls.load());
  ASSERT_EQ(ARES_SUCCESS, r1.status);
  ASSERT_EQ(2u, Dot(0).TLSQueries());
  ASSERT_EQ(1u, Dot(0).TCPAccepted());

  /* Close the server end while the client still holds the STAYOPEN connection,
   * and start query 2 before pumping ares_process() so query 2 is written to
   * the dead connection before the client observes the close. */
  Dot(0).Disconnect();
  CountedHostResult r2;
  ares_gethostbyname(channel_, "stale2.test", AF_INET, CountedHostCallback,
                     &r2);
  ProcessUntil([&]() { return r2.done.load(std::memory_order_acquire); }, 2000);
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r2.status);
  EXPECT_EQ(3u, Dot(0).TLSQueries());
  EXPECT_EQ(2u, Dot(0).TCPAccepted());
  EXPECT_EQ(2, Dot(0).TLSFullHandshakes() + Dot(0).TLSResumedHandshakes());
  EXPECT_EQ(1u, Plain(0).PlaintextQueries());
}

/* Per plan revision 2 (D9): after upgrade, every later TLS connection
 * completes its handshake and is closed by the server without answering the
 * user query.  With tries=1, the client gets at most one free TLS retry, then
 * treats the endpoint as lost (falls back to plaintext UDP and suppresses
 * further discovery and TCP attempts). */
TEST_F(DDRTest, EndpointClosesWithoutAnswerFallsBack)
{
  Config cfg;
  cfg.tries      = 1;
  cfg.timeout_ms = 500;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);
  auto       up = SetupStandardUpgrade();

  DNSPacket *a1   = Keep(MakeAPacket("ca1.test", { 1, 2, 3, 4 }));
  DNSPacket *a2   = Keep(MakeAPacket("ca2.test", { 5, 6, 7, 8 }));
  DNSPacket *a3   = Keep(MakeAPacket("ca3.test", { 9, 10, 11, 12 }));
  size_t     svcb = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      svcb++;
      Plain(0).SetReply(up.first);
    });
  ON_CALL(Plain(0), OnRequest("ca1.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a1));
  ON_CALL(Plain(0), OnRequest("ca2.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a2));
  ON_CALL(Plain(0), OnRequest("ca3.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a3));
  ON_CALL(Dot(0), OnRequest("ca1.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a1));

  CountedHostResult r1;
  ares_gethostbyname(channel_, "ca1.test", AF_INET, CountedHostCallback, &r1);
  Process();
  EXPECT_EQ(1, r1.calls.load());
  ASSERT_EQ(ARES_SUCCESS, r1.status);
  ASSERT_EQ(2u, Dot(0).TLSQueries());
  ASSERT_EQ(1u, svcb);

  /* Every subsequent TLS connection completes its handshake and closes on the
   * user query without replying. */
  Dot(0).Disconnect();
  Dot(0).CloseOnRequestWithoutReply(true);
  size_t            accepts_before = Dot(0).TCPAccepted();
  size_t            tls_before     = Dot(0).TLSQueries();

  CountedHostResult r2;
  ares_gethostbyname(channel_, "ca2.test", AF_INET, CountedHostCallback, &r2);
  Process();
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r2.status);
  EXPECT_GE(Dot(0).TCPAccepted() - accepts_before, 1u);
  EXPECT_LE(Dot(0).TCPAccepted() - accepts_before, 2u);
  EXPECT_GE(Dot(0).TLSQueries() - tls_before, 1u);
  EXPECT_LE(Dot(0).TLSQueries() - tls_before, 2u);
  EXPECT_EQ(2u, Plain(0).UDPQueries()); /* 1 initial svcb + ca2.test */
  EXPECT_EQ(0u, Plain(0).PlainTCPQueries());

  /* Suppressed: third lookup goes straight to UDP with no new discovery and
   * no new TCP connection to Dot(0). */
  size_t            accepts_after = Dot(0).TCPAccepted();
  CountedHostResult r3;
  ares_gethostbyname(channel_, "ca3.test", AF_INET, CountedHostCallback, &r3);
  Process();
  EXPECT_EQ(1, r3.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r3.status);
  EXPECT_EQ(1u, svcb);
  EXPECT_EQ(accepts_after, Dot(0).TCPAccepted());
  EXPECT_EQ(3u, Plain(0).UDPQueries());
  EXPECT_EQ(0u, Plain(0).PlainTCPQueries());
}

/* Per plan revision 2 (D9): manually configured dns+tls:// servers keep
 * today's behaviour when closed without answering — try_count still increments
 * (tries=1 fails with no free retry and no plaintext fallback).  Passes today.
 */
TEST_F(DDRTest, ManualDoTCloseStillCounts)
{
  Config cfg;
  cfg.flags       = ARES_FLAG_EDNS | ARES_FLAG_DNS_DDR;
  cfg.tries       = 1;
  cfg.timeout_ms  = 2000;
  cfg.plain_count = 0;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);

  std::stringstream csv;
  csv << "dns+tls://127.0.0.1:" << Dot(0).tcpport() << "?verify=strict";
  ASSERT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel_, csv.str().c_str()));

  DNSPacket *a1 = Keep(MakeAPacket("md1.test", { 1, 2, 3, 4 }));
  ON_CALL(Dot(0), OnRequest("md1.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a1));

  CountedHostResult r1;
  ares_gethostbyname(channel_, "md1.test", AF_INET, CountedHostCallback, &r1);
  Process();
  ASSERT_EQ(1, r1.calls.load());
  ASSERT_EQ(ARES_SUCCESS, r1.status);
  ASSERT_EQ(1u, Dot(0).TLSQueries());
  ASSERT_EQ(1u, Dot(0).TCPAccepted());

  Dot(0).Disconnect();
  Dot(0).CloseOnRequestWithoutReply(true);
  CountedHostResult r2;
  ares_gethostbyname(channel_, "md2.test", AF_INET, CountedHostCallback, &r2);
  Process();
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_ECONNREFUSED, r2.status);
  EXPECT_EQ(2u, Dot(0).TCPAccepted()); /* no free TLS retry */
  EXPECT_EQ(2u, Dot(0).TLSQueries());
  EXPECT_EQ(0u, Dot(0).UDPQueries());
  EXPECT_EQ(0u, Dot(0).PlainTCPQueries());
}

/* ========================================================================= *
 * Group 6: Connection loss, refresh at an injected time and the TTL clamp.
 * ========================================================================= */

TEST_F(DDRTest, LostEndpointUsesRemainingDesignation)
{
  Config cfg;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4);
  AddDoTServer(kTlsCertIPv4, false);
  Dot(1).SetTLSCtx(dot_ctxs_[0]);
  auto conf = SetupStandardUpgrade(0, 0).second;
  ON_CALL(Dot(1), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&Dot(1), conf));
  auto disc =
    Keep(MakeSvcbReply(kDdrQname, 1, "first.test", Dot(0).tcpport(), AF_INET));
  disc->add_answer(
    new DNSAddressRR(kDdrQname, ARES_REC_TYPE_SVCB, 120,
                     BuildSvcbRdata(2, "backup.test", { 3, 'd', 'o', 't' },
                                    Dot(1).tcpport(), { 127, 0, 0, 1 }, {})));
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&Plain(0), disc));
  auto answer = Keep(MakeAPacket("lookup.test", { 1, 2, 3, 4 }));
  for (size_t i = 0; i < 2; i++) {
    ON_CALL(Dot(i), OnRequest("lookup.test", T_A))
      .WillByDefault(SetReply(&Dot(i), answer));
    CountedHostResult result;
    ares_gethostbyname(channel_, "lookup.test", AF_INET, CountedHostCallback,
                       &result);
    Process();
    ASSERT_EQ(1, result.calls.load());
    ASSERT_EQ(ARES_SUCCESS, result.status);
    EXPECT_EQ(2u, Dot(i).TLSQueries());
    EXPECT_EQ(1u, Plain(0).UDPQueries());
    if (i == 0) {
      EXPECT_EQ(0u, Dot(1).TCPAccepted());
      Dot(0).SetTLSHandshakeMode(MockServer::kTlsHsCloseDuringHandshake);
    }
  }
}

/* Cancelling every query during a reconnect closes the half-open connection on
 * purpose.  That says nothing about the endpoint, so the upgrade survives and
 * the remaining designations are not tried. */
TEST_F(DDRTest, EndpointCancelDuringReconnect)
{
  for (bool backup : { false, true }) {
    Config cfg;
    cfg.tries = 1;
    InitChannel(cfg);
    AddDoTServer(kTlsCertIPv4);
    AddDoTServer(kTlsCertIPv4, false);
    Dot(1).SetTLSCtx(dot_ctxs_[0]);
    auto disc = SetupStandardUpgrade().first;
    if (backup) {
      disc->add_answer(new DNSAddressRR(
        kDdrQname, ARES_REC_TYPE_SVCB, 120,
        BuildSvcbRdata(2, "backup.test", { 3, 'd', 'o', 't' }, Dot(1).tcpport(),
                       { 127, 0, 0, 1 }, {})));
    }
    auto answer = Keep(MakeAPacket("lookup.test", { 1, 2, 3, 4 }));
    ON_CALL(Dot(0), OnRequest("lookup.test", T_A))
      .WillByDefault(SetReply(&Dot(0), answer));
    CountedHostResult results[3];
    ares_gethostbyname(channel_, "lookup.test", AF_INET, CountedHostCallback,
                       &results[0]);
    Process();
    ASSERT_EQ(ARES_SUCCESS, results[0].status);
    auto s =
      static_cast<ares_server_t *>(ares_slist_first_val(channel_->servers));
    ASSERT_EQ(Dot(0).tcpport(), s->ddr_port);
    ASSERT_EQ(nullptr, s->verified);

    Dot(0).SetTCPAcceptSilent(true);
    ares_gethostbyname(channel_, "lookup.test", AF_INET, CountedHostCallback,
                       &results[1]);
    ASSERT_NE(nullptr, s->verified);
    ASSERT_FALSE(s->verified->tls_ready);
    ares_cancel(channel_);
    EXPECT_EQ(1, results[1].calls.load());
    EXPECT_EQ(ARES_ECANCELLED, results[1].status);
    EXPECT_EQ(nullptr, s->verified);
    EXPECT_EQ(nullptr, s->pending);
    EXPECT_EQ(Dot(0).tcpport(), s->ddr_port);

    Dot(0).SetTCPAcceptSilent(false);
    ares_gethostbyname(channel_, "lookup.test", AF_INET, CountedHostCallback,
                       &results[2]);
    Process();
    EXPECT_EQ(1, results[2].calls.load());
    EXPECT_EQ(ARES_SUCCESS, results[2].status);
    EXPECT_EQ(1u, Plain(0).PlaintextQueries());
    EXPECT_EQ(0u, Dot(1).TCPAccepted());
    DestroyChannel();
  }
}

/* The socket callback cancels the query while its discovery is being sent:
 * the initial one, a refresh, and the attempt to reach the next designation
 * after the endpoint in use refused the connection.  The query is freed when
 * the callback returns. */
TEST_F(DDRTest, CancelWhileSendingDiscovery)
{
  struct Action {
    ares_channel_t *channel;
    int             refuse;
    int             cancelled;
  };

  for (const char *phase : { "initial", "refresh", "next" }) {
    SCOPED_TRACE(phase);
    std::string step(phase);
    Config      cfg;
    cfg.tries = 1;
    InitChannel(cfg);
    AddDoTServer(kTlsCertIPv4);
    AddDoTServer(kTlsCertIPv4, false);
    Dot(1).SetTLSCtx(dot_ctxs_[0]);
    auto packets = SetupStandardUpgrade();
    packets.first->add_answer(
      new DNSAddressRR(kDdrQname, ARES_REC_TYPE_SVCB, 120,
                       BuildSvcbRdata(2, "backup.test", { 3, 'd', 'o', 't' },
                                      Dot(1).tcpport(), { 127, 0, 0, 1 }, {})));
    auto answer = Keep(MakeAPacket("lookup.test", { 1, 2, 3, 4 }));
    ON_CALL(Dot(0), OnRequest("lookup.test", T_A))
      .WillByDefault(SetReply(&Dot(0), answer));

    if (step != "initial") {
      CountedHostResult first;
      ares_gethostbyname(channel_, "lookup.test", AF_INET, CountedHostCallback,
                         &first);
      Process();
      ASSERT_EQ(ARES_SUCCESS, first.status);
      auto s =
        static_cast<ares_server_t *>(ares_slist_first_val(channel_->servers));
      ASSERT_EQ(Dot(0).tcpport(), s->ddr_port);
      ASSERT_EQ(nullptr, s->verified);
      if (step == "refresh") {
        s->expires.sec = 1;
      }
    }

    Action action = { channel_, step == "next" ? 1 : 0, 0 };
    ares_set_socket_callback(
      channel_,
      [](ares_socket_t, int, void *data) {
        auto act = static_cast<Action *>(data);
        if (act->refuse-- > 0) {
          return -1;
        }
        act->cancelled++;
        ares_cancel(act->channel);
        return 0;
      },
      &action);
    CountedHostResult cancelled;
    ares_gethostbyname(channel_, "lookup.test", AF_INET, CountedHostCallback,
                       &cancelled);
    EXPECT_EQ(1, action.cancelled);
    EXPECT_EQ(1, cancelled.calls.load());
    EXPECT_EQ(ARES_ECANCELLED, cancelled.status);

    ares_set_socket_callback(channel_, nullptr, nullptr);
    CountedHostResult last;
    ares_gethostbyname(channel_, "lookup.test", AF_INET, CountedHostCallback,
                       &last);
    Process();
    EXPECT_EQ(1, cancelled.calls.load());
    EXPECT_EQ(1, last.calls.load());
    EXPECT_EQ(ARES_SUCCESS, last.status);
    DestroyChannel();
  }
}

/* Two upgraded servers both dropped their idle connection.  A query that finds
 * out on each of them in turn reconnects instead of downgrading the second. */
TEST_F(DDRTest, EndpointIdleCloseOnTwoServers)
{
  Config cfg;
  cfg.flags       = ARES_FLAG_EDNS | ARES_FLAG_STAYOPEN | ARES_FLAG_DNS_DDR;
  cfg.tries       = 1;
  cfg.plain_count = 2;
  InitChannel(cfg);
  auto           answer     = Keep(MakeAPacket("idle.test", { 1, 2, 3, 4 }));
  ares_server_t *servers[2] = {
    static_cast<ares_server_t *>(ares_slist_first_val(channel_->servers)),
    static_cast<ares_server_t *>(ares_slist_last_val(channel_->servers))
  };
  for (size_t i = 0; i < 2; i++) {
    AddDoTServer(kTlsCertIPv4);
    SetupStandardUpgrade(i, i);
    ON_CALL(Dot(i), OnRequest("idle.test", T_A))
      .WillByDefault(SetReply(&Dot(i), answer));
    ares_timeval_t now;
    ares_tvnow(&now);
    ares_channel_lock_notify(channel_);
    EXPECT_TRUE(ares_ddr_wait(servers[i], nullptr, &now));
    ares_channel_unlock_notify(channel_);
    ProcessUntil([&]() { return servers[i]->verified != nullptr; }, 2000);
    ASSERT_NE(nullptr, servers[i]->verified);
  }

  Dot(0).Disconnect();
  Dot(1).Disconnect();
  CountedHostResult result;
  ares_gethostbyname(channel_, "idle.test", AF_INET, CountedHostCallback,
                     &result);
  ASSERT_EQ(1u, ares_llist_len(servers[0]->verified->queries_to_conn));
  /* Only the first server's close is noticed here, so the query is written to
   * the second connection before its close is. */
  for (int i = 0; i < 100 && servers[0]->verified != nullptr; i++) {
    ares_process_fd(channel_, servers[0]->verified->fd, ARES_SOCKET_BAD);
    ares_sleep_time(5);
  }
  ASSERT_EQ(nullptr, servers[0]->verified);
  ASSERT_EQ(1u, ares_llist_len(servers[1]->verified->queries_to_conn));
  ProcessUntil([&]() { return result.done.load(); }, 2000);
  EXPECT_EQ(1, result.calls.load());
  EXPECT_EQ(ARES_SUCCESS, result.status);
  for (size_t i = 0; i < 2; i++) {
    EXPECT_EQ(Dot(i).tcpport(), servers[i]->ddr_port);
    EXPECT_EQ(1u, Plain(i).PlaintextQueries());
  }
  DestroyChannel();
}

/* Runs an action from inside the next socket creation only. */
static int RunOnceSocketCallback(ares_socket_t, int, void *data)
{
  auto action = static_cast<std::function<void()> *>(data);
  auto run    = std::move(*action);
  *action     = nullptr;
  if (run) {
    run();
  }
  return ARES_SUCCESS;
}

/* A lookup started by the socket callback while the verified connection is
 * being opened opens its own.  One of the two is kept, the other is closed once
 * idle rather than being left open and unused. */
TEST_F(DDRTest, ReentrantQueryDuringReconnect)
{
  Config cfg;
  cfg.flags = ARES_FLAG_EDNS | ARES_FLAG_STAYOPEN | ARES_FLAG_DNS_DDR;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4);
  SetupStandardUpgrade();
  for (const char *name : { "first.test", "outer.test", "inner.test" }) {
    ON_CALL(Dot(0), OnRequest(name, T_A))
      .WillByDefault(
        SetReply(&Dot(0), Keep(MakeAPacket(name, { 1, 2, 3, 4 }))));
  }
  CountedHostResult first;
  CountedHostResult outer;
  CountedHostResult inner;
  ares_gethostbyname(channel_, "first.test", AF_INET, CountedHostCallback,
                     &first);
  auto s =
    static_cast<ares_server_t *>(ares_slist_first_val(channel_->servers));
  ProcessUntil([&]() { return first.done.load(); }, 2000);
  ASSERT_EQ(ARES_SUCCESS, first.status);
  Dot(0).Disconnect();
  ProcessUntil([&]() { return s->verified == nullptr; }, 2000);
  ASSERT_EQ(nullptr, s->verified);

  std::function<void()> action = [&]() {
    ares_gethostbyname(channel_, "inner.test", AF_INET, CountedHostCallback,
                       &inner);
  };
  ares_set_socket_callback(channel_, RunOnceSocketCallback, &action);
  ares_gethostbyname(channel_, "outer.test", AF_INET, CountedHostCallback,
                     &outer);
  EXPECT_EQ(2u, ares_llist_len(s->connections));
  ProcessUntil(
    [&]() {
      return outer.done.load() && inner.done.load() &&
             ares_llist_len(s->connections) == 1;
    },
    2000);
  EXPECT_EQ(1, outer.calls.load());
  EXPECT_EQ(1, inner.calls.load());
  EXPECT_EQ(ARES_SUCCESS, outer.status);
  EXPECT_EQ(ARES_SUCCESS, inner.status);
  EXPECT_EQ(1u, ares_llist_len(s->connections));
  EXPECT_EQ(ares_llist_first_val(s->connections), s->verified);
  EXPECT_EQ(1u, Plain(0).PlaintextQueries());
  DestroyChannel();
}

/* Reinitializing from the socket callback forgets the endpoint, so the
 * connection being opened to it is not kept for later queries. */
TEST_F(DDRTest, ReinitDuringReconnect)
{
  Config cfg;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4);
  SetupStandardUpgrade();
  ON_CALL(Dot(0), OnRequest("reinit.test", T_A))
    .WillByDefault(
      SetReply(&Dot(0), Keep(MakeAPacket("reinit.test", { 1, 2, 3, 4 }))));
  CountedHostResult results[2];
  ares_gethostbyname(channel_, "reinit.test", AF_INET, CountedHostCallback,
                     &results[0]);
  Process();
  ASSERT_EQ(ARES_SUCCESS, results[0].status);
  auto s =
    static_cast<ares_server_t *>(ares_slist_first_val(channel_->servers));
  ASSERT_EQ(Dot(0).tcpport(), s->ddr_port);

  std::function<void()> action = [&]() {
    EXPECT_EQ(ARES_SUCCESS, ares_reinit(channel_));
  };
  ares_set_socket_callback(channel_, RunOnceSocketCallback, &action);
  ares_gethostbyname(channel_, "reinit.test", AF_INET, CountedHostCallback,
                     &results[1]);
  JoinReinitThread();
  s = static_cast<ares_server_t *>(ares_slist_first_val(channel_->servers));
  EXPECT_EQ(0, s->ddr_port);
  EXPECT_EQ(nullptr, s->verified);
  Process();
  EXPECT_EQ(1, results[1].calls.load());
  EXPECT_EQ(ARES_SUCCESS, results[1].status);
  DestroyChannel();
}

/* The socket callback of a refresh removes the server the query was about to
 * use.  The query moves to the new server and is answered once. */
TEST_F(DDRTest, RemoveServerDuringRefresh)
{
  Config cfg;
  cfg.plain_count = 2;
  cfg.tries       = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4);
  SetupStandardUpgrade();
  DNSPacket *none =
    Keep(MakeErrorPacket(kDdrQname, ARES_REC_TYPE_SVCB, NXDOMAIN));
  DNSPacket *answer = Keep(MakeAPacket("remove.test", { 1, 2, 3, 4 }));
  ON_CALL(Plain(1), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&Plain(1), none));
  ON_CALL(Plain(1), OnRequest("remove.test", T_A))
    .WillByDefault(SetReply(&Plain(1), answer));
  ON_CALL(Dot(0), OnRequest("remove.test", T_A))
    .WillByDefault(SetReply(&Dot(0), answer));
  std::string first  = PlainServerCsv(AF_INET, Plain(0));
  std::string second = PlainServerCsv(AF_INET, Plain(1));
  ASSERT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel_, first.c_str()));
  CountedHostResult results[2];
  ares_gethostbyname(channel_, "remove.test", AF_INET, CountedHostCallback,
                     &results[0]);
  Process();
  ASSERT_EQ(ARES_SUCCESS, results[0].status);
  auto s =
    static_cast<ares_server_t *>(ares_slist_first_val(channel_->servers));
  ASSERT_EQ(Dot(0).tcpport(), s->ddr_port);
  size_t tls = Dot(0).TLSQueries();

  s->expires.sec                = 1;
  bool                  removed = false;
  std::function<void()> action  = [&]() {
    removed = true;
    EXPECT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel_, second.c_str()));
  };
  ares_set_socket_callback(channel_, RunOnceSocketCallback, &action);
  ares_gethostbyname(channel_, "remove.test", AF_INET, CountedHostCallback,
                     &results[1]);
  EXPECT_TRUE(removed);
  Process();
  EXPECT_EQ(1, results[1].calls.load());
  EXPECT_EQ(ARES_SUCCESS, results[1].status);
  EXPECT_EQ(tls, Dot(0).TLSQueries());
  EXPECT_EQ(2u, Plain(1).UDPQueries());
}

/* Trying the remaining designations holds queries no longer than the first
 * discovery does, and is not started on a channel being destroyed. */
TEST_F(DDRTest, RemainingDesignationWaitLimit)
{
  Config cfg;
  cfg.tries      = 1;
  cfg.timeout_ms = 400;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4);
  auto disc = SetupStandardUpgrade().first;
  disc->add_answer(
    new DNSAddressRR(kDdrQname, ARES_REC_TYPE_SVCB, 120,
                     BuildSvcbRdata(2, "backup.test", { 3, 'd', 'o', 't' },
                                    Dot(0).tcpport(), { 127, 0, 0, 1 }, {})));
  auto answer = Keep(MakeAPacket("limit.test", { 1, 2, 3, 4 }));
  ON_CALL(Dot(0), OnRequest("limit.test", T_A))
    .WillByDefault(SetReply(&Dot(0), answer));
  CountedHostResult result;
  ares_gethostbyname(channel_, "limit.test", AF_INET, CountedHostCallback,
                     &result);
  Process();
  ASSERT_EQ(ARES_SUCCESS, result.status);
  auto s =
    static_cast<ares_server_t *>(ares_slist_first_val(channel_->servers));
  ASSERT_EQ(1u, ares_array_len(s->alternates));

  ares_channel_lock_notify(channel_);
  channel_->sys_up = ARES_FALSE;
  ares_ddr_failed(s);
  EXPECT_EQ(nullptr, s->pending);
  EXPECT_EQ(1u, ares_array_len(s->alternates));
  auto expires = s->expires;
  EXPECT_FALSE(ares_ddr_wait(s, nullptr, &expires));
  EXPECT_EQ(expires.sec, s->expires.sec);
  channel_->sys_up = ARES_TRUE;
  ares_ddr_failed(s);
  ASSERT_NE(nullptr, s->pending);
  ares_timeval_t now;
  ares_tvnow(&now);
  ares_timeval_add(&now, 1000);
  EXPECT_TRUE(ares_timedout(&now, &s->pending->until));
  ares_channel_unlock_notify(channel_);
  Process();
  EXPECT_EQ(Dot(0).tcpport(), s->ddr_port);
  DestroyChannel();
}

/* One discovery answer cannot make the client walk a long list of ports. */
TEST_F(DDRTest, CandidateLimit)
{
  Config cfg;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4);
  auto disc = SetupStandardUpgrade().first;
  for (unsigned short priority = 2; priority <= 8; priority++) {
    disc->add_answer(new DNSAddressRR(
      kDdrQname, ARES_REC_TYPE_SVCB, 120,
      BuildSvcbRdata(priority, "dot.test", { 3, 'd', 'o', 't' },
                     Dot(0).tcpport(), { 127, 0, 0, 1 }, {})));
  }
  Dot(0).SetTLSHandshakeMode(MockServer::kTlsHsCloseDuringHandshake);
  auto answer = Keep(MakeAPacket("limit.test", { 1, 2, 3, 4 }));
  ON_CALL(Plain(0), OnRequest("limit.test", T_A))
    .WillByDefault(SetReply(&Plain(0), answer));
  CountedHostResult result;
  ares_gethostbyname(channel_, "limit.test", AF_INET, CountedHostCallback,
                     &result);
  Process();
  EXPECT_EQ(1, result.calls.load());
  EXPECT_EQ(ARES_SUCCESS, result.status);
  EXPECT_EQ(4u, Dot(0).TCPAccepted());
  EXPECT_EQ(2u, Plain(0).PlaintextQueries());
}

/* The same limit applies to the designations left over from that answer. */
TEST_F(DDRTest, RemainingDesignationLimit)
{
  Config cfg;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4);
  AddDoTServer(kTlsCertIPv4, false);
  Dot(1).SetTLSCtx(dot_ctxs_[0]);
  Dot(1).SetTLSHandshakeMode(MockServer::kTlsHsCloseDuringHandshake);
  auto disc = SetupStandardUpgrade().first;
  for (unsigned short priority = 2; priority <= 8; priority++) {
    disc->add_answer(new DNSAddressRR(
      kDdrQname, ARES_REC_TYPE_SVCB, 120,
      BuildSvcbRdata(priority, "backup.test", { 3, 'd', 'o', 't' },
                     Dot(1).tcpport(), { 127, 0, 0, 1 }, {})));
  }
  auto answer = Keep(MakeAPacket("limit.test", { 1, 2, 3, 4 }));
  ON_CALL(Dot(0), OnRequest("limit.test", T_A))
    .WillByDefault(SetReply(&Dot(0), answer));
  ON_CALL(Plain(0), OnRequest("limit.test", T_A))
    .WillByDefault(SetReply(&Plain(0), answer));
  for (size_t i = 0; i < 2; i++) {
    CountedHostResult result;
    ares_gethostbyname(channel_, "limit.test", AF_INET, CountedHostCallback,
                       &result);
    Process();
    EXPECT_EQ(1, result.calls.load());
    EXPECT_EQ(ARES_SUCCESS, result.status);
    EXPECT_EQ(i * 4, Dot(1).TCPAccepted());
    Dot(0).SetTLSHandshakeMode(MockServer::kTlsHsCloseDuringHandshake);
  }
  EXPECT_EQ(2u, Plain(0).PlaintextQueries());
}

TEST_F(DDRTest, SharedConnectionLoss)
{
  Config cfg;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4);
  SetupStandardUpgrade();
  auto first = Keep(MakeAPacket("first.test", { 1, 2, 3, 4 }));
  ON_CALL(Dot(0), OnRequest("first.test", T_A))
    .WillByDefault(SetReply(&Dot(0), first));
  CountedHostResult initial;
  ares_gethostbyname(channel_, "first.test", AF_INET, CountedHostCallback,
                     &initial);
  Process();
  ASSERT_EQ(2u, Dot(0).TLSQueries());
  Dot(0).CloseOnRequestWithoutReply(true);
  auto before = Dot(0).TCPAccepted();
  auto s =
    static_cast<ares_server_t *>(ares_slist_first_val(channel_->servers));
  ares_timeval_t    suppressed = {};
  CountedHostResult results[2];
  for (auto &result : results) {
    ares_gethostbyname(channel_, "first.test", AF_INET, CountedHostCallback,
                       &result);
  }
  ON_CALL(Plain(0), OnRequest("first.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      EXPECT_EQ(0, s->ddr_port);
      if (!suppressed.sec) {
        suppressed = s->expires;
      }
      EXPECT_EQ(suppressed.sec, s->expires.sec);
      EXPECT_EQ(suppressed.usec, s->expires.usec);
      Plain(0).SetReply(first);
    });
  Process();
  EXPECT_EQ(2u, Dot(0).TCPAccepted() - before);
  EXPECT_EQ(3u, Plain(0).UDPQueries());
  for (const auto &result : results) {
    EXPECT_EQ(1, result.calls.load());
    EXPECT_EQ(ARES_SUCCESS, result.status);
  }
}

TEST_F(DDRTest, RenewDesignation)
{
  Config cfg;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4);
  AddDoTServer(kTlsCertIPv4, false);
  Dot(1).SetTLSCtx(dot_ctxs_[0]);
  SetupStandardUpgrade();
  auto answer = Keep(MakeAPacket("renew.test", { 1, 2, 3, 4 }));
  ON_CALL(Dot(0), OnRequest("renew.test", T_A))
    .WillByDefault(SetReply(&Dot(0), answer));
  CountedHostResult result;
  ares_gethostbyname(channel_, "renew.test", AF_INET, CountedHostCallback,
                     &result);
  Process();
  auto s =
    static_cast<ares_server_t *>(ares_slist_first_val(channel_->servers));
  ASSERT_EQ(Dot(0).tcpport(), s->ddr_port);
  auto refresh = [&](ares_timeval_t now) {
    ares_channel_lock_notify(channel_);
    EXPECT_FALSE(ares_ddr_wait(s, nullptr, &now));
    ares_channel_unlock_notify(channel_);
    Process();
  };
  auto before = s->expires;
  before.usec--;
  refresh(before);
  EXPECT_EQ(1u, Plain(0).UDPQueries());
  refresh(s->expires);
  EXPECT_EQ(2u, Plain(0).UDPQueries());
  EXPECT_EQ(2u, Dot(0).TLSQueries());
  auto conf = SetupStandardUpgrade(0, 1).second;
  ON_CALL(Dot(1), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      EXPECT_EQ(Dot(0).tcpport(), s->ddr_port);
      Dot(1).SetReply(conf);
    });
  refresh(s->expires);
  EXPECT_EQ(Dot(1).tcpport(), s->ddr_port);
  EXPECT_EQ(1u, Dot(1).TLSQueries());
  for (auto code : { SERVFAIL, NXDOMAIN }) {
    auto reply = Keep(MakeErrorPacket(kDdrQname, ARES_REC_TYPE_SVCB, code));
    ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
      .WillByDefault(SetReply(&Plain(0), reply));
    refresh(s->expires);
    EXPECT_EQ(code == SERVFAIL ? Dot(1).tcpport() : 0, s->ddr_port);
  }
  SetupStandardUpgrade();
  refresh(s->expires);
  ASSERT_EQ(Dot(0).tcpport(), s->ddr_port);
  /* An alias chain that never ends is a failed refresh, not a withdrawal. */
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault(
      SetReply(&Plain(0), Keep(MakeAliasSvcbReply(kDdrQname, "loop.test"))));
  ON_CALL(Plain(0), OnRequest("loop.test", ARES_REC_TYPE_SVCB))
    .WillByDefault(
      SetReply(&Plain(0), Keep(MakeAliasSvcbReply("loop.test", "loop.test"))));
  refresh(s->expires);
  EXPECT_EQ(Dot(0).tcpport(), s->ddr_port);
  SetupStandardUpgrade(0, 1);
  Dot(1).SetTLSHandshakeMode(MockServer::kTlsHsCloseDuringHandshake);
  refresh(s->expires);
  EXPECT_EQ(0, s->ddr_port);
  EXPECT_EQ(120u, s->ddr_ttl);
}

TEST_F(DDRTest, TTLZeroClampedNotImmediateExpiry)
{
  Config cfg;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);
  auto       up = SetupStandardUpgrade(0, 0, 0 /* TTL = 0 */);

  DNSPacket *a1   = Keep(MakeAPacket("ttl1.test", { 1, 2, 3, 4 }));
  DNSPacket *a2   = Keep(MakeAPacket("ttl2.test", { 5, 6, 7, 8 }));
  size_t     svcb = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      svcb++;
      Plain(0).SetReply(up.first);
    });
  ON_CALL(Plain(0), OnRequest("ttl1.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a1));
  ON_CALL(Dot(0), OnRequest("ttl1.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a1));
  ON_CALL(Dot(0), OnRequest("ttl2.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a2));

  CountedHostResult r1;
  ares_gethostbyname(channel_, "ttl1.test", AF_INET, CountedHostCallback, &r1);
  Process();
  EXPECT_EQ(1, r1.calls.load());
  ASSERT_EQ(ARES_SUCCESS, r1.status);
  ASSERT_EQ(2u, Dot(0).TLSQueries());
  ASSERT_EQ(1u, svcb);

  CountedHostResult r2;
  ares_gethostbyname(channel_, "ttl2.test", AF_INET, CountedHostCallback, &r2);
  Process();
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r2.status);
  EXPECT_EQ(1u, svcb);
  EXPECT_EQ(3u, Dot(0).TLSQueries());
}

/* ========================================================================= *
 * Group 7: Paused queries & lifecycle (cancel, cancel-callback re-entry,
 *          destroy, set_servers_csv, reinit, same-name concurrent, event
 *          thread cancel, ares_dup)
 * ========================================================================= */

TEST_F(DDRTest, PausedCancelMultipleAndStillUpgrades)
{
  Config cfg;
  cfg.tries      = 1;
  cfg.timeout_ms = 500;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);

  DNSPacket *disc =
    Keep(MakeSvcbReply(kDdrQname, 1, "dot.test", Dot(0).tcpport(), AF_INET));
  DNSPacket *conf =
    Keep(MakeErrorPacket(kDdrQname, ARES_REC_TYPE_SVCB, NOERROR));
  DNSPacket *a1 = Keep(MakeAPacket("pc1.test", { 1, 2, 3, 4 }));
  DNSPacket *a2 = Keep(MakeAPacket("pc2.test", { 1, 2, 3, 5 }));
  DNSPacket *a3 = Keep(MakeAPacket("pc3.test", { 1, 2, 3, 6 }));
  DNSPacket *a4 = Keep(MakeAPacket("after-cancel.test", { 9, 9, 9, 9 }));

  bool       saw_discovery  = false;
  bool       reply_to_disc  = false;
  size_t     plain_user_cnt = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      saw_discovery = true;
      if (reply_to_disc) {
        Plain(0).SetReply(disc);
      }
    });
  ON_CALL(Plain(0), OnRequest("pc1.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      plain_user_cnt++;
      Plain(0).SetReply(a1);
    });
  ON_CALL(Plain(0), OnRequest("pc2.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      plain_user_cnt++;
      Plain(0).SetReply(a2);
    });
  ON_CALL(Plain(0), OnRequest("pc3.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      plain_user_cnt++;
      Plain(0).SetReply(a3);
    });
  ON_CALL(Plain(0), OnRequest("after-cancel.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      plain_user_cnt++;
      Plain(0).SetReply(a4);
    });
  ON_CALL(Dot(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&Dot(0), conf));
  ON_CALL(Dot(0), OnRequest("after-cancel.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a4));

  CountedHostResult res[3];
  ares_gethostbyname(channel_, "pc1.test", AF_INET, CountedHostCallback,
                     &res[0]);
  ares_gethostbyname(channel_, "pc2.test", AF_INET, CountedHostCallback,
                     &res[1]);
  ares_gethostbyname(channel_, "pc3.test", AF_INET, CountedHostCallback,
                     &res[2]);

  ProcessUntil([&]() { return saw_discovery; }, 1000);
  ASSERT_TRUE(saw_discovery);
  ares_cancel(channel_);
  Process();

  for (int i = 0; i < 3; i++) {
    EXPECT_EQ(1, res[i].calls.load());
    EXPECT_EQ(ARES_ECANCELLED, res[i].status);
  }
  EXPECT_EQ(0u, plain_user_cnt);

  /* Cancel must not count as discovery failure: next lookup still upgrades. */
  reply_to_disc = true;
  CountedHostResult r4;
  ares_gethostbyname(channel_, "after-cancel.test", AF_INET,
                     CountedHostCallback, &r4);
  Process();
  EXPECT_EQ(1, r4.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r4.status);
  EXPECT_EQ(0u, plain_user_cnt);
  EXPECT_EQ(2u, Dot(0).TLSQueries());
}

TEST_F(DDRTest, PausedCancelCallbackStartsNewQuery)
{
  Config cfg;
  cfg.tries      = 1;
  cfg.timeout_ms = 500;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);

  DNSPacket *disc =
    Keep(MakeSvcbReply(kDdrQname, 1, "dot.test", Dot(0).tcpport(), AF_INET));
  DNSPacket *conf =
    Keep(MakeErrorPacket(kDdrQname, ARES_REC_TYPE_SVCB, NOERROR));
  DNSPacket *a1  = Keep(MakeAPacket("ccb1.test", { 1, 2, 3, 4 }));
  DNSPacket *a2  = Keep(MakeAPacket("ccb2.test", { 1, 2, 3, 5 }));
  DNSPacket *acb = Keep(MakeAPacket("from-cb.test", { 7, 7, 7, 7 }));

  bool       saw_discovery  = false;
  bool       reply_to_disc  = false;
  size_t     plain_user_cnt = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      saw_discovery = true;
      if (reply_to_disc) {
        Plain(0).SetReply(disc);
      }
    });
  ON_CALL(Plain(0), OnRequest("ccb1.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      plain_user_cnt++;
      Plain(0).SetReply(a1);
    });
  ON_CALL(Plain(0), OnRequest("ccb2.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      plain_user_cnt++;
      Plain(0).SetReply(a2);
    });
  ON_CALL(Plain(0), OnRequest("from-cb.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      plain_user_cnt++;
      Plain(0).SetReply(acb);
    });
  ON_CALL(Dot(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&Dot(0), conf));
  ON_CALL(Dot(0), OnRequest("from-cb.test", T_A))
    .WillByDefault(SetReply(&Dot(0), acb));

  CountedHostResult r1;
  CountedHostResult r2;
  CountedHostResult rcb;
  r1.on_callback = [&](int status) {
    if (status == ARES_ECANCELLED) {
      reply_to_disc = true;
      ares_gethostbyname(channel_, "from-cb.test", AF_INET, CountedHostCallback,
                         &rcb);
    }
  };
  ares_gethostbyname(channel_, "ccb1.test", AF_INET, CountedHostCallback, &r1);
  ares_gethostbyname(channel_, "ccb2.test", AF_INET, CountedHostCallback, &r2);

  ProcessUntil([&]() { return saw_discovery; }, 1000);
  ASSERT_TRUE(saw_discovery);
  ares_cancel(channel_);
  Process();

  EXPECT_EQ(1, r1.calls.load());
  EXPECT_EQ(ARES_ECANCELLED, r1.status);
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_ECANCELLED, r2.status);
  EXPECT_EQ(1, rcb.calls.load());
  EXPECT_EQ(ARES_SUCCESS, rcb.status);
  EXPECT_EQ(0u, plain_user_cnt);
  EXPECT_EQ(2u, Dot(0).TLSQueries());
}

TEST_F(DDRTest, PausedDestroy)
{
  Config cfg;
  cfg.tries      = 1;
  cfg.timeout_ms = 500;
  InitChannel(cfg);

  DNSPacket *a1            = Keep(MakeAPacket("pd1.test", { 1, 2, 3, 4 }));
  DNSPacket *a2            = Keep(MakeAPacket("pd2.test", { 1, 2, 3, 5 }));
  bool       saw_discovery = false;
  size_t     plain_user    = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) { saw_discovery = true; });
  ON_CALL(Plain(0), OnRequest("pd1.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      plain_user++;
      Plain(0).SetReply(a1);
    });
  ON_CALL(Plain(0), OnRequest("pd2.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      plain_user++;
      Plain(0).SetReply(a2);
    });

  CountedHostResult r1;
  CountedHostResult r2;
  ares_gethostbyname(channel_, "pd1.test", AF_INET, CountedHostCallback, &r1);
  ares_gethostbyname(channel_, "pd2.test", AF_INET, CountedHostCallback, &r2);

  ProcessUntil([&]() { return saw_discovery; }, 1000);
  ASSERT_TRUE(saw_discovery);
  DestroyChannel();

  EXPECT_EQ(1, r1.calls.load());
  EXPECT_EQ(ARES_EDESTRUCTION, r1.status);
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_EDESTRUCTION, r2.status);
  EXPECT_EQ(0u, plain_user);
}

TEST_F(DDRTest, PausedSetServersCsv)
{
  Config cfg;
  cfg.tries      = 1;
  cfg.timeout_ms = 500;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);

  /* Second plain server that is not initially configured on channel_. */
  plain_servers_.emplace_back(new NiceMockServer(AF_INET, mock_port));

  DNSPacket *disc2 =
    Keep(MakeSvcbReply(kDdrQname, 1, "dot.test", Dot(0).tcpport(), AF_INET));
  DNSPacket *conf =
    Keep(MakeErrorPacket(kDdrQname, ARES_REC_TYPE_SVCB, NOERROR));
  DNSPacket *a1 = Keep(MakeAPacket("ps1.test", { 1, 2, 3, 4 }));
  DNSPacket *a2 = Keep(MakeAPacket("ps2.test", { 1, 2, 3, 5 }));

  bool       saw_discovery = false;
  size_t     plain0_user   = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) { saw_discovery = true; });
  ON_CALL(Plain(0), OnRequest("ps1.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      plain0_user++;
      Plain(0).SetReply(a1);
    });
  ON_CALL(Plain(0), OnRequest("ps2.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      plain0_user++;
      Plain(0).SetReply(a2);
    });
  ON_CALL(Plain(1), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&Plain(1), disc2));
  ON_CALL(Plain(1), OnRequest("ps1.test", T_A))
    .WillByDefault(SetReply(&Plain(1), a1));
  ON_CALL(Plain(1), OnRequest("ps2.test", T_A))
    .WillByDefault(SetReply(&Plain(1), a2));
  ON_CALL(Dot(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&Dot(0), conf));
  ON_CALL(Dot(0), OnRequest("ps1.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a1));
  ON_CALL(Dot(0), OnRequest("ps2.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a2));

  CountedHostResult r1;
  CountedHostResult r2;
  ares_gethostbyname(channel_, "ps1.test", AF_INET, CountedHostCallback, &r1);
  ares_gethostbyname(channel_, "ps2.test", AF_INET, CountedHostCallback, &r2);

  ProcessUntil([&]() { return saw_discovery; }, 1000);
  ASSERT_TRUE(saw_discovery);

  std::string csv2 = PlainServerCsv(AF_INET, Plain(1));
  ASSERT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel_, csv2.c_str()));
  Process();

  EXPECT_EQ(1, r1.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r1.status);
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r2.status);
  EXPECT_EQ(0u, plain0_user);
  EXPECT_EQ(3u, Dot(0).TLSQueries()); /* confirm + ps1 + ps2 */
}

TEST_F(DDRTest, PausedReinit)
{
  Config cfg;
  cfg.tries      = 1;
  cfg.timeout_ms = 500;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);

  DNSPacket *disc =
    Keep(MakeSvcbReply(kDdrQname, 1, "dot.test", Dot(0).tcpport(), AF_INET));
  DNSPacket *conf =
    Keep(MakeErrorPacket(kDdrQname, ARES_REC_TYPE_SVCB, NOERROR));
  DNSPacket *a1 = Keep(MakeAPacket("pr1.test", { 1, 2, 3, 4 }));
  DNSPacket *a2 = Keep(MakeAPacket("pr2.test", { 1, 2, 3, 5 }));

  bool       saw_discovery = false;
  bool       reply_to_disc = false;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      saw_discovery = true;
      if (reply_to_disc) {
        Plain(0).SetReply(disc);
      }
    });
  ON_CALL(Plain(0), OnRequest("pr1.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a1));
  ON_CALL(Plain(0), OnRequest("pr2.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a2));
  ON_CALL(Dot(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&Dot(0), conf));
  ON_CALL(Dot(0), OnRequest("pr1.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a1));
  ON_CALL(Dot(0), OnRequest("pr2.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a2));

  CountedHostResult r1;
  CountedHostResult r2;
  ares_gethostbyname(channel_, "pr1.test", AF_INET, CountedHostCallback, &r1);
  ares_gethostbyname(channel_, "pr2.test", AF_INET, CountedHostCallback, &r2);

  ProcessUntil([&]() { return saw_discovery; }, 1000);
  ASSERT_TRUE(saw_discovery);

  reply_to_disc = true;
  ReinitAndWait();
  Process();

  EXPECT_EQ(1, r1.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r1.status);
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r2.status);
}

/* ares_reinit() must discard cached DDR upgrade state so the next query
 * repeats discovery (RFC 9462 §4.1.1 / plan D8). */
TEST_F(DDRTest, ReinitClearsUpgradedState)
{
  Config cfg;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);
  auto       up = SetupStandardUpgrade();

  DNSPacket *a1   = Keep(MakeAPacket("re1.test", { 1, 2, 3, 4 }));
  DNSPacket *a2   = Keep(MakeAPacket("re2.test", { 5, 6, 7, 8 }));
  size_t     svcb = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      svcb++;
      Plain(0).SetReply(up.first);
    });
  ON_CALL(Plain(0), OnRequest("re1.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a1));
  ON_CALL(Dot(0), OnRequest("re1.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a1));
  ON_CALL(Dot(0), OnRequest("re2.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a2));

  CountedHostResult r1;
  ares_gethostbyname(channel_, "re1.test", AF_INET, CountedHostCallback, &r1);
  Process();
  EXPECT_EQ(1, r1.calls.load());
  ASSERT_EQ(ARES_SUCCESS, r1.status);
  ASSERT_EQ(2u, Dot(0).TLSQueries());
  ASSERT_EQ(1u, svcb);

  ReinitAndWait();

  CountedHostResult r2;
  ares_gethostbyname(channel_, "re2.test", AF_INET, CountedHostCallback, &r2);
  Process();
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r2.status);
  EXPECT_EQ(2u, svcb);
  EXPECT_EQ(4u, Dot(0).TLSQueries()); /* second confirm + re2.test */
}

/* Per plan revision 2 (D8): calling ares_set_servers_csv() with the identical
 * server list preserves the existing server entry and its DDR upgrade state
 * (next query stays on TLS with no new discovery). */
TEST_F(DDRTest, SetSameServersKeepsState)
{
  Config cfg;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);
  auto       up = SetupStandardUpgrade();

  DNSPacket *a1   = Keep(MakeAPacket("ss1.test", { 1, 2, 3, 4 }));
  DNSPacket *a2   = Keep(MakeAPacket("ss2.test", { 5, 6, 7, 8 }));
  size_t     svcb = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      svcb++;
      Plain(0).SetReply(up.first);
    });
  ON_CALL(Plain(0), OnRequest("ss1.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a1));
  ON_CALL(Plain(0), OnRequest("ss2.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a2));
  ON_CALL(Dot(0), OnRequest("ss1.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a1));
  ON_CALL(Dot(0), OnRequest("ss2.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a2));

  CountedHostResult r1;
  ares_gethostbyname(channel_, "ss1.test", AF_INET, CountedHostCallback, &r1);
  Process();
  EXPECT_EQ(1, r1.calls.load());
  ASSERT_EQ(ARES_SUCCESS, r1.status);
  ASSERT_EQ(2u, Dot(0).TLSQueries());
  ASSERT_EQ(1u, svcb);

  std::string same_csv = GetNameServers(channel_);
  ASSERT_EQ(ARES_SUCCESS, ares_set_servers_csv(channel_, same_csv.c_str()));

  CountedHostResult r2;
  ares_gethostbyname(channel_, "ss2.test", AF_INET, CountedHostCallback, &r2);
  Process();
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r2.status);
  EXPECT_EQ(1u, svcb);
  EXPECT_EQ(3u, Dot(0).TLSQueries());
  EXPECT_EQ(1u, Plain(0).PlaintextQueries());
}

TEST_F(DDRTest, PausedSameNameConcurrentQueries)
{
  Config cfg;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);
  SetupStandardUpgrade();

  DNSPacket *a = Keep(MakeAPacket("same.test", { 1, 2, 3, 4 }));
  ON_CALL(Plain(0), OnRequest("same.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a));
  ON_CALL(Dot(0), OnRequest("same.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a));

  CountedHostResult res[3];
  for (int i = 0; i < 3; i++) {
    ares_gethostbyname(channel_, "same.test", AF_INET, CountedHostCallback,
                       &res[i]);
  }
  Process();
  for (int i = 0; i < 3; i++) {
    EXPECT_EQ(1, res[i].calls.load());
    EXPECT_EQ(ARES_SUCCESS, res[i].status);
  }
  EXPECT_EQ(1u, Plain(0).PlaintextQueries());
  EXPECT_EQ(4u, Dot(0).TLSQueries());
}

#  ifdef CARES_THREADS
/* Reinitializing resends the paused query, so the event thread must wake up
 * instead of sleeping until the two-second pause ends. */
TEST_F(DDRTest, PausedReinitWakesEventThread)
{
  Config cfg;
  cfg.tries        = 1;
  cfg.timeout_ms   = 5000;
  cfg.event_thread = true;
  InitChannel(cfg);

  DNSPacket *none =
    Keep(MakeErrorPacket(kDdrQname, ARES_REC_TYPE_SVCB, NXDOMAIN));
  DNSPacket *answer      = Keep(MakeAPacket("wake.test", { 1, 2, 3, 4 }));
  size_t     discoveries = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      if (++discoveries > 1) {
        Plain(0).SetReply(none);
      }
    });
  ON_CALL(Plain(0), OnRequest("wake.test", T_A))
    .WillByDefault(SetReply(&Plain(0), answer));

  CountedHostResult r;
  ares_gethostbyname(channel_, "wake.test", AF_INET, CountedHostCallback, &r);
  ProcessUntil([&]() { return discoveries == 1; }, 1000);
  ASSERT_EQ(1u, discoveries);
  /* Let the event thread go back to sleep first. */
  ares_sleep_time(100);
  EXPECT_EQ(0, r.calls.load());

  ASSERT_EQ(ARES_SUCCESS, ares_reinit(channel_));
  ProcessUntil([&]() { return r.calls.load() != 0; }, 1000);
  EXPECT_EQ(1, r.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r.status);
  EXPECT_EQ(2u, discoveries);
  DestroyChannel();
}

TEST_F(DDRTest, PausedEventThreadCancel)
{
  Config cfg;
  cfg.tries        = 1;
  cfg.timeout_ms   = 500;
  cfg.event_thread = true;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);

  DNSPacket *disc =
    Keep(MakeSvcbReply(kDdrQname, 1, "dot.test", Dot(0).tcpport(), AF_INET));
  DNSPacket *conf =
    Keep(MakeErrorPacket(kDdrQname, ARES_REC_TYPE_SVCB, NOERROR));
  DNSPacket *a1 = Keep(MakeAPacket("etc1.test", { 1, 2, 3, 4 }));
  DNSPacket *a2 = Keep(MakeAPacket("etc2.test", { 1, 2, 3, 5 }));
  DNSPacket *a3 = Keep(MakeAPacket("etc3.test", { 9, 9, 9, 9 }));

  bool       saw_discovery  = false;
  bool       reply_to_disc  = false;
  size_t     plain_user_cnt = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      saw_discovery = true;
      if (reply_to_disc) {
        Plain(0).SetReply(disc);
      }
    });
  ON_CALL(Plain(0), OnRequest("etc1.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      plain_user_cnt++;
      Plain(0).SetReply(a1);
    });
  ON_CALL(Plain(0), OnRequest("etc2.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      plain_user_cnt++;
      Plain(0).SetReply(a2);
    });
  ON_CALL(Plain(0), OnRequest("etc3.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      plain_user_cnt++;
      Plain(0).SetReply(a3);
    });
  ON_CALL(Dot(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&Dot(0), conf));
  ON_CALL(Dot(0), OnRequest("etc3.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a3));

  CountedHostResult r1;
  CountedHostResult r2;
  ares_gethostbyname(channel_, "etc1.test", AF_INET, CountedHostCallback, &r1);
  ares_gethostbyname(channel_, "etc2.test", AF_INET, CountedHostCallback, &r2);

  ProcessUntil([&]() { return saw_discovery; }, 1000);
  ASSERT_TRUE(saw_discovery);
  ares_cancel(channel_);
  Process();

  EXPECT_EQ(1, r1.calls.load());
  EXPECT_EQ(ARES_ECANCELLED, r1.status);
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_ECANCELLED, r2.status);
  EXPECT_EQ(0u, plain_user_cnt);

  reply_to_disc = true;
  CountedHostResult r3;
  ares_gethostbyname(channel_, "etc3.test", AF_INET, CountedHostCallback, &r3);
  Process();
  EXPECT_EQ(1, r3.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r3.status);
  EXPECT_EQ(0u, plain_user_cnt);
  EXPECT_EQ(2u, Dot(0).TLSQueries());
}
#  endif

/* ares_dup() copies ARES_FLAG_DNS_DDR without carrying over the source
 * channel's discovered DDR state (plan D8). */
TEST_F(DDRTest, DupCopiesFlagNotDDRState)
{
  Config cfg;
  cfg.tries = 1;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);
  auto       up = SetupStandardUpgrade();

  DNSPacket *a1   = Keep(MakeAPacket("dup1.test", { 1, 2, 3, 4 }));
  DNSPacket *a2   = Keep(MakeAPacket("dup2.test", { 5, 6, 7, 8 }));
  size_t     svcb = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      svcb++;
      Plain(0).SetReply(up.first);
    });
  ON_CALL(Plain(0), OnRequest("dup1.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a1));
  ON_CALL(Plain(0), OnRequest("dup2.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a2));
  ON_CALL(Dot(0), OnRequest("dup1.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a1));
  ON_CALL(Dot(0), OnRequest("dup2.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a2));

  CountedHostResult r1;
  ares_gethostbyname(channel_, "dup1.test", AF_INET, CountedHostCallback, &r1);
  Process();
  EXPECT_EQ(1, r1.calls.load());
  ASSERT_EQ(ARES_SUCCESS, r1.status);
  ASSERT_EQ(2u, Dot(0).TLSQueries());
  ASSERT_EQ(1u, svcb);

  ares_channel_t *dup = nullptr;
  ASSERT_EQ(ARES_SUCCESS, ares_dup(&dup, channel_));
  ASSERT_NE(nullptr, dup);
  TrustCA(dup, DotCtx(0));

  CountedHostResult r2;
  ares_gethostbyname(dup, "dup2.test", AF_INET, CountedHostCallback, &r2);
  Process(4500, dup);
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r2.status);
  EXPECT_EQ(2u, svcb);                /* dup must discover independently */
  EXPECT_EQ(4u, Dot(0).TLSQueries()); /* dup confirm + dup2.test */

  ares_destroy(dup);
}

/* ========================================================================= *
 * Group 8: Two servers with different answers & probes to unexplored servers
 * ========================================================================= */

/* Server 0 upgrades to Dot(0); server 1 replies NXDOMAIN to discovery.  When
 * a query fails over from server 0 to server 1, server 1 must NOT reuse
 * server 0's DDR endpoint and must answer in plaintext UDP. */
TEST_F(DDRTest, TwoServersOneUpgradesOnePlain)
{
  Config cfg;
  cfg.plain_count = 2;
  cfg.tries       = 2;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);
  SetupStandardUpgrade(0, 0);

  DNSPacket *nx =
    Keep(MakeErrorPacket(kDdrQname, ARES_REC_TYPE_SVCB, NXDOMAIN));
  DNSPacket *a1 = Keep(MakeAPacket("ts1.test", { 1, 1, 1, 1 }));
  DNSPacket *sf = Keep(MakeErrorPacket("ts2.test", T_A, SERVFAIL));
  DNSPacket *a2 = Keep(MakeAPacket("ts2.test", { 2, 2, 2, 2 }));

  size_t     svcb1 = 0;
  ON_CALL(Plain(0), OnRequest("ts1.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a1));
  ON_CALL(Dot(0), OnRequest("ts1.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a1));
  ON_CALL(Dot(0), OnRequest("ts2.test", T_A))
    .WillByDefault(SetReply(&Dot(0), sf));
  ON_CALL(Plain(1), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      svcb1++;
      Plain(1).SetReply(nx);
    });
  ON_CALL(Plain(1), OnRequest("ts2.test", T_A))
    .WillByDefault(SetReply(&Plain(1), a2));

  CountedHostResult r1;
  ares_gethostbyname(channel_, "ts1.test", AF_INET, CountedHostCallback, &r1);
  Process();
  EXPECT_EQ(1, r1.calls.load());
  ASSERT_EQ(ARES_SUCCESS, r1.status);
  ASSERT_EQ(2u, Dot(0).TLSQueries());

  CountedHostResult r2;
  ares_gethostbyname(channel_, "ts2.test", AF_INET, CountedHostCallback, &r2);
  Process();
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r2.status);
  ASSERT_EQ(1u, r2.host.addrs_.size());
  EXPECT_EQ("2.2.2.2", r2.host.addrs_[0]);
  EXPECT_EQ(1u, svcb1);
  EXPECT_EQ(2u, Plain(1).UDPQueries()); /* svcb + ts2.test in plaintext */
}

/* Two servers advertise different DoT ports; each server uses only its own
 * discovered DoT endpoint (deterministic failover from server 0 to server 1).
 */
TEST_F(DDRTest, TwoServersDifferentDoTPorts)
{
  Config cfg;
  cfg.plain_count = 2;
  cfg.tries       = 2;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot); /* idx 0 */
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot); /* idx 1 */
  SetupStandardUpgrade(0, 0);
  SetupStandardUpgrade(1, 1);

  DNSPacket *a0 = Keep(MakeAPacket("srv0.test", { 1, 1, 1, 1 }));
  DNSPacket *sf = Keep(MakeErrorPacket("srv1.test", T_A, SERVFAIL));
  DNSPacket *a1 = Keep(MakeAPacket("srv1.test", { 2, 2, 2, 2 }));
  ON_CALL(Plain(0), OnRequest("srv0.test", T_A))
    .WillByDefault(SetReply(&Plain(0), a0));
  ON_CALL(Plain(0), OnRequest("srv1.test", T_A))
    .WillByDefault(SetReply(&Plain(0), sf));
  ON_CALL(Plain(1), OnRequest("srv1.test", T_A))
    .WillByDefault(SetReply(&Plain(1), a1));
  ON_CALL(Dot(0), OnRequest("srv0.test", T_A))
    .WillByDefault(SetReply(&Dot(0), a0));
  ON_CALL(Dot(0), OnRequest("srv1.test", T_A))
    .WillByDefault(SetReply(&Dot(0), sf));
  ON_CALL(Dot(1), OnRequest("srv1.test", T_A))
    .WillByDefault(SetReply(&Dot(1), a1));

  CountedHostResult r0;
  ares_gethostbyname(channel_, "srv0.test", AF_INET, CountedHostCallback, &r0);
  Process();
  EXPECT_EQ(1, r0.calls.load());
  ASSERT_EQ(ARES_SUCCESS, r0.status);
  ASSERT_EQ(2u, Dot(0).TLSQueries());
  EXPECT_EQ(0u, Dot(1).TLSQueries());

  CountedHostResult r1;
  ares_gethostbyname(channel_, "srv1.test", AF_INET, CountedHostCallback, &r1);
  Process();
  EXPECT_EQ(1, r1.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r1.status);
  ASSERT_EQ(1u, r1.host.addrs_.size());
  EXPECT_EQ("2.2.2.2", r1.host.addrs_[0]);
  EXPECT_EQ(3u, Dot(0).TLSQueries()); /* confirm0 + srv0 + srv1(SERVFAIL) */
  EXPECT_EQ(2u, Dot(1).TLSQueries()); /* confirm1 + srv1 */
  EXPECT_EQ(1u, Plain(0).PlaintextQueries());
  EXPECT_EQ(1u, Plain(1).PlaintextQueries());
}

/* A failover probe targeting a failed server that has not been explored yet
 * must only start discovery and must NOT transmit the user's question in
 * plaintext (plan D6). */
TEST_F(DDRTest, ProbeUnexploredServerDoesNotSendUserQuestion)
{
  Config cfg;
  cfg.plain_count    = 2;
  cfg.tries          = 2;
  cfg.timeout_ms     = 500;
  cfg.retry_chance   = 1;
  cfg.retry_delay_ms = 50;
  InitChannel(cfg);

  DNSPacket *nx =
    Keep(MakeErrorPacket(kDdrQname, ARES_REC_TYPE_SVCB, NXDOMAIN));
  DNSPacket *sf  = Keep(MakeErrorPacket("init.test", T_A, SERVFAIL));
  DNSPacket *ok1 = Keep(MakeAPacket("init.test", { 1, 2, 3, 4 }));
  DNSPacket *ok2 = Keep(MakeAPacket("secret-probe.test", { 5, 6, 7, 8 }));

  size_t     s0_svcb   = 0;
  size_t     s0_secret = 0;
  ON_CALL(Plain(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault([&](const std::string &, int) {
      s0_svcb++;
      Plain(0).SetReply(nx);
    });
  ON_CALL(Plain(0), OnRequest("init.test", T_A))
    .WillByDefault(SetReply(&Plain(0), sf));
  ON_CALL(Plain(0), OnRequest("secret-probe.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      s0_secret++;
      Plain(0).SetReply(ok2);
    });
  ON_CALL(Plain(1), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&Plain(1), nx));
  ON_CALL(Plain(1), OnRequest("init.test", T_A))
    .WillByDefault(SetReply(&Plain(1), ok1));
  ON_CALL(Plain(1), OnRequest("secret-probe.test", T_A))
    .WillByDefault(SetReply(&Plain(1), ok2));

  /* Fail server 0 so server 1 becomes primary and server 0 has
   * consec_failures > 0. */
  CountedHostResult r1;
  ares_gethostbyname(channel_, "init.test", AF_INET, CountedHostCallback, &r1);
  Process();
  EXPECT_EQ(1, r1.calls.load());
  ASSERT_EQ(ARES_SUCCESS, r1.status);

  /* Clear DDR state via ares_reinit() so server 0 is failed AND unexplored,
   * then wait past retry_delay_ms so the next query triggers a probe. */
  s0_svcb = 0;
  ReinitAndWait();
  ares_sleep_time(80);

  CountedHostResult r2;
  ares_gethostbyname(channel_, "secret-probe.test", AF_INET,
                     CountedHostCallback, &r2);
  Process();
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r2.status);
  EXPECT_EQ(1u, s0_svcb);
  EXPECT_EQ(0u, s0_secret);
}

static int RefuseTCPSocketCallback(ares_socket_t, int type, void *)
{
  return type == SOCK_STREAM ? -1 : 0;
}

/* A failover probe only ever goes to the server it checks, also when the
 * discovered endpoint of that server refuses the connection at once. */
TEST_F(DDRTest, ProbeRefusedEndpointStaysOnServer)
{
  Config cfg;
  cfg.plain_count    = 2;
  cfg.retry_chance   = 1;
  cfg.retry_delay_ms = 50;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4);
  SetupStandardUpgrade();

  DNSPacket *nx =
    Keep(MakeErrorPacket(kDdrQname, ARES_REC_TYPE_SVCB, NXDOMAIN));
  DNSPacket *sf = Keep(MakeErrorPacket("init.test", T_A, SERVFAIL));
  DNSPacket *a1 = Keep(MakeAPacket("init.test", { 1, 2, 3, 4 }));
  DNSPacket *a2 = Keep(MakeAPacket("probe.test", { 5, 6, 7, 8 }));
  ON_CALL(Plain(1), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&Plain(1), nx));
  ON_CALL(Dot(0), OnRequest("init.test", T_A))
    .WillByDefault([&](const std::string &, int) {
      Dot(0).DisconnectAfterReply();
      Dot(0).SetReply(sf);
    });
  ON_CALL(Plain(1), OnRequest("init.test", T_A))
    .WillByDefault(SetReply(&Plain(1), a1));

  CountedHostResult r1;
  ares_gethostbyname(channel_, "init.test", AF_INET, CountedHostCallback, &r1);
  Process();
  ASSERT_EQ(ARES_SUCCESS, r1.status);
  ares_server_t *s =
    static_cast<ares_server_t *>(ares_slist_last_val(channel_->servers));
  ASSERT_EQ(Dot(0).tcpport(), s->ddr_port);
  ASSERT_EQ(nullptr, s->verified);

  EXPECT_CALL(Plain(0), OnRequest("probe.test", T_A)).Times(0);
  EXPECT_CALL(Plain(1), OnRequest("probe.test", T_A))
    .WillOnce(SetReply(&Plain(1), a2));
  ares_sleep_time(80);
  ares_set_socket_callback(channel_, RefuseTCPSocketCallback, nullptr);
  CountedHostResult r2;
  ares_gethostbyname(channel_, "probe.test", AF_INET, CountedHostCallback, &r2);
  Process();
  EXPECT_EQ(1, r2.calls.load());
  EXPECT_EQ(ARES_SUCCESS, r2.status);
  EXPECT_EQ(0, s->ddr_port);
  EXPECT_FALSE(s->probe_pending);
}

/* ========================================================================= *
 * Group 9: External visibility unchanged after upgrade (D11)
 * ========================================================================= */

TEST_F(DDRTest, ExternalVisibilityUnchangedAfterUpgrade)
{
  Config cfg;
  cfg.tries          = 1;
  cfg.qcache_max_ttl = 300;
  InitChannel(cfg);
  AddDoTServer(kTlsCertIPv4, true, TlsServerCtx::Dot);
  DNSPacket *svcb = SetupStandardUpgrade().first;
  ON_CALL(Dot(0), OnRequest(kDdrQname, ARES_REC_TYPE_SVCB))
    .WillByDefault(SetReply(&Dot(0), svcb));

  std::string                 csv_before   = GetNameServers(channel_);
  struct ares_addr_port_node *ports_before = nullptr;
  ASSERT_EQ(ARES_SUCCESS, ares_get_servers_ports(channel_, &ports_before));
  ASSERT_NE(nullptr, ports_before);
  int expected_udp = ports_before->udp_port;
  int expected_tcp = ports_before->tcp_port;
  ares_free_data(ports_before);

  std::vector<ServerStateRecord> states;
  ares_set_server_state_callback(channel_, RecordServerStateCallback, &states);

  DNSPacket *ans = Keep(MakeAPacket("vis.test", { 1, 2, 3, 4 }));
  ON_CALL(Plain(0), OnRequest("vis.test", T_A))
    .WillByDefault(SetReply(&Plain(0), ans));
  ON_CALL(Dot(0), OnRequest("vis.test", T_A))
    .WillByDefault(SetReply(&Dot(0), ans));

  CountedHostResult r;
  ares_gethostbyname(channel_, "vis.test", AF_INET, CountedHostCallback, &r);
  Process();
  EXPECT_EQ(1, r.calls.load());
  ASSERT_EQ(ARES_SUCCESS, r.status);
  ASSERT_EQ(2u, Dot(0).TLSQueries());

  /* CSV and port getter must still report only the user-configured server. */
  EXPECT_EQ(csv_before, GetNameServers(channel_));

  struct ares_addr_port_node *ports_after = nullptr;
  ASSERT_EQ(ARES_SUCCESS, ares_get_servers_ports(channel_, &ports_after));
  ASSERT_NE(nullptr, ports_after);
  EXPECT_EQ(expected_udp, ports_after->udp_port);
  EXPECT_EQ(expected_tcp, ports_after->tcp_port);
  EXPECT_EQ(nullptr, ports_after->next);
  ares_free_data(ports_after);

  /* State callback must see only the user query, under the configured server
   * identity (not discovery or confirmation queries). */
  ASSERT_EQ(1u, states.size());
  EXPECT_TRUE(states[0].success);
  EXPECT_EQ(csv_before, states[0].server);

  /* Metrics must count only the user query, not discovery or confirmation.
   * Uses internal server->metrics because c-ares has no public metrics getter.
   */
  auto *srv =
    static_cast<ares_server_t *>(ares_slist_first_val(channel_->servers));
  ASSERT_NE(nullptr, srv);
  EXPECT_EQ(1u, srv->metrics[ARES_METRIC_INCEPTION].total_count);

  /* Internal discovery/confirmation queries must not populate the query cache:
   * an explicit user query for _dns.resolver.arpa SVCB must still hit the
   * server over TLS rather than returning a cached discovery record. */
  size_t      tls_before = Dot(0).TLSQueries();
  QueryResult explicit_svcb;
  ASSERT_EQ(ARES_SUCCESS, ares_query_dnsrec(channel_, kDdrQname, ARES_CLASS_IN,
                                            ARES_REC_TYPE_SVCB, QueryCallback,
                                            &explicit_svcb, nullptr));
  Process();
  EXPECT_TRUE(explicit_svcb.done_);
  EXPECT_EQ(ARES_SUCCESS, explicit_svcb.status_);
  EXPECT_EQ(tls_before + 1u, Dot(0).TLSQueries());
}

#endif /* !CARES_USE_CRYPTO / !CARES_SYMBOL_HIDING */

}  // namespace test
}  // namespace ares
