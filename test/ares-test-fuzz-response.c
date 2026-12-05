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
/*
 * Fuzzer for the c-ares response processing state machine.
 *
 * Threat model: the canonical attacker of a resolver library is the DNS
 * server itself (a malicious or spoofing server, or any middlebox) which
 * controls every byte of the response, as well as the transport behaviour
 * (truncation, zero-length datagrams, TCP fallback).  No existing fuzz
 * target drives a server response through a live query: this harness does.
 *
 * Shape: stateful sequence on top of ares_set_socket_functions_ex(), the
 * same hook the mock tests use (see ares-test-mock.cc).  Fake socket
 * descriptors stand in for a loopback UDP/TCP server pair bound as the
 * only nameserver of a channel with a fixed, representative configuration
 * (EDNS enabled, one search domain, query cache enabled).  Queries the
 * library emits are captured in memory, and the fuzzed response bytes are
 * handed back through the receive callback, as a real on-path server
 * would: the query ID and question section are mirrored from the genuine
 * query, and everything else (flags, counts, all records) comes from the
 * fuzz input.  No kernel sockets and no waiting are involved, so results
 * are deterministic and the harness builds on every platform c-ares does.
 *
 * Input format (little structure, maximum attacker entropy):
 *   [op byte]
 *   [flags 2 bytes][ancount 2][nscount 2][arcount 2]
 *   [response record payload ...]
 * Missing bytes default to a typical NOERROR header with no records; an
 * input with less than 2 bytes produces a zero-length response datagram.
 *
 * The op byte controls which resolving API is driven (gethostbyname A/AAAA,
 * ares_getaddrinfo, ares_gethostbyaddr), whether a search-domain short name
 * is used, and whether the query is repeated to exercise the query cache.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ares.h"
/* Include ares internal buffer helpers for wire serialization */
#include "include/ares_buf.h"
#include "include/ares_mem.h"
/* ares.h only forward-declares struct hostent; on Windows winsock2.h
 * (pulled in by ares.h) completes it, POSIX needs netdb.h. */
#if !defined(CARES_HAVE_WINSOCK2_H)
#  include <netdb.h>
#endif

#define MAX_PAYLOAD_LEN  8192
#define MAX_ROUNDS       4

/* Upper bound for fake descriptor numbers handed out by asocket(). */
#define FAKE_FD_MAX 16

/* op byte bits */
/* 0=gethostbyname A, 1=gethostbyname AAAA, 2=getaddrinfo,
 * 3=gethostbyaddr PTR */
#define OP_QUERY_MASK 0x03u
#define OP_SHORTNAME  0x04u /* use search-domain short name */
#define OP_REPEAT     0x08u /* re-issue query to exercise qcache */

/* Truncation bit in the 16-bit DNS header flags field (RFC 1035 Sec. 4.1.1).
 * Cleared when answering over TCP so the fallback-then-success path runs. */
#define DNS_FLAG_TC 0x0200u

typedef struct {
  ares_channel_t *channel;
  ares_socket_t   next_fd;
  /* fd_type[fd]: 1=UDP, 2=TCP, for the descriptors we handed out. */
  unsigned char   fd_type[FAKE_FD_MAX];
  /* The address the library connect()ed to: the fake DNS server. */
  struct sockaddr server_addr;
  ares_socklen_t  server_addr_len;
  /* The fuzz-controlled response: [flags 2][ancount 2][nscount 2]
   * [arcount 2][records ...]. */
  ares_buf_t     *resp;
  /* UDP replies queued, framed [be16 len][datagram]: ares_getaddrinfo()
   * with AF_UNSPEC sends the A and AAAA queries back to back before
   * reading, so more than one reply can be pending at once. */
  ares_buf_t     *udp_out;
  /* TCP queries captured as a byte stream, framed [be16 len][message]. */
  ares_buf_t     *tcp_in;
  /* TCP replies queued, framed the same way as the queries. */
  ares_buf_t     *tcp_out;
} fuzz_state_t;

static fuzz_state_t st;
static int          g_outstanding;

static void fs_seterrno(int wouldblock)
{
#ifdef CARES_HAVE_WINSOCK2_H
  WSASetLastError(wouldblock ? WSAEWOULDBLOCK : WSAEINPROGRESS);
#else
  errno = wouldblock ? EAGAIN : EINPROGRESS;
#endif
}

static void host_callback(void *arg, int status, int timeouts,
                          struct hostent *hostent)
{
  int i;

  (void)arg;
  (void)timeouts;
  g_outstanding--;
  if (status != ARES_SUCCESS || hostent == NULL) {
    return;
  }
  /* Touch the delivered result so downstream corruption is observable.
   * NOTE: the hostent is owned by c-ares and is freed by the library after
   * the callback returns (see end_hquery()/end_aquery()); the callback must
   * not free it. */
  (void)hostent->h_name;
  for (i = 0; hostent->h_aliases[i] != NULL; i++) {
    (void)hostent->h_aliases[i][0];
  }
  for (i = 0; hostent->h_addr_list[i] != NULL; i++) {
    (void)hostent->h_addr_list[i][0];
  }
}

static void addrinfo_callback(void *arg, int status, int timeouts,
                              struct ares_addrinfo *addrinfo)
{
  const struct ares_addrinfo_node *node;

  (void)arg;
  (void)timeouts;
  g_outstanding--;
  if (status != ARES_SUCCESS || addrinfo == NULL) {
    return;
  }
  for (node = addrinfo->nodes; node != NULL; node = node->ai_next) {
    (void)node->ai_family;
  }
  ares_freeaddrinfo(addrinfo);
}

int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size);

/* Build the reply message for a captured query, mirroring the query ID and
 * question section like a real on-path server, while the flags, record
 * counts and records come from the fuzzed response.  Returns NULL if no
 * reply should be sent. */
static ares_buf_t *build_reply(fuzz_state_t *s, const unsigned char *query,
                               size_t qlen, int clear_tc)
{
  ares_dns_record_t   *qrec     = NULL;
  ares_dns_record_t   *rrec     = NULL;
  unsigned char       *wire     = NULL;
  size_t               wire_len = 0;
  ares_buf_t          *wb       = NULL;
  ares_buf_t          *ob       = NULL;
  const unsigned char *rest;
  size_t               rest_len;
  const char          *qname;
  ares_dns_rec_type_t  qtype;
  ares_dns_class_t     qclass;
  unsigned short       qid;
  unsigned short       qdcount;
  unsigned short       flags;
  unsigned short       ancount;
  unsigned short       nscount;
  unsigned short       arcount;
  ares_bool_t          ok = ARES_FALSE;

  ares_buf_tag(s->resp);

  /* The query is one the library itself sent: parse it with the library,
   * and let ares_dns_write() produce the mirrored ID and question. */
  if (ares_dns_parse(query, qlen, 0, &qrec) != ARES_SUCCESS ||
      ares_dns_record_query_cnt(qrec) != 1 ||
      ares_dns_record_query_get(qrec, 0, &qname, &qtype, &qclass) !=
        ARES_SUCCESS ||
      ares_dns_record_create(&rrec, ares_dns_record_get_id(qrec), ARES_FLAG_QR,
                             ARES_OPCODE_QUERY,
                             ARES_RCODE_NOERROR) != ARES_SUCCESS ||
      ares_dns_record_query_add(rrec, qname, qtype, qclass) != ARES_SUCCESS ||
      ares_dns_write(rrec, &wire, &wire_len) != ARES_SUCCESS) {
    goto done;
  }

  /* Header (RFC 1035 Sec. 4.1.1): keep ID and QDCOUNT as written, but take
   * FLAGS and the three remaining section counts from the fuzz input, so
   * they can disagree with the records that follow. */
  wb = ares_buf_create_const(wire, wire_len);
  if (ares_buf_fetch_be16(wb, &qid) != ARES_SUCCESS ||
      ares_buf_consume(wb, 2) != ARES_SUCCESS || /* FLAGS */
      ares_buf_fetch_be16(wb, &qdcount) != ARES_SUCCESS ||
      ares_buf_consume(wb, 6) != ARES_SUCCESS || /* AN/NS/ARCOUNT */
      ares_buf_fetch_be16(s->resp, &flags) != ARES_SUCCESS ||
      ares_buf_fetch_be16(s->resp, &ancount) != ARES_SUCCESS ||
      ares_buf_fetch_be16(s->resp, &nscount) != ARES_SUCCESS ||
      ares_buf_fetch_be16(s->resp, &arcount) != ARES_SUCCESS) {
    goto done;
  }
  if (clear_tc) {
    flags = (unsigned short)((unsigned int)flags & ~DNS_FLAG_TC);
  }

  ob = ares_buf_create();
  if (ares_buf_append_be16(ob, qid) != ARES_SUCCESS ||
      ares_buf_append_be16(ob, flags) != ARES_SUCCESS ||
      ares_buf_append_be16(ob, qdcount) != ARES_SUCCESS ||
      ares_buf_append_be16(ob, ancount) != ARES_SUCCESS ||
      ares_buf_append_be16(ob, nscount) != ARES_SUCCESS ||
      ares_buf_append_be16(ob, arcount) != ARES_SUCCESS) {
    goto done;
  }
  /* Question as written by the library, then the fuzzed records verbatim. */
  rest = ares_buf_peek(wb, &rest_len);
  if (ares_buf_append(ob, rest, rest_len) != ARES_SUCCESS) {
    goto done;
  }
  rest = ares_buf_peek(s->resp, &rest_len);
  if (ares_buf_append(ob, rest, rest_len) != ARES_SUCCESS) {
    goto done;
  }
  ok = ARES_TRUE;

done:
  /* The fuzzed response answers every query: rewind it for the next one. */
  ares_buf_tag_rollback(s->resp);
  ares_buf_destroy(wb);
  ares_free(wire);
  ares_dns_record_destroy(rrec);
  ares_dns_record_destroy(qrec);
  if (!ok) {
    ares_buf_destroy(ob);
    ob = NULL;
  }
  return ob;
}

/* Parse complete [be16 len][message] frames out of the captured TCP stream
 * and queue a reply for each.  The reply has the truncation flag cleared:
 * a real server sends the untruncated answer over TCP, and this is what
 * lets the UDP-truncated-then-TCP-success path actually complete. */
static void queue_tcp_replies(fuzz_state_t *s)
{
  for (;;) {
    unsigned short       mlen  = 0;
    size_t               avail = 0;
    const unsigned char *msg;
    ares_buf_t          *reply;
    size_t               rlen;

    if (s->tcp_in == NULL || s->tcp_out == NULL) {
      return;
    }
    ares_buf_tag(s->tcp_in);
    if (ares_buf_fetch_be16(s->tcp_in, &mlen) != ARES_SUCCESS ||
        ares_buf_len(s->tcp_in) < (size_t)mlen) {
      /* Incomplete frame: put the length back and wait for more bytes. */
      ares_buf_tag_rollback(s->tcp_in);
      return;
    }
    ares_buf_tag_clear(s->tcp_in);
    msg  = ares_buf_peek(s->tcp_in, &avail);
    reply = build_reply(s, msg, mlen, 1);
    ares_buf_consume(s->tcp_in, mlen);
    rlen = ares_buf_len(reply);
    if (rlen == 0 ||
        ares_buf_append_be16(s->tcp_out, (unsigned short)rlen) !=
          ARES_SUCCESS ||
        ares_buf_fetch_bytes_into_buf(reply, s->tcp_out, rlen) !=
          ARES_SUCCESS) {
      ares_buf_destroy(reply);
      return;
    }
    ares_buf_destroy(reply);
  }
}

static ares_socket_t fs_socket(int domain, int type, int protocol,
                               void *user_data)
{
  fuzz_state_t *s = (fuzz_state_t *)user_data;

  (void)protocol;
  if (domain != AF_INET || (type != SOCK_DGRAM && type != SOCK_STREAM) ||
      s->next_fd >= FAKE_FD_MAX) {
#ifdef CARES_HAVE_WINSOCK2_H
    WSASetLastError(WSAEAFNOSUPPORT);
#else
    errno = EAFNOSUPPORT;
#endif
    return ARES_SOCKET_BAD;
  }
  /* fd_type[fd]: 1=UDP, 2=TCP. */
  s->fd_type[s->next_fd] = (type == SOCK_DGRAM) ? 1u : 2u;
  return s->next_fd++;
}

static int fs_close(ares_socket_t sock, void *user_data)
{
  (void)sock;
  (void)user_data;
  return 0;
}

static int fs_setsockopt(ares_socket_t sock, ares_socket_opt_t opt,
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

static int fs_connect(ares_socket_t sock, const struct sockaddr *address,
                      ares_socklen_t address_len, unsigned int flags,
                      void *user_data)
{
  fuzz_state_t *s = (fuzz_state_t *)user_data;

  (void)flags;
  if (address == NULL || address_len > (ares_socklen_t)sizeof(s->server_addr)) {
    return -1;
  }
  /* Remember the fake server's address so arecvfrom() can report it as
   * the datagram source: the library checks that UDP answers come from
   * the address and port it connected to. */
  memcpy(&s->server_addr, address, address_len);
  s->server_addr_len = address_len;
  if (s->fd_type[sock] == 2u) {
    /* TCP completes asynchronously, like a real non-blocking connect();
     * the writability event passed to ares_process_fds() flips the
     * connection to the connected state. */
    fs_seterrno(0);
    return -1;
  }
  return 0;
}

static ares_ssize_t fs_sendto(ares_socket_t sock, const void *buffer,
                              size_t length, int flags,
                              const struct sockaddr *address,
                              ares_socklen_t address_len, void *user_data)
{
  fuzz_state_t *s = (fuzz_state_t *)user_data;

  (void)flags;
  (void)address;
  (void)address_len;
  if (s->fd_type[sock] == 1u) {
    /* UDP: a whole query datagram.  Queue the response for it right
     * away: several queries can be in flight before any reply is read
     * (ares_getaddrinfo() sends the A and AAAA queries back to back),
     * and a CNAME chase re-issuing on this socket gets answered again. */
    ares_buf_t *reply =
      build_reply(s, (const unsigned char *)buffer, length, 0);
    size_t rlen = ares_buf_len(reply);

    /* A failed build still queues a zero-length datagram. */
    if (ares_buf_append_be16(s->udp_out, (unsigned short)rlen) ==
          ARES_SUCCESS &&
        rlen > 0) {
      (void)ares_buf_fetch_bytes_into_buf(reply, s->udp_out, rlen);
    }
    ares_buf_destroy(reply);
  } else {
    /* TCP: stream bytes framed [be16 len][message]; may arrive in
     * parts. */
    if (ares_buf_append(s->tcp_in, buffer, length) != ARES_SUCCESS) {
      return (ares_ssize_t)length;
    }
    queue_tcp_replies(s);
  }
  return (ares_ssize_t)length;
}

static ares_ssize_t fs_recvfrom(ares_socket_t sock, void *buffer, size_t length,
                                int flags, struct sockaddr *address,
                                ares_socklen_t *address_len, void *user_data)
{
  fuzz_state_t  *s      = (fuzz_state_t *)user_data;
  unsigned short rlen16 = 0;
  size_t         n;

  (void)flags;
  if (s->fd_type[sock] == 1u) {
    /* UDP: hand back one queued reply per call; the be16 prefix keeps
     * the datagrams apart. */
    if (s->udp_out == NULL || ares_buf_len(s->udp_out) == 0) {
      fs_seterrno(1);
      return -1;
    }
    if (ares_buf_fetch_be16(s->udp_out, &rlen16) != ARES_SUCCESS) {
      fs_seterrno(1);
      return -1;
    }
    /* A zero-length datagram (rlen16 == 0) still falls through to report
     * the source address: the library drops UDP datagrams whose source
     * does not match the server, so returning early would discard it
     * before its zero-length handling runs. */
    n = 0;
    if (rlen16 > 0) {
      n = (length < (size_t)rlen16) ? length : (size_t)rlen16;
      if (ares_buf_fetch_bytes(s->udp_out, buffer, n) != ARES_SUCCESS) {
        fs_seterrno(1);
        return -1;
      }
      if ((size_t)rlen16 > n) {
        /* The caller's buffer truncates the datagram; the remainder is
         * discarded, like a real recvfrom() would do. */
        ares_buf_consume(s->udp_out, (size_t)rlen16 - n);
      }
    }
  } else {
    /* TCP: drain the reply queue; the length prefixes are part of the
     * queued bytes, matching how the library reads TCP. */
    if (s->tcp_out == NULL || ares_buf_len(s->tcp_out) == 0) {
      fs_seterrno(1);
      return -1;
    }
    n = ares_buf_len(s->tcp_out);
    n = (length < n) ? length : n;
    if (ares_buf_fetch_bytes(s->tcp_out, buffer, n) != ARES_SUCCESS) {
      fs_seterrno(1);
      return -1;
    }
  }

  if (address != NULL && s->server_addr_len > 0) {
    if (*address_len >= s->server_addr_len) {
      memcpy(address, &s->server_addr, s->server_addr_len);
    }
    *address_len = s->server_addr_len;
  }
  return (ares_ssize_t)n;
}

/* Fixed, representative channel configuration: the attacker controls the
 * response bytes, not the configuration.  EDNS + cache + one search domain
 * so the response paths (OPT, cache, search rewrites) are live. */
static ares_channel_t *create_channel(void)
{
  struct ares_options             opts;
  struct ares_socket_functions_ex funcs;
  ares_channel_t                 *channel = NULL;
  int                             optmask = 0;
  static char                    *domains[1];
  static char                     domain0[] = "example.com";
  static char                     lookups[] = "b";

  memset(&opts, 0, sizeof(opts));
  opts.flags           = ARES_FLAG_EDNS;
  optmask             |= ARES_OPT_FLAGS;
  opts.timeout         = 1000; /* milliseconds via ARES_OPT_TIMEOUTMS */
  optmask             |= ARES_OPT_TIMEOUTMS;
  opts.tries           = 2;
  optmask             |= ARES_OPT_TRIES;
  opts.ndots           = 1;
  optmask             |= ARES_OPT_NDOTS;
  domains[0]           = domain0;
  opts.domains         = domains;
  opts.ndomains        = 1;
  optmask             |= ARES_OPT_DOMAINS;
  opts.lookups         = lookups;
  optmask             |= ARES_OPT_LOOKUPS;
  opts.ednspsz         = 1232;
  optmask             |= ARES_OPT_EDNSPSZ;
  opts.qcache_max_ttl  = 300;
  optmask             |= ARES_OPT_QUERY_CACHE;

  if (ares_init_options(&channel, &opts, optmask) != ARES_SUCCESS) {
    return NULL;
  }

  /* Serve queries from memory: fake descriptors, captured queries, and
   * the fuzzed response handed back through the receive callback (the
   * same pattern as the FakeSock* helpers in ares-test-mock.cc). */
  memset(&funcs, 0, sizeof(funcs));
  funcs.version     = 1;
  funcs.flags       = ARES_SOCKFUNC_FLAG_NONBLOCKING;
  funcs.asocket     = fs_socket;
  funcs.aclose      = fs_close;
  funcs.asetsockopt = fs_setsockopt;
  funcs.aconnect    = fs_connect;
  funcs.arecvfrom   = fs_recvfrom;
  funcs.asendto     = fs_sendto;
  if (ares_set_socket_functions_ex(channel, &funcs, &st) != ARES_SUCCESS) {
    ares_destroy(channel);
    return NULL;
  }

  if (ares_set_servers_ports_csv(channel, "127.0.0.1:10053") != ARES_SUCCESS) {
    ares_destroy(channel);
    return NULL;
  }
  return channel;
}

static void issue_query(unsigned int op)
{
  static const char          fqdn[]    = "www.example.com";
  static const char          shortnm[] = "mail";
  const char                *name;
  struct ares_addrinfo_hints hints;

  name = (op & OP_SHORTNAME) ? shortnm : fqdn;

  switch (op & OP_QUERY_MASK) {
    case 0:
      g_outstanding++;
      ares_gethostbyname(st.channel, name, AF_INET, host_callback, NULL);
      break;
    case 1:
      g_outstanding++;
      ares_gethostbyname(st.channel, name, AF_INET6, host_callback, NULL);
      break;
    case 2:
      memset(&hints, 0, sizeof(hints));
      hints.ai_family   = AF_UNSPEC;
      hints.ai_socktype = SOCK_STREAM;
      g_outstanding++;
      ares_getaddrinfo(st.channel, name, NULL, &hints, addrinfo_callback, NULL);
      break;
    default:
      {
        /* 10.20.30.40, assigned by bytes to avoid htonl(). */
        const unsigned char raw[4] = { 10, 20, 30, 40 };
        struct in_addr      addr;
        memcpy(&addr, raw, sizeof(addr));
        g_outstanding++;
        ares_gethostbyaddr(st.channel, &addr, sizeof(addr), AF_INET,
                           host_callback, NULL);
        break;
      }
  }
}

/* Pump the channel: pass every readable socket to ares_process_fds() as a
 * read event and every writable one as a write event, so the TCP
 * connect-completion and pending-write paths are exercised as well. */
static void process_channel(void)
{
  ares_socket_t    socks[ARES_GETSOCK_MAXNUM];
  ares_fd_events_t events[ARES_GETSOCK_MAXNUM];
  int              bits;
  int              i;
  size_t           nevents = 0;

  /* ares_getsock() returns a bitmask of readable/writable sockets, not a
   * socket count. */
  bits = ares_getsock(st.channel, socks, (int)ARES_GETSOCK_MAXNUM);
  for (i = 0; i < ARES_GETSOCK_MAXNUM; i++) {
    unsigned int ev = 0;
    if (ARES_GETSOCK_READABLE(bits, i) != 0u) {
      ev |= ARES_FD_EVENT_READ;
    }
    if (ARES_GETSOCK_WRITABLE(bits, i) != 0u) {
      ev |= ARES_FD_EVENT_WRITE;
    }
    if (ev != 0u && socks[i] != ARES_SOCKET_BAD) {
      events[nevents].fd     = socks[i];
      events[nevents].events = ev;
      nevents++;
    }
  }
  (void)ares_process_fds(st.channel, events, nevents, ARES_PROCESS_FLAG_NONE);
}

int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size)
{
  /* Default header: NOERROR, no records. */
  unsigned char hdr[8] = { 0x81, 0x80, 0, 0, 0, 0, 0, 0 };
  unsigned char opb    = 0;
  ares_buf_t   *in;
  size_t        len;
  unsigned int  op = 0;
  int           round_count;

  memset(&st, 0, sizeof(st));
  st.next_fd    = 1;
  g_outstanding = 0;
  if (ares_library_init(ARES_LIB_INIT_ALL) != ARES_SUCCESS) {
    return 0;
  }

  /* [op][flags 2][ancount 2][nscount 2][arcount 2][records...]: missing
   * header bytes are defaulted, the rest is the attacker's record data. */
  st.resp = ares_buf_create();
  in      = ares_buf_create_const(data, (size_t)size);
  if (ares_buf_fetch_bytes(in, &opb, 1) == ARES_SUCCESS) {
    op = opb;
  }
  len = ares_buf_len(in);
  if (len > 0) {
    if (len > sizeof(hdr)) {
      len = sizeof(hdr);
    }
    (void)ares_buf_fetch_bytes(in, hdr, len);
    (void)ares_buf_append(st.resp, hdr, sizeof(hdr));
    len = ares_buf_len(in);
    if (len > MAX_PAYLOAD_LEN) {
      len = MAX_PAYLOAD_LEN;
    }
    /* Fails, appending nothing, when there are no record bytes. */
    (void)ares_buf_fetch_bytes_into_buf(in, st.resp, len);
  }
  ares_buf_destroy(in);
  /* size < 2 leaves resp empty: a zero-length response datagram. */

  st.udp_out = ares_buf_create();
  st.tcp_out = ares_buf_create();
  st.tcp_in  = ares_buf_create();

  st.channel = create_channel();
  if (st.channel != NULL) {
    issue_query(op);

    /* Answer, process, repeat: covers truncation/TCP fallback (the TCP
     * answer carries the truncation flag cleared, so a truncated UDP
     * answer completes over TCP), CNAME chases (each round answers the
     * freshly sent query with the same fuzzed response), and
     * multi-packet flows. */
    for (round_count = 0; round_count < MAX_ROUNDS && g_outstanding > 0;
         round_count++) {
      process_channel();
    }

    if (op & OP_REPEAT) {
      issue_query(op); /* likely served from the query cache */
      process_channel();
    }

    ares_destroy(st.channel);
    st.channel = NULL;
  }

  ares_buf_destroy(st.udp_out);
  st.udp_out = NULL;
  ares_buf_destroy(st.tcp_out);
  st.tcp_out = NULL;
  ares_buf_destroy(st.tcp_in);
  st.tcp_in = NULL;
  ares_buf_destroy(st.resp);
  st.resp = NULL;
  ares_library_cleanup();
  return 0;
}
