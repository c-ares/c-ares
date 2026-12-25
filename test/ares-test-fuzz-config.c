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
 * Fuzzer for the c-ares configuration-file and files-lookup pipelines.
 *
 * Threat model: resolver configuration files are attacker-influenced in
 * real deployments (downloaded hosts lists, shared containers/images
 * shipping resolv.conf, multi-tenant systems) and c-ares config parsing
 * has a CVE history (2023).  The lookup name and service strings are the
 * classic untrusted input of server-side resolvers.  No existing fuzz
 * target feeds a resolv.conf, a hosts file, or files-only lookups.
 *
 * Shape: option-matrix + file-format harness.  The fuzz input carries a
 * full resolv.conf document, a full hosts-file document, a lookup node
 * name and a service string.  They are written to temporary files that
 * are wired in via ARES_OPT_RESOLVCONF / ARES_OPT_HOSTS_FILE, and a
 * channel with files-only lookups (deterministic, no network) then drives
 * ares_gethostbyname(), ares_getaddrinfo(), ares_gethostbyaddr() and
 * ares_getnameinfo() against that content.
 *
 * Input layout (length-prefixed sections):
 *   [resolvconf len 2][resolvconf bytes]
 *   [hosts len 2][hosts bytes]
 *   [node len 1][node bytes][service len 1][service bytes]
 *   [addr bytes 4][op byte]
 * op bits: 0-1 select the query family/mode, 2 requests gethostbyaddr on
 * the 4 address bytes, 3 requests getnameinfo; 4 passes the service
 * string to getaddrinfo, 5 clears ARES_NI_NUMERICHOST so the address is
 * looked up in the hosts file the harness just wrote, 6 sets
 * ARES_NI_DGRAM, and 7 prefers the IPv6 sockaddr.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The fuzzed config is written to files whose names embed the process
 * ID; pull in getpid()/_getpid(). */
#if defined(_WIN32)
#  include <process.h>
#else
#  include <unistd.h>
#endif

#include "ares.h"
/* Include ares internal buffer helpers for input parsing and string
 * building */
#include "include/ares_buf.h"
/* Include ares internal memory helpers for ares_free() */
#include "include/ares_mem.h"
/* ares.h only forward-declares struct hostent; on Windows winsock2.h
 * (pulled in by ares.h) completes it, POSIX needs netdb.h. */
#if !defined(CARES_HAVE_WINSOCK2_H)
#  include <netdb.h>
#endif

#define MAX_NODE_LEN    255
#define MAX_SERVICE_LEN 32

static int g_outstanding;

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
  /* The hostent is owned and freed by c-ares after the callback returns. */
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
  const struct ares_addrinfo_node  *node;
  const struct ares_addrinfo_cname *cname;

  (void)arg;
  (void)timeouts;
  g_outstanding--;
  if (status != ARES_SUCCESS || addrinfo == NULL) {
    return;
  }
  for (node = addrinfo->nodes; node != NULL; node = node->ai_next) {
    (void)node->ai_family;
  }
  for (cname = addrinfo->cnames; cname != NULL; cname = cname->next) {
    (void)cname->alias;
    (void)cname->name;
  }
  ares_freeaddrinfo(addrinfo);
}

static void nameinfo_callback(void *arg, int status, int timeouts, char *node,
                              char *service)
{
  (void)arg;
  (void)timeouts;
  g_outstanding--;
  /* Numeric lookups hand back library-internal buffers; do not free. */
  if (status == ARES_SUCCESS) {
    (void)(node != NULL && node[0]);
    (void)(service != NULL && service[0]);
  }
}

/* The resolv.conf/hosts contents are written to disk and handed to the
 * library through the config-file options, then removed again.  The
 * process ID in the name keeps parallel libFuzzer workers (-jobs/-fork)
 * from clobbering each other's files.  Returns an allocated path to be
 * released with ares_free(), or NULL on allocation failure. */
static char *cfg_make_path(const char *basename)
{
#if defined(_WIN32)
  size_t pid = (size_t)_getpid();
#else
  size_t pid = (size_t)getpid();
#endif
  ares_buf_t *buf = ares_buf_create();

  if (ares_buf_append_str(buf, basename) != ARES_SUCCESS ||
      ares_buf_append_byte(buf, '.') != ARES_SUCCESS ||
      ares_buf_append_num_dec(buf, pid, 0) != ARES_SUCCESS) {
    ares_buf_destroy(buf);
    return NULL;
  }
  return ares_buf_finish_str(buf, NULL);
}

/* Write data to a file, replacing any prior content.  Plain C90
 * constructs only.  Returns 0 on success. */
static int write_file(const char *path, const unsigned char *data, size_t len)
{
  FILE *fp = fopen(path, "wb");

  if (fp == NULL) {
    return -1;
  }
  if (len > 0 && fwrite(data, 1, len, fp) != len) {
    fclose(fp);
    remove(path);
    return -1;
  }
  fclose(fp);
  return 0;
}

/* Not every supported platform exposes htons() through ares.h's
 * transitive includes, so swap bytes locally for the sockaddr ports. */
static unsigned short cfg_htons(unsigned short v)
{
  return (unsigned short)(((v & 0xFFu) << 8) | ((v >> 8) & 0xFFu));
}

int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size);

int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size)
{
  struct ares_options  opts;
  ares_channel_t      *channel         = NULL;
  int                  optmask         = 0;
  static char          lookups[]       = "f";
  char                *resolvconf_path = NULL;
  char                *hosts_path      = NULL;
  ares_buf_t          *in              = NULL;
  const unsigned char *resolvdata      = NULL;
  const unsigned char *hostsdata       = NULL;
  unsigned short       resolvlen;
  unsigned short       hostslen;
  unsigned char        nodelen;
  unsigned char        servicelen;
  unsigned char        addrbytes[4];
  unsigned char        op8;
  size_t               taglen;
  char                 node[MAX_NODE_LEN + 1];
  char                 service[MAX_SERVICE_LEN + 1];
  unsigned int         addr = 0;
  unsigned int         op   = 0;
  int                  round;

  if (ares_library_init(ARES_LIB_INIT_ALL) != ARES_SUCCESS) {
    return 0;
  }
  g_outstanding = 0;

  resolvconf_path = cfg_make_path("cares-fuzz-resolv.conf");
  hosts_path      = cfg_make_path("cares-fuzz-hosts");
  if (resolvconf_path == NULL || hosts_path == NULL) {
    goto done;
  }

  /* Parse the length-prefixed sections. */
  if (size < 2) {
    goto done;
  }
  in = ares_buf_create_const(data, (size_t)size);
  if (in == NULL) {
    goto done;
  }
  if (ares_buf_fetch_be16(in, &resolvlen) != ARES_SUCCESS) {
    goto done;
  }
  /* Section bytes may be zero-length (an empty resolv.conf or hosts
   * section is a common input), so grab each with tag/consume/tag_fetch
   * rather than ares_buf_fetch_bytes(), which rejects zero-length
   * reads. */
  ares_buf_tag(in);
  if (ares_buf_consume(in, resolvlen) != ARES_SUCCESS) {
    goto done;
  }
  resolvdata = ares_buf_tag_fetch(in, &taglen);
  if (ares_buf_fetch_be16(in, &hostslen) != ARES_SUCCESS) {
    goto done;
  }
  ares_buf_tag(in);
  if (ares_buf_consume(in, hostslen) != ARES_SUCCESS) {
    goto done;
  }
  hostsdata = ares_buf_tag_fetch(in, &taglen);
  /* Node name: [len 1][bytes]; the 1-byte length always fits node[]. */
  if (ares_buf_fetch_bytes(in, &nodelen, 1) != ARES_SUCCESS) {
    goto done;
  }
  ares_buf_tag(in);
  if (ares_buf_consume(in, nodelen) != ARES_SUCCESS) {
    goto done;
  }
  taglen = sizeof(node) - 1;
  if (ares_buf_tag_fetch_bytes(in, (unsigned char *)node, &taglen) !=
      ARES_SUCCESS) {
    goto done;
  }
  node[taglen] = 0;
  /* Service string: [len 1][bytes]. */
  if (ares_buf_fetch_bytes(in, &servicelen, 1) != ARES_SUCCESS ||
      servicelen > MAX_SERVICE_LEN) {
    goto done;
  }
  ares_buf_tag(in);
  if (ares_buf_consume(in, servicelen) != ARES_SUCCESS) {
    goto done;
  }
  taglen = sizeof(service) - 1;
  if (ares_buf_tag_fetch_bytes(in, (unsigned char *)service, &taglen) !=
      ARES_SUCCESS) {
    goto done;
  }
  service[taglen] = 0;
  /* Trailing 4 address bytes and the op byte. */
  if (ares_buf_fetch_bytes(in, addrbytes, sizeof(addrbytes)) != ARES_SUCCESS ||
      ares_buf_fetch_bytes(in, &op8, 1) != ARES_SUCCESS) {
    goto done;
  }
  memcpy(&addr, addrbytes, sizeof(addr));
  op = op8;

  if (write_file(resolvconf_path, resolvdata, resolvlen) != 0 ||
      write_file(hosts_path, hostsdata, hostslen) != 0) {
    goto done;
  }

  memset(&opts, 0, sizeof(opts));
  opts.timeout          = 500; /* milliseconds via ARES_OPT_TIMEOUTMS */
  optmask              |= ARES_OPT_TIMEOUTMS;
  opts.tries            = 1;
  optmask              |= ARES_OPT_TRIES;
  opts.lookups          = lookups; /* files only: deterministic, offline */
  optmask              |= ARES_OPT_LOOKUPS;
  opts.ednspsz          = 1232;
  optmask              |= ARES_OPT_EDNSPSZ;
  opts.resolvconf_path  = resolvconf_path;
  optmask              |= ARES_OPT_RESOLVCONF;
  opts.hosts_path       = hosts_path;
  optmask              |= ARES_OPT_HOSTS_FILE;

  if (ares_init_options(&channel, &opts, optmask) != ARES_SUCCESS) {
    goto done;
  }

  /* Drive the files-based lookup pipelines. */
  switch (op & 0x03u) {
    case 0:
      g_outstanding++;
      ares_gethostbyname(channel, node, AF_INET, host_callback, NULL);
      break;
    case 1:
      g_outstanding++;
      ares_gethostbyname(channel, node, AF_INET6, host_callback, NULL);
      break;
    default:
      {
        struct ares_addrinfo_hints hints;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family   = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        g_outstanding++;
        ares_getaddrinfo(channel, node, (op & 0x10u) ? service : NULL, &hints,
                         addrinfo_callback, NULL);
        break;
      }
  }

  if (op & 0x04u) {
    struct in_addr addr4;
    memcpy(&addr4, &addr, sizeof(addr4));
    g_outstanding++;
    ares_gethostbyaddr(channel, &addr4, sizeof(addr4), AF_INET, host_callback,
                       NULL);
  }

  if (op & 0x08u) {
    struct sockaddr_in  sa4;
    struct sockaddr_in6 sa6;
    struct sockaddr    *sa;
    socklen_t           salen;
    /* Numeric by default; the op bit flips to a hosts-file reverse
     * lookup so the file this harness just written is exercised. */
    int                 niflags = ARES_NI_LOOKUPHOST | ARES_NI_LOOKUPSERVICE;
    if (!(op & 0x20u)) {
      niflags |= ARES_NI_NUMERICHOST;
    }
    if (op & 0x40u) {
      niflags |= ARES_NI_DGRAM;
    }
    memset(&sa4, 0, sizeof(sa4));
    sa4.sin_family = AF_INET;
    sa4.sin_addr   = *((struct in_addr *)&addr);
    sa4.sin_port   = cfg_htons((unsigned short)((addr >> 16) | 1));
    memset(&sa6, 0, sizeof(sa6));
    sa6.sin6_family           = AF_INET6;
    sa6.sin6_port             = cfg_htons((unsigned short)((addr >> 16) | 1));
    sa6.sin6_addr.s6_addr[15] = 1;
    if (op & 0x80u) {
      sa    = (struct sockaddr *)&sa6;
      salen = sizeof(sa6);
    } else {
      sa    = (struct sockaddr *)&sa4;
      salen = sizeof(sa4);
    }
    g_outstanding++;
    ares_getnameinfo(channel, sa, salen, niflags, nameinfo_callback, NULL);
  }

  /* Files-based lookups complete inline; pump the channel bounded in case
   * a lookup deferred its completion. */
  for (round = 0; round < 8 && g_outstanding > 0; round++) {
    ares_process_fd(channel, ARES_SOCKET_BAD, ARES_SOCKET_BAD);
  }

  ares_destroy(channel);
  channel = NULL;

done:
  if (channel != NULL) {
    ares_destroy(channel);
  }
  ares_buf_destroy(in);
  if (resolvconf_path != NULL) {
    remove(resolvconf_path);
    ares_free(resolvconf_path);
  }
  if (hosts_path != NULL) {
    remove(hosts_path);
    ares_free(hosts_path);
  }
  ares_library_cleanup();
  return 0;
}
