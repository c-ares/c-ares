/* MIT License
 *
 * Copyright (c) 1998 Massachusetts Institute of Technology
 * Copyright (c) 2008 Daniel Stenberg
 * Copyright (c) 2023 Brad House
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
#include "ares_private.h"

#include <limits.h>

#ifdef HAVE_ARPA_INET_H
#  include <arpa/inet.h>
#endif
#ifdef HAVE_SYS_TYPES_H
#  include <sys/types.h>
#endif
#ifdef HAVE_SYS_SOCKET_H
#  include <sys/socket.h>
#endif
#ifdef HAVE_NET_IF_H
#  include <net/if.h>
#endif
#ifdef HAVE_STDINT_H
#  include <stdint.h>
#endif

#if defined(USE_WINSOCK)
#  if defined(HAVE_IPHLPAPI_H)
#    include <iphlpapi.h>
#  endif
#  if defined(HAVE_NETIOAPI_H)
#    include <netioapi.h>
#  endif
#endif

#include "ares_data.h"
#include "ares_inet_net_pton.h"

ares_bool_t ares_addr_equal(const struct ares_addr *addr1,
                            const struct ares_addr *addr2)
{
  const unsigned char *bytes1;
  const unsigned char *bytes2;
  size_t               len;

  if (addr1 == NULL && addr2 == NULL) {
    return ARES_TRUE; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  if (addr1 == NULL || addr2 == NULL) {
    return ARES_FALSE; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  if (addr1->family != addr2->family) {
    return ARES_FALSE;
  }

  /* Both addresses are unknown, e.g. a cookie's source IP when there's no
   * getsockname socket callback to fetch it.  They haven't changed relative to
   * each other, so treat them as equal to keep cookies usable */
  if (addr1->family == AF_UNSPEC) {
    return ARES_TRUE;
  }

  /* Same family, so the same length */
  bytes1 = ares_addr_bytes(addr1, &len);
  bytes2 = ares_addr_bytes(addr2, &len);
  if (bytes1 == NULL || bytes2 == NULL) {
    return ARES_FALSE; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  return memcmp(bytes1, bytes2, len) == 0 ? ARES_TRUE : ARES_FALSE;
}

/* Fetch an IPv4 address as a host byte order value. */
static unsigned int ares_addr4_word(const struct in_addr *addr)
{
  return (unsigned int)ntohl(addr->s_addr);
}

/* Fetch 32 bits of an IPv6 address as a host byte order value.  idx is 0 for
 * the most significant 32 bits through 3 for the least significant. */
static unsigned int ares_addr6_word(const struct ares_in6_addr *addr,
                                    size_t                      idx)
{
  switch (idx) {
    case 0:
      return ARES_UNSAFE_BUFFERS(((unsigned int)addr->_S6_un._S6_u8[0] << 24) |
                                 ((unsigned int)addr->_S6_un._S6_u8[1] << 16) |
                                 ((unsigned int)addr->_S6_un._S6_u8[2] << 8) |
                                 (unsigned int)addr->_S6_un._S6_u8[3]);
    case 1:
      return ARES_UNSAFE_BUFFERS(((unsigned int)addr->_S6_un._S6_u8[4] << 24) |
                                 ((unsigned int)addr->_S6_un._S6_u8[5] << 16) |
                                 ((unsigned int)addr->_S6_un._S6_u8[6] << 8) |
                                 (unsigned int)addr->_S6_un._S6_u8[7]);
    case 2:
      return ARES_UNSAFE_BUFFERS(((unsigned int)addr->_S6_un._S6_u8[8] << 24) |
                                 ((unsigned int)addr->_S6_un._S6_u8[9] << 16) |
                                 ((unsigned int)addr->_S6_un._S6_u8[10] << 8) |
                                 (unsigned int)addr->_S6_un._S6_u8[11]);
    default:
      break;
  }
  return ARES_UNSAFE_BUFFERS(((unsigned int)addr->_S6_un._S6_u8[12] << 24) |
                             ((unsigned int)addr->_S6_un._S6_u8[13] << 16) |
                             ((unsigned int)addr->_S6_un._S6_u8[14] << 8) |
                             (unsigned int)addr->_S6_un._S6_u8[15]);
}

/* Number of leading bits two 32 bit values have in common, 0 to 32. */
static size_t ares_word_common_prefix_len(unsigned int a, unsigned int b)
{
  unsigned int x = a ^ b;
  size_t       i;

  if (x == 0) {
    return 32;
  }

  for (i = 0; !(x & 0x80000000U); i++) {
    x <<= 1;
  }
  return i;
}

const unsigned char *ares_addr_bytes(const struct ares_addr *addr, size_t *len)
{
  *len = 0;

  if (addr == NULL) {
    return NULL;
  }

  /* This structure is weird, and due to padding SonarCloud complains if you
   * don't punch all the way down.  At some point we should rework this
   * structure */
  switch (addr->family) {
    case AF_INET:
      *len = sizeof(addr->addr.addr4);
      return (const unsigned char *)&addr->addr.addr4;
    case AF_INET6:
      *len = sizeof(addr->addr.addr6._S6_un._S6_u8);
      return addr->addr.addr6._S6_un._S6_u8;
    default:
      break;
  }

  return NULL;
}

size_t ares_addr_common_prefix_len(const struct ares_addr *a,
                                   const struct ares_addr *b)
{
  size_t i;

  if (a == NULL || b == NULL || a->family != b->family) {
    return 0;
  }

  if (a->family == AF_INET) {
    return ares_word_common_prefix_len(ares_addr4_word(&a->addr.addr4),
                                       ares_addr4_word(&b->addr.addr4));
  }

  if (a->family != AF_INET6) {
    return 0;
  }

  for (i = 0; i < 4; i++) {
    size_t len = ares_word_common_prefix_len(
      ares_addr6_word(&a->addr.addr6, i), ares_addr6_word(&b->addr.addr6, i));
    if (len != 32) {
      return i * 32 + len;
    }
  }
  return 128;
}

ares_bool_t ares_subnet_match(const struct ares_addr *addr,
                              const struct ares_addr *subnet,
                              unsigned char           netmask)
{
  if (addr == NULL || subnet == NULL) {
    return ARES_FALSE; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  if (addr->family != subnet->family) {
    return ARES_FALSE;
  }

  if (addr->family == AF_INET) {
    if (netmask > 32) {
      return ARES_FALSE; /* LCOV_EXCL_LINE: DefensiveCoding */
    }
  } else if (addr->family == AF_INET6) {
    if (netmask > 128) {
      return ARES_FALSE; /* LCOV_EXCL_LINE: DefensiveCoding */
    }
  } else {
    return ARES_FALSE; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  return ares_addr_common_prefix_len(addr, subnet) >= netmask ? ARES_TRUE
                                                              : ARES_FALSE;
}

ares_bool_t ares_addr_is_linklocal(const struct ares_addr *addr)
{
  struct ares_addr    subnet;
  const unsigned char subnetaddr[16] = { 0xfe, 0x80, 0x00, 0x00, 0x00, 0x00,
                                         0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                         0x00, 0x00, 0x00, 0x00 };

  /* fe80::/10 */
  subnet.family = AF_INET6;
  memcpy(&subnet.addr.addr6, subnetaddr, 16);

  return ares_subnet_match(addr, &subnet, 10);
}

static ares_bool_t ares_server_blacklisted(const struct ares_addr *addr)
{
  /* A list of blacklisted IPv6 subnets. */
  const struct {
    const unsigned char netbase[16];
    unsigned char       netmask;
  } blacklist_v6[] = {
    /* fec0::/10 was deprecated by [RFC3879] in September 2004. Formerly a
     * Site-Local scoped address prefix.  These are never valid DNS servers,
     * but are known to be returned at least sometimes on Windows and Android.
     */
    { { 0xfe, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00 },
     10 }
  };

  size_t i;

  if (addr->family != AF_INET6) {
    return ARES_FALSE;
  }

  /* See if ipaddr matches any of the entries in the blacklist. */
  for (i = 0; i < sizeof(blacklist_v6) / sizeof(*blacklist_v6); i++) {
    struct ares_addr subnet;
    subnet.family = AF_INET6;
    memcpy(&subnet.addr.addr6, ARES_UNSAFE_BUFFERS(blacklist_v6[i].netbase),
           16);
    if (ares_subnet_match(addr, &subnet,
                          ARES_UNSAFE_BUFFERS(blacklist_v6[i].netmask))) {
      return ARES_TRUE;
    }
  }
  return ARES_FALSE;
}

/* Every query parameter of a dns+tls:// URI must be a known one with a value:
 * a misspelled or valueless verify= would otherwise silently leave the default
 * verification mode in place */
static ares_status_t ares_sconfig_tls_query_keys_known(const ares_uri_t *uri)
{
  size_t known = 0;

  if (ares_strlen(ares_uri_get_query_key(uri, "hostname")) != 0) {
    known++;
  }
  if (ares_strlen(ares_uri_get_query_key(uri, "verify")) != 0) {
    known++;
  }
  /* Documented as accepted and ignored until domain-specific servers exist */
  if (ares_strlen(ares_uri_get_query_key(uri, "domain")) != 0) {
    known++;
  }
  if (ares_strlen(ares_uri_get_query_key(uri, "trust-ad")) != 0) {
    known++;
  }

  return ares_uri_num_query_keys(uri) == known ? ARES_SUCCESS : ARES_EBADSTR;
}

/* Characters accepted in the interface name of a link-local server */
static const unsigned char ares_iface_charset[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                                  "abcdefghijklmnopqrstuvwxyz"
                                                  "0123456789.-_~\\:{}";

/* Whether the name only has characters parse_nameserver() accepts, so that it
 * can be written back in that format */
static ares_bool_t ares_iface_isvalid(const char *iface)
{
  size_t      len = ares_strlen(iface);
  ares_buf_t *buf = ares_buf_create_const((const unsigned char *)iface, len);
  ares_bool_t valid;

  if (buf == NULL) {
    return ARES_FALSE; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  valid = ares_buf_consume_charset(buf, ares_iface_charset,
                                   sizeof(ares_iface_charset) - 1) == len
            ? ARES_TRUE
            : ARES_FALSE;
  ares_buf_destroy(buf);
  return valid;
}

static ares_status_t parse_nameserver_uri(ares_buf_t     *buf,
                                          ares_sconfig_t *sconfig)
{
  ares_uri_t   *uri    = NULL;
  ares_status_t status = ARES_SUCCESS;
  const char   *port;
  const char   *trust_ad;
  char         *ll_scope;
  char          hoststr[256];
  size_t        addrlen;

  memset(sconfig, 0, sizeof(*sconfig));

  status = ares_uri_parse_buf(&uri, buf);
  if (status != ARES_SUCCESS) {
    return status;
  }

  /* A fragment has no meaning for a server and everything after the '#' is
   * dropped, so a TLS server name written as "#one.one.one.one", the way
   * systemd-resolved and Unbound spell it, or a query written as
   * "#?verify=strict" would get past ares_sconfig_tls_query_keys_known() and
   * silently leave the default verification mode in place */
  if (ares_uri_get_fragment(uri) != NULL) {
    status = ARES_EBADSTR;
    goto done;
  }

  if (ares_streq("dns+tls", ares_uri_get_scheme(uri))) {
#ifdef CARES_USE_CRYPTO
    sconfig->tls.use_tls = ARES_TRUE;
#else
    /* Fail configuration up front rather than every connection attempt */
    status = ARES_ENOTIMP;
    goto done;
#endif
  } else if (!ares_streq("dns", ares_uri_get_scheme(uri))) {
    status = ARES_EBADSTR;
    goto done;
  }

  ares_strcpy(hoststr, ares_uri_get_host(uri), sizeof(hoststr));
  ll_scope = ares_strchr_mut(hoststr, '%');
  if (ll_scope != NULL) {
    *ll_scope = 0;
    ARES_UNSAFE_BUFFERS(ll_scope++);
    /* Refuse a name that does not fit, as parse_nameserver() does.  A shortened
     * copy could name some other interface. */
    if (ares_strlen(ll_scope) >= sizeof(sconfig->ll_iface) ||
        !ares_iface_isvalid(ll_scope)) {
      status = ARES_EBADSTR;
      goto done;
    }
    ares_strcpy(sconfig->ll_iface, ll_scope, sizeof(sconfig->ll_iface));
  }

  /* Convert ip address from string to network byte order */
  sconfig->addr.family = AF_UNSPEC;
  if (ares_dns_pton(hoststr, &sconfig->addr, &addrlen) == NULL) {
    status = ARES_EBADSTR;
    goto done;
  }

  sconfig->udp_port = ares_uri_get_port(uri);
  sconfig->tcp_port = sconfig->udp_port;
  port              = ares_uri_get_query_key(uri, "tcpport");
  if (ares_strlen(port) != 0) {
    /* Meaningless for DoT, which only uses TCP on the authority port */
    if (sconfig->tls.use_tls) {
      status = ARES_EBADSTR;
      goto done;
    }
    if (!ares_parse_port(port, &sconfig->tcp_port, ARES_TRUE)) {
      status = ARES_EBADSTR;
      goto done;
    }
  }

  trust_ad = ares_uri_get_query_key(uri, "trust-ad");
  if (trust_ad != NULL) {
    /* Refuse anything else instead of silently clearing the AD bit */
    if (!ares_streq(trust_ad, "1")) {
      status = ARES_EBADSTR;
      goto done;
    }
    sconfig->trust_ad = ARES_TRUE;
  }

  if (sconfig->tls.use_tls) {
    const char *hostname = ares_uri_get_query_key(uri, "hostname");
    const char *verify   = ares_uri_get_query_key(uri, "verify");

    status = ares_sconfig_tls_query_keys_known(uri);
    if (status != ARES_SUCCESS) {
      goto done;
    }

    if (hostname != NULL) {
      struct ares_addr ip;
      size_t           len        = ares_strlen(hostname);
      size_t           num_labels = 0;

      ip.family = AF_UNSPEC;
      if (len == 0 || len >= sizeof(sconfig->tls.hostname)) {
        status = ARES_EBADSTR;
        goto done;
      }
      ares_strcpy(sconfig->tls.hostname, hostname,
                  sizeof(sconfig->tls.hostname));

      /* Use a fully-qualified name without its trailing dot, as SNI (RFC 6066
       * section 3) and certificate dNSName entries carry none.  Only one dot
       * is stripped; another is an empty label, rejected below. */
      ares_str_casestrip_suffix(sconfig->tls.hostname, ".");

      /* The authentication domain name (RFC 7858, RFC 8310 section 8) must be
       * an LDH hostname (RFC 1123 section 2.1, RFC 952) of at least two
       * labels, as OpenSSL 4's SSL_set1_dnsname() requires, so every backend
       * behaves the same.  The case is kept: verification ignores it. */
      status =
        ares_dns_name_validate_ldh_hostname(sconfig->tls.hostname, &num_labels);
      if (status == ARES_ENOMEM) {
        goto done; /* LCOV_EXCL_LINE: OutOfMemory */
      }
      if (status != ARES_SUCCESS || num_labels < 2) {
        status = ARES_EBADSTR;
        goto done;
      }

      /* Not an IP literal: RFC 6066 section 3 forbids one as SNI, and
       * hostname= only matches dNSName SANs (omit hostname= to authenticate
       * the server by its IP address instead) */
      if (ares_dns_pton(sconfig->tls.hostname, &ip, &addrlen) != NULL) {
        status = ARES_EBADSTR;
        goto done;
      }
    }

    if (verify != NULL) {
      if (ares_strcaseeq(verify, "strict")) {
        sconfig->tls.verify = ARES_TLS_VERIFY_STRICT;
      } else if (ares_strcaseeq(verify, "opportunistic")) {
        sconfig->tls.verify = ARES_TLS_VERIFY_OPPORTUNISTIC;
      } else if (ares_strcaseeq(verify, "default")) {
        sconfig->tls.verify = ARES_TLS_VERIFY_DEFAULT;
      } else {
        status = ARES_EBADSTR;
        goto done;
      }
    }

    /* verify=opportunistic with a hostname is contradictory: the name would
     * never be checked */
    if (sconfig->tls.verify == ARES_TLS_VERIFY_OPPORTUNISTIC &&
        ares_tls_auth_name(&sconfig->tls) != NULL) {
      status = ARES_EBADSTR;
      goto done;
    }

    /* verify=strict without a hostname authenticates the server by its IP
     * address against certificate SAN iPAddress entries (RFC 9525 sections 6.4
     * and 7.4) */
  } else if (ares_uri_get_query_key(uri, "hostname") != NULL ||
             ares_uri_get_query_key(uri, "verify") != NULL ||
             ares_uri_get_query_key(uri, "domain") != NULL) {
    /* Ignoring these could send queries in plaintext or use a domain-specific
     * server for unrelated queries. */
    status = ARES_EBADSTR;
    goto done;
  }

done:
  ares_uri_destroy(uri);
  return status;
}

/* Parse address and port in these formats, either ipv4 or ipv6 addresses
 * are allowed:
 *   ipaddr
 *   ipv4addr:port
 *   [ipaddr]
 *   [ipaddr]:port
 *
 * Modifiers: %iface
 *
 * TODO: #domain modifier
 *
 * If a port is not specified, will set port to 0.
 *
 * Will fail if an IPv6 nameserver as detected by
 * ares_ipv6_server_blacklisted()
 *
 * Returns an error code on failure, else ARES_SUCCESS
 */

static ares_status_t parse_nameserver(ares_buf_t *buf, ares_sconfig_t *sconfig)
{
  ares_status_t status;
  char          ipaddr[INET6_ADDRSTRLEN] = "";
  size_t        addrlen;

  memset(sconfig, 0, sizeof(*sconfig));

  /* Consume any leading whitespace */
  ares_buf_consume_whitespace(buf, ARES_TRUE);

  /* pop off IP address.  If it is in [ ] then it can be ipv4 or ipv6.  If
   * not, ipv4 only */
  if (ares_buf_begins_with(buf, (const unsigned char *)"[", 1)) {
    /* Consume [ */
    ares_buf_consume(buf, 1);

    ares_buf_tag(buf);

    /* Consume until ] */
    if (ares_buf_consume_until_charset(buf, (const unsigned char *)"]", 1,
                                       ARES_TRUE) == SIZE_MAX) {
      return ARES_EBADSTR;
    }

    status = ares_buf_tag_fetch_string(buf, ipaddr, sizeof(ipaddr),
                                       ARES_BUF_CHARSET_ASCII);
    if (status != ARES_SUCCESS) {
      return status;
    }

    /* Skip over ] */
    ares_buf_consume(buf, 1);
  } else {
    size_t offset;

    /* Not in [ ], see if '.' is in first 4 characters, if it is, then its ipv4,
     * otherwise treat as ipv6 */
    ares_buf_tag(buf);

    offset = ares_buf_consume_until_charset(buf, (const unsigned char *)".", 1,
                                            ARES_TRUE);
    ares_buf_tag_rollback(buf);
    ares_buf_tag(buf);

    if (offset > 0 && offset < 4) {
      /* IPv4 */
      if (ares_buf_consume_charset(buf, (const unsigned char *)"0123456789.",
                                   11) == 0) {
        return ARES_EBADSTR;
      }
    } else {
      /* IPv6 */
      const unsigned char ipv6_charset[] = "ABCDEFabcdef0123456789.:";
      if (ares_buf_consume_charset(buf, ipv6_charset,
                                   sizeof(ipv6_charset) - 1) == 0) {
        return ARES_EBADSTR;
      }
    }

    status = ares_buf_tag_fetch_string(buf, ipaddr, sizeof(ipaddr),
                                       ARES_BUF_CHARSET_ASCII);
    if (status != ARES_SUCCESS) {
      return status;
    }
  }

  /* Convert ip address from string to network byte order */
  sconfig->addr.family = AF_UNSPEC;
  if (ares_dns_pton(ipaddr, &sconfig->addr, &addrlen) == NULL) {
    return ARES_EBADSTR;
  }

  /* Pull off port */
  if (ares_buf_begins_with(buf, (const unsigned char *)":", 1)) {
    char portstr[6];

    /* Consume : */
    ares_buf_consume(buf, 1);

    ares_buf_tag(buf);

    /* Read numbers */
    if (ares_buf_consume_charset(buf, (const unsigned char *)"0123456789",
                                 10) == 0) {
      return ARES_EBADSTR;
    }

    status = ares_buf_tag_fetch_string(buf, portstr, sizeof(portstr),
                                       ARES_BUF_CHARSET_ASCII);
    if (status != ARES_SUCCESS) {
      return status;
    }

    if (!ares_parse_port(portstr, &sconfig->udp_port, ARES_TRUE)) {
      return ARES_EBADSTR;
    }
    sconfig->tcp_port = sconfig->udp_port;
  }

  /* Pull off interface modifier */
  if (ares_buf_begins_with(buf, (const unsigned char *)"%", 1)) {
    /* Consume % */
    ares_buf_consume(buf, 1);

    ares_buf_tag(buf);

    if (ares_buf_consume_charset(buf, ares_iface_charset,
                                 sizeof(ares_iface_charset) - 1) == 0) {
      return ARES_EBADSTR;
    }

    status = ares_buf_tag_fetch_string(buf, sconfig->ll_iface,
                                       sizeof(sconfig->ll_iface),
                                       ARES_BUF_CHARSET_ASCII);
    if (status != ARES_SUCCESS) {
      return status;
    }
  }

  /* Consume any trailing whitespace so we can bail out if there is something
   * after we didn't read */
  ares_buf_consume_whitespace(buf, ARES_TRUE);

  if (ares_buf_len(buf) != 0) {
    return ARES_EBADSTR;
  }

  return ARES_SUCCESS;
}

static ares_status_t ares_sconfig_linklocal(const ares_channel_t *channel,
                                            ares_sconfig_t       *s,
                                            const char           *ll_iface)
{
  unsigned int ll_scope = 0;


  if (ares_str_isnum(ll_iface)) {
    char ifname[IF_NAMESIZE] = "";

    /* The interface identifier is all digits but may not fit in an
     * unsigned int; parse with the range-checked helper rather than atoi(),
     * whose behavior on overflow is undefined. */
    if (!ares_str_parse_uint(ll_iface, UINT_MAX, &ll_scope)) {
      return ARES_ENOTFOUND;
    }
    if (channel->sock_funcs.aif_indextoname == NULL ||
        channel->sock_funcs.aif_indextoname(ll_scope, ifname, sizeof(ifname),
                                            channel->sock_func_cb_data) ==
          NULL) {
      DEBUGF(fprintf(stderr, "Interface %s for ipv6 Link Local not found\n",
                     ll_iface));
      return ARES_ENOTFOUND;
    }
    ares_strcpy(s->ll_iface, ifname, sizeof(s->ll_iface));
    s->ll_scope = ll_scope;
    return ARES_SUCCESS;
  }

  if (channel->sock_funcs.aif_nametoindex != NULL) {
    ll_scope =
      channel->sock_funcs.aif_nametoindex(ll_iface, channel->sock_func_cb_data);
  }
  if (ll_scope == 0) {
    DEBUGF(fprintf(stderr, "Interface %s for ipv6 Link Local not found\n",
                   ll_iface));
    return ARES_ENOTFOUND;
  }
  ares_strcpy(s->ll_iface, ll_iface, sizeof(s->ll_iface));
  s->ll_scope = ll_scope;
  return ARES_SUCCESS;
}

ares_status_t ares_sconfig_append(const ares_channel_t *channel,
                                  ares_llist_t        **sconfig,
                                  const ares_sconfig_t *sconfig_entry)
{
  ares_sconfig_t *s;
  ares_status_t   status;

  if (sconfig == NULL || sconfig_entry == NULL) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  /* Silently skip blacklisted IPv6 servers. */
  if (ares_server_blacklisted(&sconfig_entry->addr)) {
    return ARES_SUCCESS;
  }

  s = ares_malloc_zero(sizeof(*s));
  if (s == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  if (*sconfig == NULL) {
    *sconfig = ares_llist_create(ares_free);
    if (*sconfig == NULL) {
      status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
      goto fail;            /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  memcpy(s, sconfig_entry, sizeof(*s));
  s->ll_scope = 0;

  /* Handle link-local enumeration.  An interface specified on a non-link-local
   * address is ignored; a link-local address requires one to validate. */
  memset(s->ll_iface, 0, sizeof(s->ll_iface));
  if (ares_addr_is_linklocal(&s->addr)) {
    if (ares_strlen(sconfig_entry->ll_iface) == 0) {
      /* Silently ignore this entry, we require an interface */
      status = ARES_SUCCESS;
      goto fail;
    }
    status = ares_sconfig_linklocal(channel, s, sconfig_entry->ll_iface);
    /* Silently ignore this entry, we can't validate the interface */
    if (status != ARES_SUCCESS) {
      status = ARES_SUCCESS;
      goto fail;
    }
  }

  if (ares_llist_insert_last(*sconfig, s) == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto fail;            /* LCOV_EXCL_LINE: OutOfMemory */
  }

  return ARES_SUCCESS;

fail:
  ares_free(s);

  return status;
}

/* Add the IPv4 or IPv6 nameservers in str (separated by commas or spaces) to
 * the servers list, updating servers and nservers as required.
 *
 * If a nameserver is encapsulated in [ ] it may optionally include a port
 * suffix, e.g.:
 *    [127.0.0.1]:59591
 *
 * The extended format is required to support OpenBSD's resolv.conf format:
 *   https://man.openbsd.org/OpenBSD-5.1/resolv.conf.5
 * As well as MacOS libresolv that may include a non-default port number.
 *
 * This will silently ignore blacklisted IPv6 nameservers as detected by
 * ares_ipv6_server_blacklisted().
 *
 * Returns an error code on failure, else ARES_SUCCESS.
 */
ares_status_t ares_sconfig_append_fromstr(const ares_channel_t *channel,
                                          ares_llist_t        **sconfig,
                                          const char           *str,
                                          ares_bool_t           ignore_invalid)
{
  ares_status_t status = ARES_SUCCESS;
  ares_buf_t   *buf    = NULL;
  ares_array_t *list   = NULL;
  size_t        num;
  size_t        i;

  /* An empty string holds no nameservers.  ares_buf_create_const() rejects
   * zero-length data, which must not be reported as an allocation failure. */
  if (ares_strlen(str) == 0) {
    return ARES_SUCCESS;
  }

  /* On Windows, there may be more than one nameserver specified in the same
   * registry key, so we parse input as a space or comma separated list.
   */
  buf = ares_buf_create_const((const unsigned char *)str, ares_strlen(str));
  if (buf == NULL) {
    status = ARES_ENOMEM;
    goto done;
  }

  status = ares_buf_split(buf, (const unsigned char *)" ,", 2,
                          ARES_BUF_SPLIT_NONE, 0, &list);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  num = ares_array_len(list);
  for (i = 0; i < num; i++) {
    ares_buf_t   **bufptr = ares_array_at(list, i);
    ares_buf_t    *entry  = *bufptr;
    ares_sconfig_t s;

    status = parse_nameserver_uri(entry, &s);
    /* Allocation failure is not a parse error. ENOTIMP is a URI scheme this
     * build can't honor; neither should fall back to the plain parser. */
    if (status != ARES_SUCCESS && status != ARES_ENOMEM &&
        status != ARES_ENOTIMP) {
      status = parse_nameserver(entry, &s);
    }

    if (status != ARES_SUCCESS) {
      if (ignore_invalid && status != ARES_ENOMEM) {
        continue;
      } else {
        goto done;
      }
    }

    status = ares_sconfig_append(channel, sconfig, &s);
    if (status != ARES_SUCCESS) {
      goto done; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  status = ARES_SUCCESS;

done:
  ares_array_destroy(list);
  ares_buf_destroy(buf);
  return status;
}

static unsigned short ares_sconfig_get_port(const ares_channel_t *channel,
                                            const ares_sconfig_t *s,
                                            ares_bool_t           is_tcp)
{
  unsigned short port = is_tcp ? s->tcp_port : s->udp_port;

  /* A DoT server never inherits the channel's plaintext ports
   * (ARES_OPT_TCP_PORT/ARES_OPT_UDP_PORT) */
  if (port == 0 && !s->tls.use_tls) {
    port = is_tcp ? channel->tcp_port : channel->udp_port;
  }

  if (port == 0) {
    /* DNS-over-TLS standard port is 853 (RFC 7858) */
    port = s->tls.use_tls ? 853 : 53;
  }

  return port;
}

static ares_slist_node_t *ares_server_find(const ares_channel_t *channel,
                                           const ares_sconfig_t *s)
{
  ares_slist_node_t *node;

  for (node = ares_slist_node_first(channel->servers); node != NULL;
       node = ares_slist_node_next(node)) {
    const ares_server_t *server = ares_slist_node_val(node);

    if (!ares_addr_equal(&server->addr, &s->addr)) {
      continue;
    }

    if (server->tcp_port != ares_sconfig_get_port(channel, s, ARES_TRUE)) {
      continue;
    }

    if (server->udp_port != ares_sconfig_get_port(channel, s, ARES_FALSE)) {
      continue;
    }

    if (!ares_streq(server->ll_iface, s->ll_iface)) {
      continue;
    }

    if (!ares_tls_config_match(&server->tls, &s->tls)) {
      continue;
    }

    return node;
  }
  return NULL;
}

static ares_bool_t ares_server_isdup(const ares_channel_t *channel,
                                     ares_llist_node_t    *s)
{
  /* Scan backwards to see if this is a duplicate */
  ares_llist_node_t    *prev;
  const ares_sconfig_t *server = ares_llist_node_val(s);

  for (prev = ares_llist_node_prev(s); prev != NULL;
       prev = ares_llist_node_prev(prev)) {
    const ares_sconfig_t *p = ares_llist_node_val(prev);

    if (!ares_addr_equal(&server->addr, &p->addr)) {
      continue;
    }

    if (ares_sconfig_get_port(channel, server, ARES_TRUE) !=
        ares_sconfig_get_port(channel, p, ARES_TRUE)) {
      continue;
    }

    if (ares_sconfig_get_port(channel, server, ARES_FALSE) !=
        ares_sconfig_get_port(channel, p, ARES_FALSE)) {
      continue;
    }

    if (!ares_streq(server->ll_iface, p->ll_iface)) {
      /* The same link-local address on two interfaces is two different
       * servers, RFC 4007 section 6. */
      continue;
    }

    if (!ares_tls_config_match(&server->tls, &p->tls)) {
      continue;
    }

    return ARES_TRUE;
  }

  return ARES_FALSE;
}

static ares_status_t ares_server_create(ares_channel_t       *channel,
                                        const ares_sconfig_t *sconfig,
                                        size_t idx, ares_slist_node_t **snode)
{
  ares_status_t  status;
  ares_server_t *server = ares_malloc_zero(sizeof(*server));

  if (server == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  server->idx         = idx;
  server->channel     = channel;
  server->udp_port    = ares_sconfig_get_port(channel, sconfig, ARES_FALSE);
  server->tcp_port    = ares_sconfig_get_port(channel, sconfig, ARES_TRUE);
  server->addr.family = sconfig->addr.family;
  server->next_retry_time.sec  = 0;
  server->next_retry_time.usec = 0;

  if (sconfig->addr.family == AF_INET) {
    memcpy(&server->addr.addr.addr4, &sconfig->addr.addr.addr4,
           sizeof(server->addr.addr.addr4));
  } else if (sconfig->addr.family == AF_INET6) {
    memcpy(&server->addr.addr.addr6, &sconfig->addr.addr.addr6,
           sizeof(server->addr.addr.addr6));
  }

  /* Copy over link-local settings */
  if (ares_strlen(sconfig->ll_iface)) {
    ares_strcpy(server->ll_iface, sconfig->ll_iface, sizeof(server->ll_iface));
    server->ll_scope = sconfig->ll_scope;
  }

  /* Copy over DNS-over-TLS settings */
  server->tls = sconfig->tls;

  server->trust_ad = sconfig->trust_ad;

  server->connections = ares_llist_create(NULL);
  if (server->connections == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }

  *snode = ares_slist_insert(channel->servers, server);
  if (*snode == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ARES_SUCCESS;

done:
  if (status != ARES_SUCCESS) {
    ares_destroy_server(server); /* LCOV_EXCL_LINE: OutOfMemory */
  }

  return status;
}

static ares_bool_t ares_server_in_newconfig(const ares_server_t *server,
                                            ares_llist_t        *srvlist)
{
  ares_llist_node_t    *node;
  const ares_channel_t *channel = server->channel;

  for (node = ares_llist_node_first(srvlist); node != NULL;
       node = ares_llist_node_next(node)) {
    const ares_sconfig_t *s = ares_llist_node_val(node);

    if (!ares_addr_equal(&server->addr, &s->addr)) {
      continue;
    }

    if (server->tcp_port != ares_sconfig_get_port(channel, s, ARES_TRUE)) {
      continue;
    }

    if (server->udp_port != ares_sconfig_get_port(channel, s, ARES_FALSE)) {
      continue;
    }

    if (!ares_streq(server->ll_iface, s->ll_iface)) {
      continue;
    }

    if (!ares_tls_config_match(&server->tls, &s->tls)) {
      continue;
    }

    return ARES_TRUE;
  }

  return ARES_FALSE;
}

static ares_bool_t ares_servers_remove_stale(ares_channel_t *channel,
                                             ares_llist_t   *srvlist)
{
  ares_bool_t        stale_removed = ARES_FALSE;
  ares_slist_node_t *snode         = ares_slist_node_first(channel->servers);
  size_t             generation    = channel->servers_generation;

  /* Re-read from the head each pass rather than caching the next node.
   * ares_slist_node_destroy() below reaches application callbacks, by way of
   * ares_destroy_server() -> ares_close_sockets() -> ares_requeue_queries(),
   * and a nested reconfiguration from one of those destroys the remaining
   * stale servers -- including whichever one a cached pointer referred to. */
  while (snode != NULL) {
    const ares_server_t *server = ares_slist_node_val(snode);

    if (ares_server_in_newconfig(server, srvlist)) {
      snode = ares_slist_node_next(snode);
      continue;
    }

    /* This will clean up all server state via the destruction callback and
     * move any queries to new servers */
    ares_slist_node_destroy(snode);
    stale_removed = ARES_TRUE;

    /* A callback reached from the destroy above may have reconfigured the
     * server list against a newer configuration.  That call has already
     * reconciled the whole list, so whatever remains belongs to it and not to
     * srvlist -- stop rather than deleting its servers. */
    if (channel->servers_generation != generation) {
      break;
    }

    /* The callbacks above may have removed further servers, so restart. */
    snode = ares_slist_node_first(channel->servers);
  }
  return stale_removed;
}

static void ares_servers_trim_single(ares_channel_t *channel)
{
  while (ares_slist_len(channel->servers) > 1) {
    ares_slist_node_destroy(ares_slist_node_last(channel->servers));
  }
}

ares_status_t ares_servers_update(ares_channel_t *channel,
                                  ares_llist_t   *server_list,
                                  ares_bool_t     user_specified)
{
  ares_llist_node_t *node;
  ares_array_t      *created      = NULL;
  size_t             idx          = 0;
  size_t             i            = 0;
  ares_status_t      status       = ARES_SUCCESS;
  ares_bool_t        list_changed = ARES_FALSE;

  if (channel == NULL) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  /* Removing servers closes their connections, which notifies.  Deliver
   * once this call is done rather than from inside the teardown. */
  ares_deferred_cb_enter(channel);

  /* Bumped before anything below can reach an application callback, so a
   * nested reconfiguration is distinguishable from our own work. */
  channel->servers_generation++;

  /* NOTE: a NULL or zero entry server list is considered valid due to
   *       real-world people needing support for this for their test harnesses
   */

  /* Create new entries first, tracking them for rollback. Existing servers
   * and their order stay untouched until every allocation has succeeded. */
  created = ares_array_create(sizeof(ares_slist_node_t *), NULL);
  if (created == NULL) {
    status = ARES_ENOMEM;
    goto done;
  }

  /* Add new entries */
  for (node = ares_llist_node_first(server_list); node != NULL;
       node = ares_llist_node_next(node)) {
    const ares_sconfig_t *sconfig = ares_llist_node_val(node);

    /* If a server has already appeared in the list of new servers, skip it. */
    if (ares_server_isdup(channel, node)) {
      continue;
    }

    if (ares_server_find(channel, sconfig) == NULL) {
      ares_slist_node_t **snode = NULL;

      /* Reserve the slot first so nothing can fail after the server is in
       * the list without it being tracked for rollback. */
      status = ares_array_insert_last((void **)&snode, created);
      if (status != ARES_SUCCESS) {
        goto done;
      }

      status = ares_server_create(channel, sconfig, idx, snode);
      if (status != ARES_SUCCESS) {
        ares_array_remove_last(created);
        goto done;
      }
      list_changed = ARES_TRUE;
    }
    idx++;
  }

  /* Nothing below here can fail while building the requested configuration. */
  idx = 0;
  for (node = ares_llist_node_first(server_list); node != NULL;
       node = ares_llist_node_next(node)) {
    const ares_sconfig_t *sconfig = ares_llist_node_val(node);
    ares_slist_node_t    *snode;
    ares_server_t        *server;

    /* If a server has already appeared in the list of new servers, skip it. */
    if (ares_server_isdup(channel, node)) {
      continue;
    }

    snode  = ares_server_find(channel, sconfig);
    server = ares_slist_node_val(snode);

    /* The interface name is part of the match, but its index may have
     * changed if the interface was recreated under the same name. */
    if (ares_strlen(sconfig->ll_iface)) {
      server->ll_scope = sconfig->ll_scope;
    }

    if (server->trust_ad != sconfig->trust_ad) {
      server->trust_ad = sconfig->trust_ad;
      /* The AD bit in cached answers belongs to the old setting */
      list_changed = ARES_TRUE;
    }

    if (server->idx != idx) {
      server->idx = idx;
      /* Index changed, reinsert node, doesn't require any memory
       * allocations so can't fail. */
      ares_slist_node_reinsert(snode);
    }
    idx++;
  }

  /* Remove any servers that don't exist in the current configuration */
  if (ares_servers_remove_stale(channel, server_list)) {
    list_changed = ARES_TRUE;
  }

  /* Trim to one server if ARES_FLAG_PRIMARY is set. */
  if (channel->flags & ARES_FLAG_PRIMARY) {
    ares_servers_trim_single(channel);
  }

  if (user_specified) {
    /* Save servers as if they were passed in as an option */
    channel->optmask |= ARES_OPT_SERVERS;
  }

  /* Clear any cached query results only if the server list changed */
  if (list_changed) {
    ares_qcache_flush(channel->qcache);
  }

done:
  if (status != ARES_SUCCESS) {
    /* Newly created servers have no connections, so destruction reaches no
     * application callbacks. */
    for (i = 0; i < ares_array_len(created); i++) {
      ares_slist_node_t **snode = ares_array_at(created, i);
      ares_slist_node_destroy(*snode);
    }
  }
  ares_array_destroy(created);
  ares_deferred_cb_leave(channel);
  return status;
}

static ares_status_t
  ares_addr_node_to_sconfig_llist(const struct ares_addr_node *servers,
                                  ares_llist_t               **llist)
{
  const struct ares_addr_node *node;
  ares_llist_t                *s;

  *llist = NULL;

  s = ares_llist_create(ares_free);
  if (s == NULL) {
    goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  for (node = servers; node != NULL; node = node->next) {
    ares_sconfig_t *sconfig;

    /* Invalid entry */
    if (node->family != AF_INET && node->family != AF_INET6) {
      continue;
    }

    sconfig = ares_malloc_zero(sizeof(*sconfig));
    if (sconfig == NULL) {
      goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    sconfig->addr.family = node->family;
    if (node->family == AF_INET) {
      memcpy(&sconfig->addr.addr.addr4, &node->addr.addr4,
             sizeof(sconfig->addr.addr.addr4));
    } else if (sconfig->addr.family == AF_INET6) {
      memcpy(&sconfig->addr.addr.addr6, &node->addr.addr6,
             sizeof(sconfig->addr.addr.addr6));
    }

    if (ares_llist_insert_last(s, sconfig) == NULL) {
      ares_free(sconfig); /* LCOV_EXCL_LINE: OutOfMemory */
      goto fail;          /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  *llist = s;
  return ARES_SUCCESS;

/* LCOV_EXCL_START: OutOfMemory */
fail:
  ares_llist_destroy(s);
  return ARES_ENOMEM;
  /* LCOV_EXCL_STOP */
}

static ares_status_t
  ares_addrpnode_to_sconfig_llist(const struct ares_addr_port_node *servers,
                                  ares_llist_t                    **llist)
{
  const struct ares_addr_port_node *node;
  ares_llist_t                     *s;

  *llist = NULL;

  s = ares_llist_create(ares_free);
  if (s == NULL) {
    goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  for (node = servers; node != NULL; node = node->next) {
    ares_sconfig_t *sconfig;

    /* Invalid entry */
    if (node->family != AF_INET && node->family != AF_INET6) {
      continue;
    }

    sconfig = ares_malloc_zero(sizeof(*sconfig));
    if (sconfig == NULL) {
      goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    sconfig->addr.family = node->family;
    if (node->family == AF_INET) {
      memcpy(&sconfig->addr.addr.addr4, &node->addr.addr4,
             sizeof(sconfig->addr.addr.addr4));
    } else if (sconfig->addr.family == AF_INET6) {
      memcpy(&sconfig->addr.addr.addr6, &node->addr.addr6,
             sizeof(sconfig->addr.addr.addr6));
    }

    sconfig->tcp_port = (unsigned short)node->tcp_port;
    sconfig->udp_port = (unsigned short)node->udp_port;

    if (ares_llist_insert_last(s, sconfig) == NULL) {
      ares_free(sconfig); /* LCOV_EXCL_LINE: OutOfMemory */
      goto fail;          /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  *llist = s;
  return ARES_SUCCESS;

/* LCOV_EXCL_START: OutOfMemory */
fail:
  ares_llist_destroy(s);
  return ARES_ENOMEM;
  /* LCOV_EXCL_STOP */
}

ares_status_t ares_in_addr_to_sconfig_llist(const struct in_addr *servers,
                                            size_t                nservers,
                                            ares_llist_t        **llist)
{
  size_t        i;
  ares_llist_t *s;

  *llist = NULL;

  s = ares_llist_create(ares_free);
  if (s == NULL) {
    goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  for (i = 0; servers != NULL && i < nservers; i++) {
    ares_sconfig_t *sconfig;

    sconfig = ares_malloc_zero(sizeof(*sconfig));
    if (sconfig == NULL) {
      goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    sconfig->addr.family = AF_INET;
    memcpy(&sconfig->addr.addr.addr4, ARES_UNSAFE_BUFFERS(&servers[i]),
           sizeof(sconfig->addr.addr.addr4));

    if (ares_llist_insert_last(s, sconfig) == NULL) {
      ares_free(sconfig); /* LCOV_EXCL_LINE: OutOfMemory */
      goto fail;          /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  *llist = s;
  return ARES_SUCCESS;

/* LCOV_EXCL_START: OutOfMemory */
fail:
  ares_llist_destroy(s);
  return ARES_ENOMEM;
  /* LCOV_EXCL_STOP */
}

static ares_bool_t ares_server_use_uri(const ares_server_t *server)
{
  /* The URI format is needed if the udp and tcp ports differ, or the server
   * carries settings that only exist as URI parameters */
  if (server->tcp_port != server->udp_port) {
    return ARES_TRUE;
  }
  if (server->tls.use_tls || server->trust_ad) {
    return ARES_TRUE;
  }
  return ARES_FALSE;
}

static ares_status_t ares_get_server_addr_uri(const ares_server_t *server,
                                              ares_buf_t          *buf)
{
  ares_uri_t   *uri      = NULL;
  ares_buf_t   *host_buf = NULL;
  char         *host     = NULL;
  ares_status_t status;
  char          addr[INET6_ADDRSTRLEN];

  uri = ares_uri_create();
  if (uri == NULL) {
    return ARES_ENOMEM;
  }

  status = ares_uri_set_scheme(uri, server->tls.use_tls ? "dns+tls" : "dns");
  if (status != ARES_SUCCESS) {
    goto done;
  }

  ares_inet_ntop(server->addr.family, &server->addr.addr, addr, sizeof(addr));

  if (ares_strlen(server->ll_iface)) {
    /* IPv6 link-local address with a zone: addr%iface (RFC 6874 section 2),
     * ares_uri_set_host() parses off and validates the zone. */
    host_buf = ares_buf_create();
    if (host_buf == NULL) {
      status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
      goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
    }

    status = ares_buf_append_str(host_buf, addr);
    if (status == ARES_SUCCESS) {
      status = ares_buf_append_byte(host_buf, '%');
    }
    if (status == ARES_SUCCESS) {
      status = ares_buf_append_str(host_buf, server->ll_iface);
    }
    if (status != ARES_SUCCESS) {
      goto done; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    host = ares_buf_finish_str(host_buf, NULL);
    if (host == NULL) {
      status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
      goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
    }
    /* ares_buf_finish_str() freed host_buf, host now owns its data */
    host_buf = NULL;

    status = ares_uri_set_host(uri, host);
  } else {
    status = ares_uri_set_host(uri, addr);
  }

  if (status != ARES_SUCCESS) {
    goto done;
  }

  status = ares_uri_set_port(uri, server->udp_port);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  if (server->udp_port != server->tcp_port) {
    char port[6];
    snprintf(port, sizeof(port), "%d", server->tcp_port);
    status = ares_uri_set_query_key(uri, "tcpport", port);
    if (status != ARES_SUCCESS) {
      goto done;
    }
  }

  if (server->tls.use_tls) {
    const char *auth_name = ares_tls_auth_name(&server->tls);

    if (auth_name != NULL) {
      status = ares_uri_set_query_key(uri, "hostname", auth_name);
      if (status != ARES_SUCCESS) {
        goto done;
      }
    }
    if (server->tls.verify != ARES_TLS_VERIFY_DEFAULT) {
      status = ares_uri_set_query_key(
        uri, "verify",
        server->tls.verify == ARES_TLS_VERIFY_STRICT ? "strict"
                                                     : "opportunistic");
      if (status != ARES_SUCCESS) {
        goto done;
      }
    }
  }

  if (server->trust_ad) {
    status = ares_uri_set_query_key(uri, "trust-ad", "1");
    if (status != ARES_SUCCESS) {
      goto done;
    }
  }

  status = ares_uri_write_buf(uri, buf);
  if (status != ARES_SUCCESS) {
    goto done;
  }

done:
  ares_buf_destroy(host_buf);
  ares_free(host);
  ares_uri_destroy(uri);
  return status;
}

/* Write out the details of a server to a buffer */
ares_status_t ares_get_server_addr(const ares_server_t *server, ares_buf_t *buf)
{
  ares_status_t status;
  char          addr[INET6_ADDRSTRLEN];

  if (ares_server_use_uri(server)) {
    return ares_get_server_addr_uri(server, buf);
  }

  /* ipv4addr or [ipv6addr] */
  if (server->addr.family == AF_INET6) {
    status = ares_buf_append_byte(buf, '[');
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  ares_inet_ntop(server->addr.family, &server->addr.addr, addr, sizeof(addr));

  status = ares_buf_append_str(buf, addr);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  if (server->addr.family == AF_INET6) {
    status = ares_buf_append_byte(buf, ']');
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  /* :port */
  status = ares_buf_append_byte(buf, ':');
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ares_buf_append_num_dec(buf, server->udp_port, 0);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* %iface */
  if (ares_strlen(server->ll_iface)) {
    status = ares_buf_append_byte(buf, '%');
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    status = ares_buf_append_str(buf, server->ll_iface);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  return ARES_SUCCESS;
}

int ares_get_servers(const ares_channel_t   *channel,
                     struct ares_addr_node **servers)
{
  struct ares_addr_node *srvr_head = NULL;
  struct ares_addr_node *srvr_last = NULL;
  struct ares_addr_node *srvr_curr;
  ares_status_t          status = ARES_SUCCESS;
  ares_slist_node_t     *node;

  if (servers != NULL) {
    *servers = NULL;
  }

  if (channel == NULL || servers == NULL) {
    return ARES_ENODATA;
  }

  ares_channel_lock(channel);

  for (node = ares_slist_node_first(channel->servers); node != NULL;
       node = ares_slist_node_next(node)) {
    const ares_server_t *server = ares_slist_node_val(node);

    /* The legacy structures can't represent DNS-over-TLS: leave such servers
     * out rather than have a round trip downgrade them to plaintext */
    if (server->tls.use_tls) {
      continue;
    }

    /* Allocate storage for this server node appending it to the list */
    srvr_curr = ares_malloc_data(ARES_DATATYPE_ADDR_NODE);
    if (!srvr_curr) {
      status = ARES_ENOMEM;
      break;
    }
    if (srvr_last) {
      srvr_last->next = srvr_curr;
    } else {
      srvr_head = srvr_curr;
    }
    srvr_last = srvr_curr;

    /* Fill this server node data */
    srvr_curr->family = server->addr.family;
    if (srvr_curr->family == AF_INET) {
      memcpy(&srvr_curr->addr.addr4, &server->addr.addr.addr4,
             sizeof(srvr_curr->addr.addr4));
    } else {
      memcpy(&srvr_curr->addr.addr6, &server->addr.addr.addr6,
             sizeof(srvr_curr->addr.addr6));
    }
  }

  if (status != ARES_SUCCESS) {
    ares_free_data(srvr_head);
    srvr_head = NULL;
  }

  *servers = srvr_head;

  ares_channel_unlock(channel);

  return (int)status;
}

int ares_get_servers_ports(const ares_channel_t        *channel,
                           struct ares_addr_port_node **servers)
{
  struct ares_addr_port_node *srvr_head = NULL;
  struct ares_addr_port_node *srvr_last = NULL;
  struct ares_addr_port_node *srvr_curr;
  ares_status_t               status = ARES_SUCCESS;
  ares_slist_node_t          *node;

  if (servers != NULL) {
    *servers = NULL;
  }

  if (channel == NULL || servers == NULL) {
    return ARES_ENODATA;
  }

  ares_channel_lock(channel);

  for (node = ares_slist_node_first(channel->servers); node != NULL;
       node = ares_slist_node_next(node)) {
    const ares_server_t *server = ares_slist_node_val(node);

    /* DNS-over-TLS servers are left out; see ares_get_servers() */
    if (server->tls.use_tls) {
      continue;
    }

    /* Allocate storage for this server node appending it to the list */
    srvr_curr = ares_malloc_data(ARES_DATATYPE_ADDR_PORT_NODE);
    if (!srvr_curr) {
      status = ARES_ENOMEM;
      break;
    }
    if (srvr_last) {
      srvr_last->next = srvr_curr;
    } else {
      srvr_head = srvr_curr;
    }
    srvr_last = srvr_curr;

    /* Fill this server node data */
    srvr_curr->family   = server->addr.family;
    srvr_curr->udp_port = server->udp_port;
    srvr_curr->tcp_port = server->tcp_port;

    if (srvr_curr->family == AF_INET) {
      memcpy(&srvr_curr->addr.addr4, &server->addr.addr.addr4,
             sizeof(srvr_curr->addr.addr4));
    } else {
      memcpy(&srvr_curr->addr.addr6, &server->addr.addr.addr6,
             sizeof(srvr_curr->addr.addr6));
    }
  }

  if (status != ARES_SUCCESS) {
    ares_free_data(srvr_head);
    srvr_head = NULL;
  }

  *servers = srvr_head;

  ares_channel_unlock(channel);
  return (int)status;
}

int ares_set_servers(ares_channel_t              *channel,
                     const struct ares_addr_node *servers)
{
  ares_llist_t *slist;
  ares_status_t status;

  if (channel == NULL) {
    return ARES_ENODATA;
  }

  status = ares_addr_node_to_sconfig_llist(servers, &slist);
  if (status != ARES_SUCCESS) {
    return (int)status;
  }

  ares_channel_lock(channel);
  status = ares_servers_update(channel, slist, ARES_TRUE);
  ares_channel_unlock(channel);

  ares_llist_destroy(slist);

  return (int)status;
}

int ares_set_servers_ports(ares_channel_t                   *channel,
                           const struct ares_addr_port_node *servers)
{
  ares_llist_t *slist;
  ares_status_t status;

  if (channel == NULL) {
    return ARES_ENODATA;
  }

  status = ares_addrpnode_to_sconfig_llist(servers, &slist);
  if (status != ARES_SUCCESS) {
    return (int)status;
  }

  ares_channel_lock(channel);
  status = ares_servers_update(channel, slist, ARES_TRUE);
  ares_channel_unlock(channel);

  ares_llist_destroy(slist);

  return (int)status;
}

/* Incoming string format: host[:port][,host[:port]]... */
/* IPv6 addresses with ports require square brackets [fe80::1]:53 */
static ares_status_t set_servers_csv(ares_channel_t *channel, const char *_csv)
{
  ares_status_t status;
  ares_llist_t *slist = NULL;

  if (channel == NULL) {
    return ARES_ENODATA;
  }

  if (ares_strlen(_csv) == 0) {
    /* blank all servers */
    ares_channel_lock(channel);
    status = ares_servers_update(channel, NULL, ARES_TRUE);
    ares_channel_unlock(channel);
    return status;
  }

  status = ares_sconfig_append_fromstr(channel, &slist, _csv, ARES_FALSE);
  if (status != ARES_SUCCESS) {
    ares_llist_destroy(slist);
    return status;
  }

  ares_channel_lock(channel);
  status = ares_servers_update(channel, slist, ARES_TRUE);
  ares_channel_unlock(channel);

  ares_llist_destroy(slist);

  return status;
}

/* We'll go ahead and honor ports anyhow */
int ares_set_servers_csv(ares_channel_t *channel, const char *_csv)
{
  return (int)set_servers_csv(channel, _csv);
}

int ares_set_servers_ports_csv(ares_channel_t *channel, const char *_csv)
{
  return (int)set_servers_csv(channel, _csv);
}

char *ares_get_servers_csv(const ares_channel_t *channel)
{
  ares_buf_t        *buf = NULL;
  char              *out = NULL;
  ares_slist_node_t *node;

  if (channel == NULL) {
    return NULL;
  }

  ares_channel_lock(channel);

  buf = ares_buf_create();
  if (buf == NULL) {
    goto done; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  for (node = ares_slist_node_first(channel->servers); node != NULL;
       node = ares_slist_node_next(node)) {
    ares_status_t        status;
    const ares_server_t *server = ares_slist_node_val(node);

    if (ares_buf_len(buf)) {
      status = ares_buf_append_byte(buf, ',');
      if (status != ARES_SUCCESS) {
        goto done; /* LCOV_EXCL_LINE: OutOfMemory */
      }
    }

    status = ares_get_server_addr(server, buf);
    if (status != ARES_SUCCESS) {
      goto done; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  out = ares_buf_finish_str(buf, NULL);
  buf = NULL;

done:
  ares_channel_unlock(channel);
  ares_buf_destroy(buf);
  return out;
}

void ares_set_server_state_callback(ares_channel_t            *channel,
                                    ares_server_state_callback cb, void *data)
{
  if (channel == NULL) {
    return; /* LCOV_EXCL_LINE: DefensiveCoding */
  }
  channel->server_state_cb      = cb;
  channel->server_state_cb_data = data;
}
