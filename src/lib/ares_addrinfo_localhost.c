/* MIT License
 *
 * Copyright (c) Massachusetts Institute of Technology
 * Copyright (c) Daniel Stenberg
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

#ifdef HAVE_NETINET_IN_H
#  include <netinet/in.h>
#endif
#ifdef HAVE_NETDB_H
#  include <netdb.h>
#endif
#ifdef HAVE_ARPA_INET_H
#  include <arpa/inet.h>
#endif

#if defined(USE_WINSOCK)
#  if defined(_WIN32_WINNT) && _WIN32_WINNT >= 0x0600
#    include <ws2ipdef.h>
#  endif
#  if defined(HAVE_IPHLPAPI_H)
#    include <iphlpapi.h>
#  endif
#  if defined(HAVE_NETIOAPI_H)
#    include <netioapi.h>
#  endif
#endif

static ares_bool_t ares_ai_has_family(int                              aftype,
                                      const struct ares_addrinfo_node *nodes)
{
  const struct ares_addrinfo_node *node;

  for (node = nodes; node != NULL; node = node->ai_next) {
    if (node->ai_family == aftype) {
      return ARES_TRUE;
    }
  }

  return ARES_FALSE;
}

ares_status_t ares_append_ai_node(int aftype, unsigned short port,
                                  unsigned int ttl, const void *adata,
                                  struct ares_addrinfo_node **nodes,
                                  struct ares_addrinfo_node **tail)
{
  struct ares_addrinfo_node *node;
  struct sockaddr           *sa;
  socklen_t                  salen;

  if (aftype == AF_INET) {
    struct sockaddr_in *sin = ares_malloc(sizeof(*sin));
    if (!sin) {
      return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    memset(sin, 0, sizeof(*sin));
    memcpy(&sin->sin_addr.s_addr, adata, sizeof(sin->sin_addr.s_addr));
    sin->sin_family = AF_INET;
    sin->sin_port   = htons(port);

    sa    = (struct sockaddr *)sin;
    salen = sizeof(*sin);
  } else if (aftype == AF_INET6) {
    struct sockaddr_in6 *sin6 = ares_malloc(sizeof(*sin6));
    if (!sin6) {
      return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    memset(sin6, 0, sizeof(*sin6));
    memcpy(&sin6->sin6_addr.s6_addr, adata, sizeof(sin6->sin6_addr.s6_addr));
    sin6->sin6_family = AF_INET6;
    sin6->sin6_port   = htons(port);

    sa    = (struct sockaddr *)sin6;
    salen = sizeof(*sin6);
  } else {
    return ARES_EFORMERR;
  }

  node = ares_append_addrinfo_node(nodes, tail);
  if (!node) {
    ares_free(sa);      /* LCOV_EXCL_LINE: OutOfMemory */
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  node->ai_addr    = sa;
  node->ai_family  = aftype;
  node->ai_addrlen = salen;
  node->ai_ttl     = ares_dns_ttl_as_int(ttl);

  return ARES_SUCCESS;
}

static ares_status_t
  ares_default_loopback_addrs(int aftype, unsigned short port,
                              struct ares_addrinfo_node **nodes,
                              struct ares_addrinfo_node **tail)
{
  ares_status_t status = ARES_SUCCESS;

  if ((aftype == AF_UNSPEC || aftype == AF_INET6) &&
      !ares_ai_has_family(AF_INET6, *nodes)) {
    struct ares_in6_addr addr6;
    ares_inet_pton(AF_INET6, "::1", &addr6);
    status = ares_append_ai_node(AF_INET6, port, 0, &addr6, nodes, tail);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  if ((aftype == AF_UNSPEC || aftype == AF_INET) &&
      !ares_ai_has_family(AF_INET, *nodes)) {
    struct in_addr addr4;
    ares_inet_pton(AF_INET, "127.0.0.1", &addr4);
    status = ares_append_ai_node(AF_INET, port, 0, &addr4, nodes, tail);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  return status;
}

static struct ares_addrinfo_node *
  ares_ai_remove_nonloopback(struct ares_addrinfo_node **nodes)
{
  struct ares_addrinfo_node *tail = NULL;

  while (*nodes != NULL) {
    struct ares_addrinfo_node *node        = *nodes;
    ares_bool_t                is_loopback = ARES_FALSE;

    if (node->ai_family == AF_INET) {
      const struct sockaddr_in *addr =
        CARES_INADDR_CAST(const struct sockaddr_in *, node->ai_addr);
      is_loopback =
        ARES_IN_LOOPBACK(ntohl(addr->sin_addr.s_addr)) ? ARES_TRUE : ARES_FALSE;
    } else if (node->ai_family == AF_INET6) {
      const struct sockaddr_in6 *addr =
        CARES_INADDR_CAST(const struct sockaddr_in6 *, node->ai_addr);
      is_loopback =
        IN6_IS_ADDR_LOOPBACK(&addr->sin6_addr) ? ARES_TRUE : ARES_FALSE;
    }

    if (is_loopback) {
      tail  = node;
      nodes = &node->ai_next;
    } else {
      *nodes        = node->ai_next;
      node->ai_next = NULL;
      ares_freeaddrinfo_nodes(node);
    }
  }

  return tail;
}

static ares_status_t
  ares_system_loopback_addrs(int aftype, unsigned short port,
                             struct ares_addrinfo_node **nodes,
                             struct ares_addrinfo_node **tail)
{
#if defined(USE_WINSOCK) && defined(_WIN32_WINNT) && _WIN32_WINNT >= 0x0600 && \
  !defined(__WATCOMC__)
  PMIB_UNICASTIPADDRESS_TABLE table;
  ares_buf_t                 *buf;
  MIB_UNICASTIPADDRESS_ROW    row;
  unsigned int                num_entries;
  unsigned int                i;
  ares_status_t               status = ARES_SUCCESS;

  if (GetUnicastIpAddressTable((ADDRESS_FAMILY)aftype, &table) != NO_ERROR) {
    return ARES_ENOTFOUND;
  }

  num_entries = table->NumEntries;
buf         = ares_buf_create_const(
  (const unsigned char *)table,
  offsetof(MIB_UNICASTIPADDRESS_TABLE, Table) +
    (num_entries * sizeof(MIB_UNICASTIPADDRESS_ROW)));
if (buf == NULL) {
  status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  goto fail;
}
status = ares_buf_consume(buf, offsetof(MIB_UNICASTIPADDRESS_TABLE, Table));
if (status != ARES_SUCCESS) {
  goto fail; /* LCOV_EXCL_LINE: DefensiveCoding */
}
for (i = 0; i < num_entries; i++) {
  status = ares_buf_fetch_bytes(buf, (unsigned char *)&row, sizeof(row));
  if (status != ARES_SUCCESS) {
    goto fail; /* LCOV_EXCL_LINE: DefensiveCoding */
    }
    if (row.InterfaceLuid.Info.IfType !=
        IF_TYPE_SOFTWARE_LOOPBACK) {
      continue;
    }

    if (row.Address.si_family == AF_INET &&
        !ares_ai_has_family(AF_INET, *nodes)) {
      status = ares_append_ai_node(row.Address.si_family, port, 0,
                                   &row.Address.Ipv4.sin_addr,
                                   nodes, tail);
    } else if (row.Address.si_family == AF_INET6 &&
               !ares_ai_has_family(AF_INET6, *nodes)) {
      status = ares_append_ai_node(row.Address.si_family, port, 0,
                                   &row.Address.Ipv6.sin6_addr,
                                   nodes, tail);
    } else {
      /* Ignore any others */
      continue;
    }

    if (status != ARES_SUCCESS) {
      goto fail;
    }
  }

  if (*nodes == NULL) {
    status = ARES_ENOTFOUND;
  }

fail:
  ares_buf_destroy(buf);
  FreeMibTable(table);

  if (status != ARES_SUCCESS) {
    ares_freeaddrinfo_nodes(*nodes);
    *nodes = NULL;
  }

  return status;

#else
  (void)aftype;
  (void)port;
  (void)nodes;
  (void)tail;
  /* Not supported on any other OS at this time */
  return ARES_ENOTFOUND;
#endif
}

ares_status_t ares_addrinfo_localhost(const char *name, unsigned short port,
                                      const struct ares_addrinfo_hints *hints,
                                      struct ares_addrinfo             *ai)
{
  ares_status_t              status;
  struct ares_addrinfo_node *tail = NULL;

  /* Validate family */
  switch (hints->ai_family) {
    case AF_INET:
    case AF_INET6:
    case AF_UNSPEC:
      break;
    default:                  /* LCOV_EXCL_LINE: DefensiveCoding */
      return ARES_EBADFAMILY; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  if (ai->name != NULL) {
    ares_free(ai->name);
  }
  ai->name = ares_strdup(name);
  if (ai->name == NULL) {
    status = ARES_ENOMEM;
    goto done; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* RFC6761 section 6.3 #3: hosts-file localhost answers must be loopback. */
  tail = ares_ai_remove_nonloopback(&ai->nodes);

  /* Discard names from hosts entries with no surviving address. */
  if (ai->nodes == NULL) {
    ares_freeaddrinfo_cnames(ai->cnames);
    ai->cnames = NULL;
  }

  if ((hints->ai_flags & ARES_AI_CANONNAME) && ai->cnames == NULL) {
    struct ares_addrinfo_cname *cnametail = NULL;
    struct ares_addrinfo_cname *cname =
      ares_append_addrinfo_cname(&ai->cnames, &cnametail);
    if (cname == NULL) {
      status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
      goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
    }
    cname->name = ares_strdup(name);
    if (cname->name == NULL) {
      status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
      goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  status =
    ares_system_loopback_addrs(hints->ai_family, port, &ai->nodes, &tail);
  if (status != ARES_SUCCESS && status != ARES_ENOTFOUND) {
    goto done;
  }

  status =
    ares_default_loopback_addrs(hints->ai_family, port, &ai->nodes, &tail);

done:
  return status;
}
