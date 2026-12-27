/*
 * Original file name getaddrinfo.c
 * Lifted from the 'Android Bionic' project with the BSD license.
 */

/*
 * Copyright (C) 1995, 1996, 1997, and 1998 WIDE Project.
 * Copyright (C) 2018 The Android Open Source Project
 * Copyright (C) 2019 Andrew Selivanov
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the project nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE PROJECT AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE PROJECT OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ares_private.h"

#ifdef HAVE_NETINET_IN_H
#  include <netinet/in.h>
#endif
#ifdef HAVE_NETDB_H
#  include <netdb.h>
#endif
#ifdef HAVE_STRINGS_H
#  include <strings.h>
#endif

struct addrinfo_sort_elem {
  struct ares_addrinfo_node *ai;
  ares_bool_t                has_src_addr;
  ares_sockaddr              src_addr;
  size_t                     original_order;
};

#define ARES_IPV6_ADDR_SCOPE_NODELOCAL    0x01
#define ARES_IPV6_ADDR_SCOPE_INTFACELOCAL 0x01
#define ARES_IPV6_ADDR_SCOPE_LINKLOCAL    0x02
#define ARES_IPV6_ADDR_SCOPE_SITELOCAL    0x05
#define ARES_IPV6_ADDR_SCOPE_ORGLOCAL     0x08
#define ARES_IPV6_ADDR_SCOPE_GLOBAL       0x0e

/* An IPv6 address as four host byte order words, w0 being the most significant.
 * The tests below are the same as the IN6_IS_ADDR_*() macros of <netinet/in.h>,
 * which index the raw address and so can't be used under Safe Buffers. */
typedef struct {
  unsigned int w0;
  unsigned int w1;
  unsigned int w2;
  unsigned int w3;
} ares_in6_words_t;

/* Fails to compile if the words don't overlay the 16 byte address exactly, such
 * as on a platform where int isn't 32 bits. */
typedef char ares_in6_words_size_check
  [sizeof(ares_in6_words_t) == sizeof(struct in6_addr) ? 1 : -1];

static void ares_in6_words(ares_in6_words_t *w, const struct in6_addr *addr)
{
  memcpy(w, addr, sizeof(*addr));
  w->w0 = ntohl(w->w0);
  w->w1 = ntohl(w->w1);
  w->w2 = ntohl(w->w2);
  w->w3 = ntohl(w->w3);
}

/* RFC 4291 section 2.7, ff00::/8 */
static ares_bool_t ares_in6_is_multicast(const ares_in6_words_t *w)
{
  return (w->w0 >> 24) == 0xff ? ARES_TRUE : ARES_FALSE;
}

/* RFC 4291 section 2.5.3, ::1 */
static ares_bool_t ares_in6_is_loopback(const ares_in6_words_t *w)
{
  return (w->w0 | w->w1 | w->w2) == 0 && w->w3 == 1 ? ARES_TRUE : ARES_FALSE;
}

/* RFC 4291 section 2.5.6, fe80::/10 */
static ares_bool_t ares_in6_is_linklocal(const ares_in6_words_t *w)
{
  return (w->w0 & 0xffc00000) == 0xfe800000 ? ARES_TRUE : ARES_FALSE;
}

/* RFC 4291 section 2.5.7, fec0::/10 */
static ares_bool_t ares_in6_is_sitelocal(const ares_in6_words_t *w)
{
  return (w->w0 & 0xffc00000) == 0xfec00000 ? ARES_TRUE : ARES_FALSE;
}

/* RFC 4291 section 2.5.5.2, ::ffff:0:0/96 */
static ares_bool_t ares_in6_is_v4mapped(const ares_in6_words_t *w)
{
  return (w->w0 | w->w1) == 0 && w->w2 == 0xffff ? ARES_TRUE : ARES_FALSE;
}

/* RFC 4291 section 2.5.5.1, ::/96 other than :: and ::1 */
static ares_bool_t ares_in6_is_v4compat(const ares_in6_words_t *w)
{
  return (w->w0 | w->w1 | w->w2) == 0 && w->w3 > 1 ? ARES_TRUE : ARES_FALSE;
}

/* RFC 4193 section 3.1, fc00::/7 */
static ares_bool_t ares_in6_is_ula(const ares_in6_words_t *w)
{
  return (w->w0 & 0xfe000000) == 0xfc000000 ? ARES_TRUE : ARES_FALSE;
}

/* RFC 4380 section 2.6, 2001::/32 */
static ares_bool_t ares_in6_is_teredo(const ares_in6_words_t *w)
{
  return w->w0 == 0x20010000 ? ARES_TRUE : ARES_FALSE;
}

/* RFC 3056 section 2, 2002::/16 */
static ares_bool_t ares_in6_is_6to4(const ares_in6_words_t *w)
{
  return (w->w0 >> 16) == 0x2002 ? ARES_TRUE : ARES_FALSE;
}

/* 6bone testing address area (3ffe::/16), deprecated in RFC 3701. */
static ares_bool_t ares_in6_is_6bone(const ares_in6_words_t *w)
{
  return (w->w0 >> 16) == 0x3ffe ? ARES_TRUE : ARES_FALSE;
}

static int get_scope(const struct sockaddr *addr)
{
  if (addr->sa_family == AF_INET6) {
    const struct sockaddr_in6 *addr6 =
      CARES_INADDR_CAST(const struct sockaddr_in6 *, addr);
    ares_in6_words_t w;

    ares_in6_words(&w, &addr6->sin6_addr);
    if (ares_in6_is_multicast(&w)) {
      return (int)((w.w0 >> 16) & 0x0f);
    } else if (ares_in6_is_loopback(&w) || ares_in6_is_linklocal(&w)) {
      /*
       * RFC 4291 section 2.5.3 says loopback is to be treated as having
       * link-local scope.
       */
      return ARES_IPV6_ADDR_SCOPE_LINKLOCAL;
    } else if (ares_in6_is_sitelocal(&w)) {
      return ARES_IPV6_ADDR_SCOPE_SITELOCAL;
    } else {
      return ARES_IPV6_ADDR_SCOPE_GLOBAL;
    }
  } else if (addr->sa_family == AF_INET) {
    const struct sockaddr_in *addr4 =
      CARES_INADDR_CAST(const struct sockaddr_in *, addr);
    unsigned long int na = ntohl(addr4->sin_addr.s_addr);
    if (ARES_IN_LOOPBACK(na) ||          /* 127.0.0.0/8 */
        (na & 0xffff0000) == 0xa9fe0000) /* 169.254.0.0/16 */
    {
      return ARES_IPV6_ADDR_SCOPE_LINKLOCAL;
    } else {
      /*
       * RFC 6724 section 3.2. Other IPv4 addresses, including private
       * addresses and shared addresses (100.64.0.0/10), are assigned global
       * scope.
       */
      return ARES_IPV6_ADDR_SCOPE_GLOBAL;
    }
  } else {
    /*
     * This should never happen.
     * Return a scope with low priority as a last resort.
     */
    return ARES_IPV6_ADDR_SCOPE_NODELOCAL;
  }
}

static int get_label(const struct sockaddr *addr)
{
  if (addr->sa_family == AF_INET) {
    return 4;
  } else if (addr->sa_family == AF_INET6) {
    const struct sockaddr_in6 *addr6 =
      CARES_INADDR_CAST(const struct sockaddr_in6 *, addr);
    ares_in6_words_t w;

    ares_in6_words(&w, &addr6->sin6_addr);
    if (ares_in6_is_loopback(&w)) {
      return 0;
    } else if (ares_in6_is_v4mapped(&w)) {
      return 4;
    } else if (ares_in6_is_6to4(&w)) {
      return 2;
    } else if (ares_in6_is_teredo(&w)) {
      return 5;
    } else if (ares_in6_is_ula(&w)) {
      return 13;
    } else if (ares_in6_is_v4compat(&w)) {
      return 3;
    } else if (ares_in6_is_sitelocal(&w)) {
      return 11;
    } else if (ares_in6_is_6bone(&w)) {
      return 12;
    } else {
      /* All other IPv6 addresses, including global unicast addresses. */
      return 1;
    }
  } else {
    /*
     * This should never happen.
     * Return a semi-random label as a last resort.
     */
    return 1;
  }
}

/*
 * Get the precedence for a given IPv4/IPv6 address.
 * RFC 6724, section 2.1.
 */
static int get_precedence(const struct sockaddr *addr)
{
  if (addr->sa_family == AF_INET) {
    return 35;
  } else if (addr->sa_family == AF_INET6) {
    const struct sockaddr_in6 *addr6 =
      CARES_INADDR_CAST(const struct sockaddr_in6 *, addr);
    ares_in6_words_t w;

    ares_in6_words(&w, &addr6->sin6_addr);
    if (ares_in6_is_loopback(&w)) {
      return 50;
    } else if (ares_in6_is_v4mapped(&w)) {
      return 35;
    } else if (ares_in6_is_6to4(&w)) {
      return 30;
    } else if (ares_in6_is_teredo(&w)) {
      return 5;
    } else if (ares_in6_is_ula(&w)) {
      return 3;
    } else if (ares_in6_is_v4compat(&w) || ares_in6_is_sitelocal(&w) ||
               ares_in6_is_6bone(&w)) {
      return 1;
    } else {
      /* All other IPv6 addresses, including global unicast addresses. */
      return 40;
    }
  } else {
    return 1;
  }
}

/*
 * Find number of matching initial bits between the two addresses a1 and a2.
 */
static size_t common_prefix_len(const struct in6_addr *a1,
                                const struct in6_addr *a2)
{
  struct ares_addr addr1;
  struct ares_addr addr2;

  addr1.family = AF_INET6;
  addr2.family = AF_INET6;
  memcpy(&addr1.addr.addr6, a1, sizeof(addr1.addr.addr6));
  memcpy(&addr2.addr.addr6, a2, sizeof(addr2.addr.addr6));

  return ares_addr_common_prefix_len(&addr1, &addr2);
}

/*
 * Compare two source/destination address pairs.
 * RFC 6724, section 6.
 */
static int rfc6724_compare(const void *ptr1, const void *ptr2)
{
  const struct addrinfo_sort_elem *a1 = (const struct addrinfo_sort_elem *)ptr1;
  const struct addrinfo_sort_elem *a2 = (const struct addrinfo_sort_elem *)ptr2;
  int                              scope_src1;
  int                              scope_dst1;
  int                              scope_match1;
  int                              scope_src2;
  int                              scope_dst2;
  int                              scope_match2;
  int                              label_src1;
  int                              label_dst1;
  int                              label_match1;
  int                              label_src2;
  int                              label_dst2;
  int                              label_match2;
  int                              precedence1;
  int                              precedence2;
  size_t                           prefixlen1;
  size_t                           prefixlen2;

  /* Rule 1: Avoid unusable destinations. */
  if (a1->has_src_addr != a2->has_src_addr) {
    return ((int)a2->has_src_addr) - ((int)a1->has_src_addr);
  }

  /* Rule 2: Prefer matching scope. */
  scope_src1 = ARES_IPV6_ADDR_SCOPE_NODELOCAL;
  if (a1->has_src_addr) {
    scope_src1 = get_scope(&a1->src_addr.sa);
  }
  scope_dst1   = get_scope(a1->ai->ai_addr);
  scope_match1 = (scope_src1 == scope_dst1);

  scope_src2 = ARES_IPV6_ADDR_SCOPE_NODELOCAL;
  if (a2->has_src_addr) {
    scope_src2 = get_scope(&a2->src_addr.sa);
  }
  scope_dst2   = get_scope(a2->ai->ai_addr);
  scope_match2 = (scope_src2 == scope_dst2);

  if (scope_match1 != scope_match2) {
    return scope_match2 - scope_match1;
  }

  /* Rule 3: Avoid deprecated addresses.  */

  /* Rule 4: Prefer home addresses.  */

  /* Rule 5: Prefer matching label. */
  label_src1 = 1;
  if (a1->has_src_addr) {
    label_src1 = get_label(&a1->src_addr.sa);
  }
  label_dst1   = get_label(a1->ai->ai_addr);
  label_match1 = (label_src1 == label_dst1);

  label_src2 = 1;
  if (a2->has_src_addr) {
    label_src2 = get_label(&a2->src_addr.sa);
  }
  label_dst2   = get_label(a2->ai->ai_addr);
  label_match2 = (label_src2 == label_dst2);

  if (label_match1 != label_match2) {
    return label_match2 - label_match1;
  }

  /* Rule 6: Prefer higher precedence. */
  precedence1 = get_precedence(a1->ai->ai_addr);
  precedence2 = get_precedence(a2->ai->ai_addr);
  if (precedence1 != precedence2) {
    return precedence2 - precedence1;
  }

  /* Rule 7: Prefer native transport.  */

  /* Rule 8: Prefer smaller scope. */
  if (scope_dst1 != scope_dst2) {
    return scope_dst1 - scope_dst2;
  }

  /* Rule 9: Use longest matching prefix. */
  if (a1->has_src_addr && a1->ai->ai_addr->sa_family == AF_INET6 &&
      a2->has_src_addr && a2->ai->ai_addr->sa_family == AF_INET6) {
    const struct sockaddr_in6 *a1_src = &a1->src_addr.sa6;
    const struct sockaddr_in6 *a1_dst =
      CARES_INADDR_CAST(const struct sockaddr_in6 *, a1->ai->ai_addr);
    const struct sockaddr_in6 *a2_src = &a2->src_addr.sa6;
    const struct sockaddr_in6 *a2_dst =
      CARES_INADDR_CAST(const struct sockaddr_in6 *, a2->ai->ai_addr);
    prefixlen1 = common_prefix_len(&a1_src->sin6_addr, &a1_dst->sin6_addr);
    prefixlen2 = common_prefix_len(&a2_src->sin6_addr, &a2_dst->sin6_addr);
    if (prefixlen1 != prefixlen2) {
      return (int)prefixlen2 - (int)prefixlen1;
    }
  }

  /*
   * Rule 10: Leave the order unchanged.
   * We need this since qsort() is not necessarily stable.
   */
  return ((int)a1->original_order) - ((int)a2->original_order);
}

/*
 * Find the source address that will be used if trying to connect to the given
 * address.
 *
 * Returns 1 if a source address was found, 0 if the address is unreachable
 * and -1 if a fatal error occurred. If 0 or 1, the contents of src_addr are
 * undefined.
 */
static int find_src_addr(ares_channel_t *channel, const struct sockaddr *addr,
                         struct sockaddr *src_addr)
{
  ares_socket_t   sock;
  ares_socklen_t  len;
  ares_conn_err_t err;

  switch (addr->sa_family) {
    case AF_INET:
      len = sizeof(struct sockaddr_in);
      break;
    case AF_INET6:
      len = sizeof(struct sockaddr_in6);
      break;
    default:
      /* No known usable source address for non-INET families. */
      return 0;
  }

  err =
    ares_socket_open(&sock, channel, addr->sa_family, SOCK_DGRAM, IPPROTO_UDP);
  if (err == ARES_CONN_ERR_AFNOSUPPORT) {
    return 0;
  } else if (err != ARES_CONN_ERR_SUCCESS) {
    return -1;
  }

  err = ares_socket_connect(channel, sock, ARES_FALSE, addr, len);
  if (err != ARES_CONN_ERR_SUCCESS && err != ARES_CONN_ERR_WOULDBLOCK) {
    ares_socket_close(channel, sock);
    return 0;
  }

  if (channel->sock_funcs.agetsockname == NULL ||
      channel->sock_funcs.agetsockname(sock, src_addr, &len,
                                       channel->sock_func_cb_data) != 0) {
    ares_socket_close(channel, sock);
    return -1;
  }
  ares_socket_close(channel, sock);
  return 1;
}

/*
 * Sort the linked list starting at sentinel->ai_next in RFC6724 order.
 * Will leave the list unchanged if an error occurs.
 */
ares_status_t ares_sortaddrinfo(ares_channel_t            *channel,
                                struct ares_addrinfo_node *list_sentinel)
{
  struct ares_addrinfo_node *cur;
  struct ares_addrinfo_node *prev;
  size_t                     nelem = 0;
  size_t                     i;
  ares_array_t              *elems;
  ares_status_t              status;

  for (cur = list_sentinel->ai_next; cur != NULL; cur = cur->ai_next) {
    ++nelem;
  }

  if (!nelem) {
    return ARES_ENODATA;
  }

  elems = ares_array_create(sizeof(struct addrinfo_sort_elem), NULL);
  if (elems == NULL) {
    return ARES_ENOMEM;
  }

  /* Size the array once so that filling it does not reallocate. */
  status = ares_array_set_size(elems, nelem);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  /*
   * Convert the linked list to an array that also contains the candidate
   * source address for each destination address.
   */
  i = 0;
  for (cur = list_sentinel->ai_next; cur != NULL; cur = cur->ai_next) {
    struct addrinfo_sort_elem *elem = NULL;
    int                        has_src_addr;

    /* Can't fail, the array was sized above */
    status = ares_array_insert_last((void **)&elem, elems);
    if (status != ARES_SUCCESS) {
      goto done; /* LCOV_EXCL_LINE: DefensiveCoding */
    }

    elem->ai             = cur;
    elem->original_order = i++;
    has_src_addr = find_src_addr(channel, cur->ai_addr, &elem->src_addr.sa);
    if (has_src_addr == -1) {
      status = ARES_ENOTFOUND;
      goto done;
    }
    elem->has_src_addr = (has_src_addr == 1) ? ARES_TRUE : ARES_FALSE;
  }

  /* Sort the addresses, and rearrange the linked list so it matches the sorted
   * order. */
  status = ares_array_sort(elems, rfc6724_compare);
  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  prev = list_sentinel;
  for (i = 0; i < nelem; ++i) {
    const struct addrinfo_sort_elem *elem =
      (const struct addrinfo_sort_elem *)ares_array_at_const(elems, i);

    prev->ai_next = elem->ai;
    prev          = elem->ai;
  }
  prev->ai_next = NULL;

done:
  ares_array_destroy(elems);
  return status;
}
