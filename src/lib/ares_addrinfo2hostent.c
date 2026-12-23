/* MIT License
 *
 * Copyright (c) 1998 Massachusetts Institute of Technology
 * Copyright (c) 2005 Dominick Meglio
 * Copyright (c) 2019 Andrew Selivanov
 * Copyright (c) 2021 Brad House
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

#ifdef HAVE_STRINGS_H
#  include <strings.h>
#endif

#ifdef HAVE_LIMITS_H
#  include <limits.h>
#endif

/* Append the NULL terminator to an array of pointers and take ownership of the
 * list. The array is only consumed, and set to NULL, on success. */
static ares_status_t ares_ptrlist_finish(ares_array_t **arr, char ***list)
{
  size_t        cnt = 0;
  ares_status_t status;

  status = ares_array_insert_last(NULL, *arr);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  *list = ares_array_finish(*arr, &cnt);
  if (*list == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  *arr = NULL;
  return ARES_SUCCESS;
}

/* Append an allocated member to the array.  The array owns the member on
 * success, otherwise it is freed.  A NULL member means its allocation
 * failed. */
static ares_status_t ares_ptrlist_append(ares_array_t *arr, void *member)
{
  ares_status_t status;

  if (member == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ares_array_insertdata_last(arr, &member);
  if (status != ARES_SUCCESS) {
    ares_free(member); /* LCOV_EXCL_LINE: OutOfMemory */
  }
  return status;
}

static ares_status_t ares_ai_aliases(const struct ares_addrinfo *ai,
                                     char                     ***aliases)
{
  const struct ares_addrinfo_cname *cname;
  ares_status_t                     status;
  ares_array_t                     *arr;

  arr = ares_array_create(sizeof(char *), ares_free_str_member);
  if (arr == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  for (cname = ai->cnames; cname != NULL; cname = cname->next) {
    if (cname->alias == NULL) {
      continue;
    }
    status = ares_ptrlist_append(arr, ares_strdup(cname->alias));
    if (status != ARES_SUCCESS) {
      goto done; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  status = ares_ptrlist_finish(&arr, aliases);

done:
  ares_array_destroy(arr);
  return status;
}

/* Address within the node, of the size hostent's h_length has for the family */
static const void *ares_ai_node_addr(const struct ares_addrinfo_node *node)
{
  if (node->ai_family == AF_INET6) {
    return &CARES_INADDR_CAST(const struct sockaddr_in6 *, node->ai_addr)
              ->sin6_addr;
  }
  return &CARES_INADDR_CAST(const struct sockaddr_in *, node->ai_addr)
            ->sin_addr;
}

static ares_status_t ares_ai_addrs(const struct ares_addrinfo *ai, int family,
                                   size_t addrlen, char ***addrs)
{
  const struct ares_addrinfo_node *node;
  ares_status_t                    status;
  ares_array_t                    *arr;

  arr = ares_array_create(sizeof(char *), ares_free_str_member);
  if (arr == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  for (node = ai->nodes; node != NULL; node = node->ai_next) {
    void *addr;

    if (node->ai_family != family) {
      continue;
    }
    addr = ares_malloc(addrlen);
    if (addr != NULL) {
      memcpy(addr, ares_ai_node_addr(node), addrlen);
    }
    status = ares_ptrlist_append(arr, addr);
    if (status != ARES_SUCCESS) {
      goto done; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  status = ares_ptrlist_finish(&arr, addrs);

done:
  ares_array_destroy(arr);
  return status;
}

ares_status_t ares_addrinfo2hostent(const struct ares_addrinfo *ai, int family,
                                    struct hostent **host)
{
  struct hostent *hostent = NULL;
  const char     *name    = NULL;
  ares_status_t   status;

  if (ai == NULL || host == NULL) {
    return ARES_EBADQUERY; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  *host = NULL;

  /* hostent can only represent one family, use the one of the first node of the
   * response.  We assume getaddrinfo() returned a sorted list if the user
   * requested AF_UNSPEC. */
  if (family == AF_UNSPEC && ai->nodes != NULL) {
    family = ai->nodes->ai_family;
  }

  if (family != AF_INET && family != AF_INET6) {
    return ARES_EBADQUERY; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  hostent = ares_malloc_zero(sizeof(*hostent));
  if (hostent == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  hostent->h_addrtype = (HOSTENT_ADDRTYPE_TYPE)family;
  if (family == AF_INET) {
    hostent->h_length = sizeof(struct in_addr);
  } else {
    hostent->h_length = sizeof(struct ares_in6_addr);
  }

  if (ai->cnames != NULL) {
    const struct ares_addrinfo_cname *cname = ai->cnames;

    while (cname->next != NULL) {
      cname = cname->next;
    }
    name = cname->name;
  } else {
    name = ai->name;
  }

  if (name != NULL) {
    hostent->h_name = ares_strdup(name);
    if (hostent->h_name == NULL) {
      status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
      goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  status = ares_ai_aliases(ai, &hostent->h_aliases);
  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status =
    ares_ai_addrs(ai, family, (size_t)hostent->h_length, &hostent->h_addr_list);
  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  if (*hostent->h_addr_list == NULL && ai->cnames == NULL) {
    status = ARES_ENODATA;
  }

done:
  if (status != ARES_SUCCESS) {
    ares_free_hostent(hostent);
    return status;
  }

  *host = hostent;
  return ARES_SUCCESS;
}

ares_status_t ares_addrinfo2addrttl(const struct ares_addrinfo *ai, int family,
                                    size_t                req_naddrttls,
                                    struct ares_addrttl  *addrttls,
                                    struct ares_addr6ttl *addr6ttls,
                                    size_t               *naddrttls)
{
  const struct ares_addrinfo_node  *next;
  const struct ares_addrinfo_cname *next_cname;
  int                               cname_ttl = INT_MAX;
  ares_array_t                     *arr       = NULL;
  ares_status_t                     status    = ARES_SUCCESS;
  void                             *dest;
  size_t                            dest_size;
  size_t                            cnt;

  if (family != AF_INET && family != AF_INET6) {
    return ARES_EBADQUERY; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  if (ai == NULL || naddrttls == NULL) {
    return ARES_EBADQUERY; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  if (family == AF_INET && addrttls == NULL) {
    return ARES_EBADQUERY; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  if (family == AF_INET6 && addr6ttls == NULL) {
    return ARES_EBADQUERY; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  if (req_naddrttls == 0) {
    return ARES_EBADQUERY; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  *naddrttls = 0;

  if (family == AF_INET6) {
    dest      = addr6ttls;
    dest_size = sizeof(*addr6ttls);
  } else {
    dest      = addrttls;
    dest_size = sizeof(*addrttls);
  }

  arr = ares_array_create(dest_size, NULL);
  if (arr == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  next_cname = ai->cnames;
  while (next_cname) {
    if (next_cname->ttl < cname_ttl) {
      cname_ttl = next_cname->ttl;
    }
    next_cname = next_cname->next;
  }

  for (next = ai->nodes; next != NULL; next = next->ai_next) {
    int ttl = next->ai_ttl > cname_ttl ? cname_ttl : next->ai_ttl;

    if (next->ai_family != family) {
      continue;
    }

    if (ares_array_len(arr) >= req_naddrttls) {
      break;
    }

    if (family == AF_INET6) {
      struct ares_addr6ttl elem;

      memset(&elem, 0, sizeof(elem));
      elem.ttl = ttl;
      memcpy(&elem.ip6addr, ares_ai_node_addr(next), sizeof(elem.ip6addr));
      status = ares_array_insertdata_last(arr, &elem);
    } else {
      struct ares_addrttl elem;

      memset(&elem, 0, sizeof(elem));
      elem.ttl = ttl;
      memcpy(&elem.ipaddr, ares_ai_node_addr(next), sizeof(elem.ipaddr));
      status = ares_array_insertdata_last(arr, &elem);
    }
    if (status != ARES_SUCCESS) {
      goto done; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  /* At most req_naddrttls members, which is what the caller has room for */
  cnt = ares_array_len(arr);
  if (cnt != 0) {
    memcpy(dest, ares_array_first_const(arr), cnt * dest_size);
  }
  *naddrttls = cnt;

done:
  ares_array_destroy(arr);
  return status;
}
