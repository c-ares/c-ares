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

static size_t hostent_nalias(const struct hostent *host)
{
  size_t i;
  for (i = 0; host->h_aliases != NULL && host->h_aliases[i] != NULL; i++)
    ;

  return i;
}

static size_t ai_nalias(const struct ares_addrinfo *ai)
{
  const struct ares_addrinfo_cname *cname;
  size_t                            i = 0;

  for (cname = ai->cnames; cname != NULL; cname = cname->next) {
    i++;
  }

  return i;
}

static size_t hostent_naddr(const struct hostent *host)
{
  size_t i;
  for (i = 0; host->h_addr_list != NULL && host->h_addr_list[i] != NULL; i++)
    ;

  return i;
}

static size_t ai_naddr(const struct ares_addrinfo *ai, int af)
{
  const struct ares_addrinfo_node *node;
  size_t                           i = 0;

  for (node = ai->nodes; node != NULL; node = node->ai_next) {
    if (af != AF_UNSPEC && af != node->ai_family) {
      continue;
    }
    i++;
  }

  return i;
}

/* Move an existing NULL-terminated pointer list into a newly sized ares_array_t
 * with room for `extra` additional entries plus the trailing NULL terminator.
 * Ownership of existing elements is transferred only after every element is
 * copied, so any failure leaves `*list` intact for cleanup. */
static ares_status_t hostent_ptrlist_to_array(char ***list, size_t existing,
                                              size_t extra, ares_array_t **out)
{
  ares_array_t *arr = NULL;
  size_t        total;
  char        **old_list;
  size_t        i;
  ares_status_t status;

  *out = NULL;

  if (ares_size_t_add_overflow(existing, extra, &total) ||
      ares_size_t_add_overflow(total, 1, &total)) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  arr = ares_array_create(sizeof(char *), ares_free_str_member);
  if (arr == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ares_array_set_size(arr, total);
  if (status != ARES_SUCCESS) {
    ares_array_destroy(arr);
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  old_list = *list;
  for (i = 0; i < existing; i++) {
    char *entry = old_list[i];
    status      = ares_array_insertdata_last(arr, &entry);
    if (status != ARES_SUCCESS) {
      /* Capacity was pre-reserved, so insertion cannot fail. Discard only the
       * temporary backing storage; `*list` still owns all original entries. */
      size_t ignored_count = 0; /* LCOV_EXCL_LINE: DefensiveCoding */
      ares_free(ares_array_finish(arr, &ignored_count));
      return status;            /* LCOV_EXCL_LINE: DefensiveCoding */
    }
  }
  ares_free(old_list);
  *list = NULL;

  *out = arr;
  return ARES_SUCCESS;
}

ares_status_t ares_addrinfo2hostent(const struct ares_addrinfo *ai, int family,
                                    struct hostent **host)
{
  struct ares_addrinfo_node *next;
  ares_array_t              *aliases  = NULL;
  ares_array_t              *addrs    = NULL;
  char                      *entry    = NULL;
  size_t                     naliases = 0;
  size_t                     naddrs   = 0;
  size_t                     ealiases = 0;
  size_t                     eaddrs   = 0;
  size_t                     tmp_cnt  = 0;
  ares_status_t              status;

  if (ai == NULL || host == NULL) {
    return ARES_EBADQUERY; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  /* Use either the host set in the passed in hosts to be filled in, or the
   * first node of the response as the family, since hostent can only
   * represent one family.  We assume getaddrinfo() returned a sorted list if
   * the user requested AF_UNSPEC. */
  if (family == AF_UNSPEC) {
    if (*host != NULL && (*host)->h_addrtype != AF_UNSPEC) {
      family = (*host)->h_addrtype;
    } else if (ai->nodes != NULL) {
      family = ai->nodes->ai_family;
    }
  }

  if (family != AF_INET && family != AF_INET6) {
    return ARES_EBADQUERY; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  if (*host == NULL) {
    *host = ares_malloc_zero(sizeof(**host));
    if (!(*host)) {
      goto enomem; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  (*host)->h_addrtype = (HOSTENT_ADDRTYPE_TYPE)family;
  if (family == AF_INET) {
    (*host)->h_length = sizeof(struct in_addr);
  } else if (family == AF_INET6) {
    (*host)->h_length = sizeof(struct ares_in6_addr);
  }

  if ((*host)->h_name == NULL) {
    if (ai->cnames) {
      const struct ares_addrinfo_cname *cname = ai->cnames;

      while (cname->next != NULL) {
        cname = cname->next;
      }
      (*host)->h_name = ares_strdup(cname->name);
      if ((*host)->h_name == NULL && cname->name) {
        goto enomem; /* LCOV_EXCL_LINE: OutOfMemory */
      }
    } else {
      (*host)->h_name = ares_strdup(ai->name);
      if ((*host)->h_name == NULL && ai->name) {
        goto enomem; /* LCOV_EXCL_LINE: OutOfMemory */
      }
    }
  }

  naliases = ai_nalias(ai);
  ealiases = hostent_nalias(*host);
  status =
    hostent_ptrlist_to_array(&(*host)->h_aliases, ealiases, naliases, &aliases);
  if (status != ARES_SUCCESS) {
    goto enomem; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  if (naliases) {
    const struct ares_addrinfo_cname *cname;
    for (cname = ai->cnames; cname != NULL; cname = cname->next) {
      if (cname->alias == NULL) {
        continue;
      }
      entry = ares_strdup(cname->alias);
      if (entry == NULL) {
        goto enomem; /* LCOV_EXCL_LINE: OutOfMemory */
      }
      status = ares_array_insertdata_last(aliases, &entry);
      if (status != ARES_SUCCESS) {
        goto enomem; /* LCOV_EXCL_LINE: OutOfMemory */
      }
      entry = NULL;
    }
  }

  /* h_aliases is NULL-terminated */
  {
    char *terminator = NULL;
    status           = ares_array_insertdata_last(aliases, &terminator);
  }
  if (status != ARES_SUCCESS) {
    goto enomem; /* LCOV_EXCL_LINE: OutOfMemory */
  }
  (*host)->h_aliases = ares_array_finish(aliases, &tmp_cnt);
  if ((*host)->h_aliases == NULL) {
    goto enomem; /* LCOV_EXCL_LINE: OutOfMemory */
  }
  aliases = NULL;

  naddrs = ai_naddr(ai, family);
  eaddrs = hostent_naddr(*host);
  status =
    hostent_ptrlist_to_array(&(*host)->h_addr_list, eaddrs, naddrs, &addrs);
  if (status != ARES_SUCCESS) {
    goto enomem; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  if (naddrs) {
    for (next = ai->nodes; next != NULL; next = next->ai_next) {
      if (next->ai_family != family) {
        continue;
      }
      entry = ares_malloc_zero((size_t)(*host)->h_length);
      if (entry == NULL) {
        goto enomem; /* LCOV_EXCL_LINE: OutOfMemory */
      }
      if (family == AF_INET6) {
        memcpy(entry,
               &(CARES_INADDR_CAST(const struct sockaddr_in6 *, next->ai_addr)
                   ->sin6_addr),
               (size_t)(*host)->h_length);
      }
      if (family == AF_INET) {
        memcpy(entry,
               &(CARES_INADDR_CAST(const struct sockaddr_in *, next->ai_addr)
                   ->sin_addr),
               (size_t)(*host)->h_length);
      }
      status = ares_array_insertdata_last(addrs, &entry);
      if (status != ARES_SUCCESS) {
        goto enomem; /* LCOV_EXCL_LINE: OutOfMemory */
      }
      entry = NULL;
    }
  }

  /* h_addr_list is NULL-terminated */
  {
    char *terminator = NULL;
    status           = ares_array_insertdata_last(addrs, &terminator);
  }
  if (status != ARES_SUCCESS) {
    goto enomem; /* LCOV_EXCL_LINE: OutOfMemory */
  }
  (*host)->h_addr_list = ares_array_finish(addrs, &tmp_cnt);
  if ((*host)->h_addr_list == NULL) {
    goto enomem; /* LCOV_EXCL_LINE: OutOfMemory */
  }
  addrs = NULL;

  if (naddrs + eaddrs == 0 && naliases + ealiases == 0) {
    ares_free_hostent(*host);
    *host = NULL;
    return ARES_ENODATA;
  }

  return ARES_SUCCESS;

/* LCOV_EXCL_START: OutOfMemory */
enomem:
  ares_free(entry);
  ares_array_destroy(aliases);
  ares_array_destroy(addrs);
  ares_free_hostent(*host);
  *host = NULL;
  return ARES_ENOMEM;
  /* LCOV_EXCL_STOP */
}

ares_status_t ares_addrinfo2addrttl(const struct ares_addrinfo *ai, int family,
                                    size_t                req_naddrttls,
                                    struct ares_addrttl  *addrttls,
                                    struct ares_addr6ttl *addr6ttls,
                                    size_t               *naddrttls)
{
  struct ares_addrinfo_node  *next;
  struct ares_addrinfo_cname *next_cname;
  int                         cname_ttl = INT_MAX;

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

  next_cname = ai->cnames;
  while (next_cname) {
    if (next_cname->ttl < cname_ttl) {
      cname_ttl = next_cname->ttl;
    }
    next_cname = next_cname->next;
  }

  for (next = ai->nodes; next != NULL; next = next->ai_next) {
    if (next->ai_family != family) {
      continue;
    }

    if (*naddrttls >= req_naddrttls) {
      break;
    }

    if (family == AF_INET6) {
      if (next->ai_ttl > cname_ttl) {
        addr6ttls[*naddrttls].ttl = cname_ttl;
      } else {
        addr6ttls[*naddrttls].ttl = next->ai_ttl;
      }

      memcpy(&addr6ttls[*naddrttls].ip6addr,
             &(CARES_INADDR_CAST(const struct sockaddr_in6 *, next->ai_addr)
                 ->sin6_addr),
             sizeof(struct ares_in6_addr));
    } else {
      if (next->ai_ttl > cname_ttl) {
        addrttls[*naddrttls].ttl = cname_ttl;
      } else {
        addrttls[*naddrttls].ttl = next->ai_ttl;
      }
      memcpy(&addrttls[*naddrttls].ipaddr,
             &(CARES_INADDR_CAST(const struct sockaddr_in *, next->ai_addr)
                 ->sin_addr),
             sizeof(struct in_addr));
    }
    (*naddrttls)++;
  }

  return ARES_SUCCESS;
}
