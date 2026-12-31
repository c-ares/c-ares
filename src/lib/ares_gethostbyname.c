/* MIT License
 *
 * Copyright (c) 1998, 2011, 2013 Massachusetts Institute of Technology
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

#include "ares_nameser.h"

#ifdef HAVE_STRINGS_H
#  include <strings.h>
#endif

#include "ares_inet_net_pton.h"

static ares_status_t sort_addrinfo_nodes(struct ares_addrinfo  *result,
                                         const struct apattern *sortlist,
                                         size_t                 nsort);

struct host_query {
  ares_host_callback callback;
  void              *arg;
  ares_channel_t    *channel;
};

static void ares_gethostbyname_callback(void *arg, int status, int timeouts,
                                        struct ares_addrinfo *result)
{
  struct hostent    *hostent  = NULL;
  struct host_query *ghbn_arg = arg;

  if (status == ARES_SUCCESS && ghbn_arg->channel->nsort &&
      ghbn_arg->channel->sortlist != NULL && result != NULL &&
      result->nodes != NULL) {
    sort_addrinfo_nodes(result, ghbn_arg->channel->sortlist,
                        ghbn_arg->channel->nsort);
  }

  if (status == ARES_SUCCESS) {
    status = (int)ares_addrinfo2hostent(result, AF_UNSPEC, &hostent);
  }

  /* addrinfo2hostent will only return ENODATA if there are no addresses _and_
   * no cname/aliases.  However, gethostbyname will return ENODATA even if there
   * is cname/alias data */
  if (status == ARES_SUCCESS && hostent &&
      (!hostent->h_addr_list || !hostent->h_addr_list[0])) {
    status = ARES_ENODATA;
  }

  ghbn_arg->callback(ghbn_arg->arg, status, timeouts, hostent);

  ares_freeaddrinfo(result);
  ares_free(ghbn_arg);
  ares_free_hostent(hostent);
}

void ares_gethostbyname(ares_channel_t *channel, const char *name, int family,
                        ares_host_callback callback, void *arg)
{
  struct ares_addrinfo_hints hints;
  struct host_query         *ghbn_arg;

  if (channel == NULL) {
    return;
  }

  if (!callback) {
    return;
  }

  /* Hold the lock and a deferred-callback region across the whole call, as
   * the other entry points do, including the argument and allocation
   * failures that invoke the callback before any lookup starts: that is what
   * lets ares_destroy() recognize a call from within the callback and ignore
   * it.  See ares_channel_lock_notify(). */
  ares_channel_lock_notify(channel);

  if (ares_channel_refuses_silently(channel)) {
    goto done;
  }

  memset(&hints, 0, sizeof(hints));
  hints.ai_flags  = ARES_AI_CANONNAME;
  hints.ai_family = family;

  ghbn_arg = ares_malloc(sizeof(*ghbn_arg));
  if (!ghbn_arg) {
    callback(arg, ARES_ENOMEM, 0, NULL);
    goto done;
  }

  ghbn_arg->callback = callback;
  ghbn_arg->arg      = arg;
  ghbn_arg->channel  = channel;

  /* ares_getaddrinfo() takes the (recursive) channel lock and opens a nested
   * region of its own. */
  ares_getaddrinfo(channel, name, NULL, &hints, ares_gethostbyname_callback,
                   ghbn_arg);

done:
  ares_channel_unlock_notify(channel);
}

struct sortlist_elem {
  struct ares_addrinfo_node *node;
  size_t                     sort_idx;
  size_t                     orig_idx;
};

static int sortlist_elem_cmp(const void *arg1, const void *arg2)
{
  const struct sortlist_elem *elem1 = arg1;
  const struct sortlist_elem *elem2 = arg2;

  if (elem1->sort_idx < elem2->sort_idx) {
    return -1;
  }
  if (elem1->sort_idx > elem2->sort_idx) {
    return 1;
  }
  if (elem1->orig_idx < elem2->orig_idx) {
    return -1;
  }
  if (elem1->orig_idx > elem2->orig_idx) {
    return 1;
  }
  return 0; /* LCOV_EXCL_LINE: DefensiveCoding */
}

/* Find the first entry in sortlist which matches addr.  Return nsort
 * if none of them match.
 */
static size_t sortlist_find_index(const struct ares_addr *addr,
                                  ares_buf_t *patbuf, size_t nsort)
{
  size_t i;

  if (ares_buf_set_position(patbuf, 0) != ARES_SUCCESS) {
    return nsort; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  for (i = 0; i < nsort; i++) {
    struct apattern pat;

    if (ares_buf_fetch_bytes(patbuf, (unsigned char *)&pat, sizeof(pat)) !=
        ARES_SUCCESS) {
      break; /* LCOV_EXCL_LINE: DefensiveCoding */
    }

    if (pat.addr.family != addr->family) {
      continue;
    }

    if (ares_subnet_match(addr, &pat.addr, pat.mask)) {
      return i;
    }
  }

  return nsort;
}

static ares_bool_t
  addrinfo_node_to_ares_addr(const struct ares_addrinfo_node *node,
                             struct ares_addr                *aaddr)
{
  memset(aaddr, 0, sizeof(*aaddr));

  if (node == NULL || node->ai_addr == NULL) {
    return ARES_FALSE; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  if (node->ai_family == AF_INET) {
    aaddr->family = AF_INET;
    memcpy(
      &aaddr->addr.addr4,
      &(CARES_INADDR_CAST(const struct sockaddr_in *, node->ai_addr)->sin_addr),
      sizeof(aaddr->addr.addr4));
    return ARES_TRUE;
  }

  if (node->ai_family == AF_INET6) {
    aaddr->family = AF_INET6;
    memcpy(&aaddr->addr.addr6,
           &(CARES_INADDR_CAST(const struct sockaddr_in6 *, node->ai_addr)
               ->sin6_addr),
           sizeof(aaddr->addr.addr6));
    return ARES_TRUE;
  }

  return ARES_FALSE; /* LCOV_EXCL_LINE: DefensiveCoding */
}

/* Sort the nodes matching the selected family in ascending order of
 * corresponding sortlist indices, with unmatched addresses placed last while
 * preserving original order on ties.  Leaves result->nodes unchanged if no
 * sorting is needed or on allocation failure.
 */
static ares_status_t sort_addrinfo_nodes(struct ares_addrinfo  *result,
                                         const struct apattern *sortlist,
                                         size_t                 nsort)
{
  ares_status_t              status = ARES_SUCCESS;
  int                        family;
  size_t                     nelem = 0;
  size_t                     sortlist_bytes;
  size_t                     i;
  ares_buf_t                *patbuf      = NULL;
  ares_array_t              *elems       = NULL;
  struct ares_addrinfo_node *cur         = NULL;
  struct ares_addrinfo_node *sorted_head = NULL;
  struct ares_addrinfo_node *sorted_tail = NULL;
  struct ares_addrinfo_node *other_head  = NULL;
  struct ares_addrinfo_node *other_tail  = NULL;

  if (result == NULL || result->nodes == NULL || sortlist == NULL ||
      nsort == 0) {
    return ARES_SUCCESS; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  /* ares_addrinfo2hostent(result, AF_UNSPEC, ...) picks the family of the
   * first node, since a hostent holds only a single address family. */
  family = result->nodes->ai_family;
  if (family != AF_INET && family != AF_INET6) {
    return ARES_SUCCESS; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  for (cur = result->nodes; cur != NULL; cur = cur->ai_next) {
    if (cur->ai_family == family) {
      nelem++;
    }
  }

  if (nelem < 2) {
    return ARES_SUCCESS;
  }

  if (ares_size_t_mul_overflow(nsort, sizeof(*sortlist), &sortlist_bytes)) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  patbuf =
    ares_buf_create_const((const unsigned char *)sortlist, sortlist_bytes);
  if (patbuf == NULL) {
    status = ARES_ENOMEM;
    goto done;
  }

  elems = ares_array_create(sizeof(struct sortlist_elem), NULL);
  if (elems == NULL) {
    status = ARES_ENOMEM;
    goto done;
  }

  status = ares_array_set_size(elems, nelem);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  i = 0;
  for (cur = result->nodes; cur != NULL; cur = cur->ai_next) {
    struct sortlist_elem *elem = NULL;
    struct ares_addr      aaddr;

    if (cur->ai_family != family) {
      continue;
    }

    status = ares_array_insert_last((void **)&elem, elems);
    if (status != ARES_SUCCESS) {
      goto done; /* LCOV_EXCL_LINE: DefensiveCoding */
    }

    elem->node     = cur;
    elem->orig_idx = i++;
    if (addrinfo_node_to_ares_addr(cur, &aaddr)) {
      elem->sort_idx = sortlist_find_index(&aaddr, patbuf, nsort);
    } else {
      elem->sort_idx = nsort; /* LCOV_EXCL_LINE: DefensiveCoding */
    }
  }

  status = ares_array_sort(elems, sortlist_elem_cmp);
  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  /* Keep non-matching-family nodes attached after the sorted ones so
   * ares_freeaddrinfo() continues to own and free every node. */
  cur = result->nodes;
  while (cur != NULL) {
    struct ares_addrinfo_node *next = cur->ai_next;

    if (cur->ai_family != family) {
      cur->ai_next = NULL;
      if (other_tail == NULL) {
        other_head = cur;
      } else {
        other_tail->ai_next = cur;
      }
      other_tail = cur;
    }
    cur = next;
  }

  for (i = 0; i < nelem; i++) {
    const struct sortlist_elem *elem =
      (const struct sortlist_elem *)ares_array_at_const(elems, i);
    struct ares_addrinfo_node *node;

    if (elem == NULL) {
      continue; /* LCOV_EXCL_LINE: DefensiveCoding */
    }

    node          = elem->node;
    node->ai_next = NULL;
    if (sorted_tail == NULL) {
      sorted_head = node;
    } else {
      sorted_tail->ai_next = node;
    }
    sorted_tail = node;
  }

  if (sorted_tail != NULL) {
    sorted_tail->ai_next = other_head;
  }
  result->nodes = sorted_head;

done:
  ares_array_destroy(elems);
  ares_buf_destroy(patbuf);
  return status;
}

/* I really have no idea why this is exposed as a public function, but since
 * it is, we can't kill this legacy function. */
static ares_status_t ares_gethostbyname_file_int(ares_channel_t *channel,
                                                 const char *name, int family,
                                                 struct hostent **host)
{
  const ares_hosts_entry_t *entry = NULL;
  ares_status_t             status;
  struct ares_addrinfo      *ai = NULL;
  struct ares_addrinfo_hints hints;
  ares_bool_t                is_onion     = ARES_FALSE;
  ares_bool_t                is_localhost = ARES_FALSE;

  /* We only take the channel to ensure that ares_init() been called. */
  if (channel == NULL || name == NULL || host == NULL) {
    /* Anything will do, really.  This seems fine, and is consistent with
       other error cases. */
    if (host != NULL) {
      *host = NULL;
    }
    return ARES_ENOTFOUND;
  }

  *host = NULL;

  /* Per RFC 7686, reject queries for ".onion" domain names with NXDOMAIN. */
  status = ares_is_onion_domain(name, &is_onion);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }
  if (is_onion) {
    return ARES_ENOTFOUND;
  }

  status = ares_is_localhost(name, &is_localhost);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  memset(&hints, 0, sizeof(hints));
  hints.ai_family = family;
  hints.ai_flags  = ARES_AI_CANONNAME;
  ai              = ares_malloc_zero(sizeof(*ai));
  if (ai == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ares_hosts_search_host(channel, ARES_FALSE, name, &entry);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  status = ares_hosts_entry_to_addrinfo(entry, name, family, 0, ARES_TRUE, ai);

done:
  /* RFC6761 section 6.3 #3: keep only loopback hosts entries for localhost,
   * then synthesize any missing family, even if reading the hosts file failed.
   * Do not ignore allocation failures. */
  if (status != ARES_ENOMEM && is_localhost) {
    status = ares_addrinfo_localhost(name, 0, &hints, ai);
  }
  if (status == ARES_SUCCESS) {
    status = ares_addrinfo2hostent(ai, family, host);
  }
  ares_freeaddrinfo(ai);
  return status;
}

int ares_gethostbyname_file(ares_channel_t *channel, const char *name,
                            int family, struct hostent **host)
{
  ares_status_t status;
  if (channel == NULL) {
    if (host != NULL) {
      *host = NULL;
    }
    return ARES_ENOTFOUND;
  }

  ares_channel_lock(channel);
  status = ares_gethostbyname_file_int(channel, name, family, host);
  ares_channel_unlock(channel);
  return (int)status;
}
