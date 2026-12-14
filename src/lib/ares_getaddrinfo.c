/* MIT License
 *
 * Copyright (c) 1998, 2011, 2013 Massachusetts Institute of Technology
 * Copyright (c) 2017 Christian Ammer
 * Copyright (c) 2019 Andrew Selivanov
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

#ifdef HAVE_GETSERVBYNAME_R
#  if !defined(GETSERVBYNAME_R_ARGS) || (GETSERVBYNAME_R_ARGS < 4) || \
    (GETSERVBYNAME_R_ARGS > 6)
#    error "you MUST specify a valid number of arguments for getservbyname_r"
#  endif
#endif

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
#include <assert.h>

#ifdef HAVE_LIMITS_H
#  include <limits.h>
#endif

#include "ares_dns.h"

struct host_query {
  ares_channel_t            *channel;
  /* The request for this lookup.  It owns this structure: its callback,
   * hquery_deliver(), frees it. */
  ares_request_t            *request;
  char                      *name;
  unsigned short             port; /* in host order */
  ares_addrinfo_callback     callback;
  void                      *arg;
  struct ares_addrinfo_hints hints;
  int    sent_family; /* this family is what was is being used */
  size_t timeouts;    /* number of timeouts we saw for this request */
  char  *lookups; /* Duplicate memory from channel because of ares_reinit() */
  const char *remaining_lookups; /* types of lookup we need to perform ("fb" by
                                    default, file and dns respectively) */

  /* Search order for names */
  ares_array_t *names;
  size_t        next_name_idx;     /* next name index being attempted */

  struct ares_addrinfo *ai;        /* store results between lookups */

  size_t                remaining; /* number of DNS answers waiting for */

  /* Track nodata responses to possibly override final result */
  size_t                nodata_cnt;

  /* Whether name is a localhost name (RFC 6761 section 6.3) */
  ares_bool_t           is_localhost;
};

static const struct ares_addrinfo_hints default_hints = {
  0,         /* ai_flags */
  AF_UNSPEC, /* ai_family */
  0,         /* ai_socktype */
  0,         /* ai_protocol */
};

/* forward declarations */
static ares_bool_t next_dns_lookup(struct host_query *hquery);

/* Allocate a new cname entry and append it to the list.  *tail must point at
 * the last entry of *head, or be NULL when the list is empty; it is updated to
 * the new entry, so each append is O(1). */
struct ares_addrinfo_cname *
  ares_append_addrinfo_cname(struct ares_addrinfo_cname **head,
                             struct ares_addrinfo_cname **tail)
{
  struct ares_addrinfo_cname *cname = ares_malloc_zero(sizeof(*cname));

  if (cname == NULL) {
    return NULL; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  if (*tail == NULL) {
    *head = cname;
  } else {
    (*tail)->next = cname;
  }

  *tail = cname;
  return cname;
}

void ares_addrinfo_cat_cnames(struct ares_addrinfo_cname **head,
                              struct ares_addrinfo_cname  *tail)
{
  struct ares_addrinfo_cname *last = *head;
  if (!last) {
    *head = tail;
    return;
  }

  while (last->next) {
    last = last->next;
  }

  last->next = tail;
}

/* Allocate a new addrinfo node and append it to the list.  *tail must point
 * at the last node of *head whenever *head is non-NULL; it is updated to the
 * new node, so each append is O(1). */
struct ares_addrinfo_node *
  ares_append_addrinfo_node(struct ares_addrinfo_node **head,
                            struct ares_addrinfo_node **tail)
{
  struct ares_addrinfo_node *node = ares_malloc_zero(sizeof(*node));

  if (node == NULL) {
    return NULL; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  if (*head == NULL) {
    *head = node;
  } else {
    (*tail)->ai_next = node;
  }

  *tail = node;
  return node;
}

void ares_addrinfo_cat_nodes(struct ares_addrinfo_node **head,
                             struct ares_addrinfo_node  *tail)
{
  struct ares_addrinfo_node *last = *head;
  if (!last) {
    *head = tail;
    return;
  }

  while (last->ai_next) {
    last = last->ai_next;
  }

  last->ai_next = tail;
}

/* Resolve service name into port number given in host byte order.
 * If not resolved, return 0.
 */
static unsigned short lookup_service(const char *service, int flags)
{
  const char     *proto;
  struct servent *sep;
#ifdef HAVE_GETSERVBYNAME_R
  struct servent se;
  char           tmpbuf[4096];
#endif

  if (service) {
    if (flags & ARES_NI_UDP) {
      proto = "udp";
    } else if (flags & ARES_NI_SCTP) {
      proto = "sctp";
    } else if (flags & ARES_NI_DCCP) {
      proto = "dccp";
    } else {
      proto = "tcp";
    }
#ifdef HAVE_GETSERVBYNAME_R
    memset(&se, 0, sizeof(se));
    sep = &se;
    memset(tmpbuf, 0, sizeof(tmpbuf));
#  if GETSERVBYNAME_R_ARGS == 6
    if (getservbyname_r(service, proto, &se, (void *)tmpbuf, sizeof(tmpbuf),
                        &sep) != 0) {
      sep = NULL; /* LCOV_EXCL_LINE: buffer large so this never fails */
    }
#  elif GETSERVBYNAME_R_ARGS == 5
    sep = getservbyname_r(service, proto, &se, (void *)tmpbuf, sizeof(tmpbuf));
#  elif GETSERVBYNAME_R_ARGS == 4
    if (getservbyname_r(service, proto, &se, (void *)tmpbuf) != 0) {
      sep = NULL;
    }
#  else
    /* Lets just hope the OS uses TLS! */
    sep = getservbyname(service, proto);
#  endif
#else
    /* Lets just hope the OS uses TLS! */
#  if (defined(NETWARE) && !defined(__NOVELL_LIBC__))
    sep = getservbyname(service, (char *)proto);
#  else
    sep = getservbyname(service, proto);
#  endif
#endif
    return (sep ? ntohs((unsigned short)sep->s_port) : 0);
  }
  return 0;
}

/* Resolve service name into port number given in host byte order, looking in
 * the services database of the protocol the hints ask for: "udp" for
 * SOCK_DGRAM or IPPROTO_UDP, otherwise "tcp".  A datagram request still falls
 * back to "tcp", so a name that resolved before keeps resolving.  Per POSIX
 * getaddrinfo(), a socket type and protocol of zero accept any type, so then
 * "udp" is tried after "tcp".
 * If not resolved, return 0.
 */
static unsigned short
  lookup_service_hints(const char                       *service,
                       const struct ares_addrinfo_hints *hints)
{
  unsigned short port;

  if (hints->ai_socktype == SOCK_DGRAM || hints->ai_protocol == IPPROTO_UDP) {
    port = lookup_service(service, ARES_NI_UDP);
    if (!port) {
      port = lookup_service(service, 0);
    }
    return port;
  }

  port = lookup_service(service, 0);
  if (!port && hints->ai_socktype == 0 && hints->ai_protocol == 0) {
    port = lookup_service(service, ARES_NI_UDP);
  }
  return port;
}

/* If the name looks like an IP address, fake up a host entry in ai, set
 * *status to the outcome and return true.  Otherwise return false.
 */
static ares_bool_t fake_addrinfo(const char *name, unsigned short port,
                                 const struct ares_addrinfo_hints *hints,
                                 struct ares_addrinfo             *ai,
                                 ares_status_t                    *status)
{
  struct ares_addrinfo_cname *cname;
  ares_bool_t                 result    = ARES_FALSE;
  int                         family    = hints->ai_family;
  struct ares_addrinfo_cname *cnametail = NULL;
  struct ares_addrinfo_node  *tail      = NULL;

  *status = ARES_SUCCESS;

  if (name == NULL) {
    return ARES_FALSE; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  if (family == AF_INET || family == AF_INET6 || family == AF_UNSPEC) {
    /* It only looks like an IP address if it's all numbers and dots. */
    size_t      numdots = 0;
    ares_bool_t valid   = ARES_TRUE;
    const char *p;
    for (p = name; *p; ARES_UNSAFE_BUFFERS(p++)) {
      if (!ares_isdigit(*p) && *p != '.') {
        valid = ARES_FALSE;
        break;
      } else if (*p == '.') {
        numdots++;
      }
    }

    /* if we don't have 3 dots, it is illegal
     * (although inet_pton doesn't think so).
     */
    if (numdots != 3 || !valid) {
      result = ARES_FALSE;
    } else {
      struct in_addr addr4;
      result =
        ares_inet_pton(AF_INET, name, &addr4) < 1 ? ARES_FALSE : ARES_TRUE;
      if (result && family == AF_INET6) {
        /* The name is an address literal, so there is nothing to look up, but
         * an IPv4 address is not an answer to a request for AF_INET6.  The
         * AF_INET6 block below is already restricted to the families that
         * accept it, and ares_getaddrinfo(3) documents ai_family as the
         * family to return, with AF_UNSPEC the only value that takes both.
         * Appending the node below would hand back a struct sockaddr_in to a
         * caller that asked for AF_INET6 only.  ARES_ENODATA matches what a
         * name with only A records returns for the same request. */
        *status = ARES_ENODATA;
        return ARES_TRUE;
      }
      if (result) {
        *status =
          ares_append_ai_node(AF_INET, port, 0, &addr4, &ai->nodes, &tail);
        if (*status != ARES_SUCCESS) {
          return ARES_TRUE; /* LCOV_EXCL_LINE: OutOfMemory */
        }
      }
    }
  }

  if (!result && (family == AF_INET6 || family == AF_UNSPEC)) {
    struct ares_in6_addr addr6;
    result =
      ares_inet_pton(AF_INET6, name, &addr6) < 1 ? ARES_FALSE : ARES_TRUE;
    if (result) {
      *status =
        ares_append_ai_node(AF_INET6, port, 0, &addr6, &ai->nodes, &tail);
      if (*status != ARES_SUCCESS) {
        return ARES_TRUE; /* LCOV_EXCL_LINE: OutOfMemory */
      }
    }
  }

  if (!result) {
    return ARES_FALSE;
  }

  if (hints->ai_flags & ARES_AI_CANONNAME) {
    cname = ares_append_addrinfo_cname(&ai->cnames, &cnametail);
    if (!cname) {
      *status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
      return ARES_TRUE;      /* LCOV_EXCL_LINE: OutOfMemory */
    }

    /* Duplicate the name, to avoid a constness violation. */
    cname->name = ares_strdup(name);
    if (!cname->name) {
      *status = ARES_ENOMEM;
      return ARES_TRUE;
    }
  }

  ai->nodes->ai_socktype = hints->ai_socktype;
  ai->nodes->ai_protocol = hints->ai_protocol;

  return ARES_TRUE;
}

/* The request's callback.  Hands the result to the application and frees the
 * lookup.  Runs exactly once: when the lookup ends, is cancelled or is
 * refused, or inline if its request could not be allocated. */
static void hquery_deliver(void *arg, ares_status_t status, size_t timeouts,
                           const ares_dns_record_t *dnsrec)
{
  struct host_query *hquery = arg;

  (void)timeouts; /* Counted in hquery across all its queries */
  (void)dnsrec;

  if (status != ARES_SUCCESS) {
    /* Clean up what we have collected by so far. */
    ares_freeaddrinfo(hquery->ai);
    hquery->ai = NULL;
  }

  /* On success the application takes over hquery->ai */
  hquery->callback(hquery->arg, (int)status, (int)hquery->timeouts, hquery->ai);

  ares_array_destroy(hquery->names);
  ares_free(hquery->name);
  ares_free(hquery->lookups);
  ares_free(hquery);
}

/* End a lookup that went through the lookup sources */
static void end_hquery(struct host_query *hquery, ares_status_t status)
{
  struct ares_addrinfo_node  sentinel;
  struct ares_addrinfo_node *next;

  /* The callback runs later, at the outermost flush, so it still sees the
   * sorting below.  Ending the request first means it is no longer pending
   * while sorting runs the application's socket functions: an ares_cancel()
   * from one of them leaves this answer its result, see ares_cancel(3). */
  ares_request_complete(hquery->request, status, 0, NULL);

  if (status != ARES_SUCCESS) {
    return;
  }

  /* If sorting fails, the order is left unchanged and the lookup still
   * succeeds. */
  if (!(hquery->hints.ai_flags & ARES_AI_NOSORT) && hquery->ai->nodes) {
    sentinel.ai_next = hquery->ai->nodes;
    ares_sortaddrinfo(hquery->channel, &sentinel);
    hquery->ai->nodes = sentinel.ai_next;
  }

  for (next = hquery->ai->nodes; next != NULL; next = next->ai_next) {
    next->ai_socktype = hquery->hints.ai_socktype;
    next->ai_protocol = hquery->hints.ai_protocol;
  }
}

ares_status_t ares_is_localhost(const char *name, ares_bool_t *is_localhost)
{
  if (is_localhost == NULL) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  *is_localhost = ARES_FALSE;

  if (name == NULL) {
    return ARES_SUCCESS;
  }

  /* An escape can change how the name splits into labels, e.g. "\108ocalhost"
   * is sent as "localhost" while "x\.localhost" is the single label
   * "x.localhost".  So a name with an escape is judged only by its decoded
   * form. */
  if (ares_strchr(name, '\\') != NULL) {
    return ares_dns_name_in_tld(name, "localhost", ARES_TRUE, is_localhost);
  }

  /* RFC 6761 section 6.3: "localhost." and names within ".localhost." are
   * localhost names.  Accept them with or without the trailing root dot. */
  if (ares_strcaseeq(name, "localhost") || ares_strcaseeq(name, "localhost.") ||
      ares_str_caseendswith(name, ".localhost") ||
      ares_str_caseendswith(name, ".localhost.")) {
    *is_localhost = ARES_TRUE;
  }

  return ARES_SUCCESS;
}

static ares_status_t file_lookup(struct host_query *hquery)
{
  const ares_hosts_entry_t *entry = NULL;
  ares_status_t             status;

  /* ".onion" names (RFC 7686) were already refused by ares_getaddrinfo_int()
   * and never get this far. */
  status = ares_hosts_search_host(
    hquery->channel,
    (hquery->hints.ai_flags & ARES_AI_ENVHOSTS) ? ARES_TRUE : ARES_FALSE,
    hquery->name, &entry);

  if (status != ARES_SUCCESS) {
    goto done;
  }

  status = ares_hosts_entry_to_addrinfo(
    entry, hquery->name, hquery->hints.ai_family, hquery->port,
    (hquery->hints.ai_flags & ARES_AI_CANONNAME) ? ARES_TRUE : ARES_FALSE,
    hquery->ai);

  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: OutOfMemory */
  }


done:
  /* RFC6761 section 6.3 #3 requires loopback addresses for localhost names.
   * Preserve valid hosts entries, discard non-loopback addresses and fill in
   * missing families. Ignore hosts-file errors except allocation failures. */
  if (status != ARES_ENOMEM && hquery->is_localhost) {
    return ares_addrinfo_localhost(hquery->name, hquery->port, &hquery->hints,
                                   hquery->ai);
  }
  return status;
}

static void next_lookup(struct host_query *hquery, ares_status_t status)
{
  ares_status_t fstatus;

  switch (*hquery->remaining_lookups) {
    case 'b':
      /* RFC6761 section 6.3 #3 says "Name resolution APIs SHOULD NOT send
       * queries for localhost names to their configured caching DNS
       * server(s)."
       * Otherwise, DNS lookup. */
      if (!hquery->is_localhost && next_dns_lookup(hquery)) {
        break;
      }

      ARES_UNSAFE_BUFFERS(hquery->remaining_lookups++);
      next_lookup(hquery, status);
      break;

    case 'f':
      /* Host file lookup.  Out of memory is not "not found", so it ends the
       * query instead of moving on to the next lookup source. */
      fstatus = file_lookup(hquery);
      if (fstatus == ARES_SUCCESS || fstatus == ARES_ENOMEM) {
        end_hquery(hquery, fstatus);
        break;
      }
      ARES_UNSAFE_BUFFERS(hquery->remaining_lookups++);
      next_lookup(hquery, status);
      break;
    default:
      /* No lookup left */
      end_hquery(hquery, status);
      break;
  }
}

/* Stop retrying the other address family's query, if it is still
 * outstanding.  The request owns it, and the query that just ended is no
 * longer among its queries. */
static void terminate_retries(const struct host_query *hquery)
{
  ares_llist_node_t *node;

  for (node = ares_llist_node_first(hquery->request->queries); node != NULL;
       node = ares_llist_node_next(node)) {
    ares_query_t *query = ares_llist_node_val(node);
    query->no_retries   = ARES_TRUE;
  }
}

static ares_bool_t ai_has_ipv4(struct ares_addrinfo *ai)
{
  struct ares_addrinfo_node *node;

  for (node = ai->nodes; node != NULL; node = node->ai_next) {
    if (node->ai_family == AF_INET) {
      return ARES_TRUE;
    }
  }
  return ARES_FALSE;
}

/* Continuation of one of the lookup's A or AAAA queries */
static void host_callback(void *arg, ares_status_t status, size_t timeouts,
                          ares_dns_record_t *dnsrec)
{
  struct host_query *hquery         = (struct host_query *)arg;
  ares_status_t      addinfostatus  = ARES_SUCCESS;
  hquery->timeouts                 += timeouts;
  hquery->remaining--;

  status = ares_query_reply_status(status, dnsrec);
  if (status == ARES_SUCCESS) {
    addinfostatus =
      ares_parse_into_addrinfo(dnsrec, ARES_TRUE, hquery->port, hquery->ai);

    /* We sent out ipv4 and ipv6 requests simultaneously.  If we got a
     * successful ipv4 response, we want to go ahead and tell the ipv6 request
     * that if it fails or times out to not try again since we have the data
     * we need.
     *
     * Our initial implementation of this would terminate retries if we got any
     * successful response (ipv4 _or_ ipv6).  But we did get some user-reported
     * issues with this that had bad system configs and odd behavior:
     *  https://github.com/alpinelinux/docker-alpine/issues/366
     *
     * Essentially the ipv6 query succeeded but the ipv4 query failed or timed
     * out, and so we only returned the ipv6 address, but the host couldn't
     * use ipv6.  If we continued to allow ipv4 retries it would have found a
     * server that worked and returned both address classes (this is clearly
     * unexpected behavior).
     *
     * At some point down the road if ipv6 actually becomes required and
     * reliable we can drop this ipv4 check.
     */
    if (addinfostatus == ARES_SUCCESS && ai_has_ipv4(hquery->ai)) {
      terminate_retries(hquery);
    }
  }

  /* ares_cancel() and ares_destroy() end the request directly, and with it
   * every query it owns, so no query ends with their status. */
  if (!hquery->remaining) {
    if (addinfostatus != ARES_SUCCESS && addinfostatus != ARES_ENODATA) {
      /* error in parsing result e.g. no memory */
      if (addinfostatus == ARES_EBADRESP && hquery->ai->nodes) {
        /* We got a bad response from server, but at least one query
         * ended with ARES_SUCCESS */
        end_hquery(hquery, ARES_SUCCESS);
      } else {
        end_hquery(hquery, addinfostatus);
      }
    } else if (hquery->ai->nodes) {
      /* at least one query ended with ARES_SUCCESS */
      end_hquery(hquery, ARES_SUCCESS);
    } else if (status == ARES_ENOTFOUND || status == ARES_ENODATA ||
               addinfostatus == ARES_ENODATA) {
      if (status == ARES_ENODATA || addinfostatus == ARES_ENODATA) {
        hquery->nodata_cnt++;
      }
      next_lookup(hquery, hquery->nodata_cnt ? ARES_ENODATA : status);
    } else if ((status == ARES_ESERVFAIL || status == ARES_EREFUSED) &&
               ares_name_label_cnt(ares_array_at_str(
                 hquery->names, hquery->next_name_idx - 1)) == 1) {
      /* Issue #852, systemd-resolved may return SERVFAIL or REFUSED on a
       * single label domain name. */
      next_lookup(hquery, hquery->nodata_cnt ? ARES_ENODATA : status);
    } else {
      end_hquery(hquery, status);
    }
  }

  /* at this point we keep on waiting for the next query to finish */
  ares_dns_record_destroy(dnsrec);
}

/* Per POSIX getaddrinfo(), when no node/hostname is provided the returned
 * addresses are synthesized from the service: the wildcard address when
 * ARES_AI_PASSIVE is set (suitable for bind()ing a listening socket),
 * otherwise the loopback address (suitable for connect()ing to a peer on the
 * local host). */
static ares_status_t
  ares_append_nulladdr(unsigned short                    port,
                       const struct ares_addrinfo_hints *hints,
                       struct ares_addrinfo             *ai)
{
  int                        family  = hints->ai_family;
  ares_bool_t                passive = ARES_FALSE;
  ares_status_t              status;
  struct ares_addrinfo_node *node;
  struct ares_addrinfo_node *tail = NULL;

  if (hints->ai_flags & ARES_AI_PASSIVE) {
    passive = ARES_TRUE;
  }

  if (family == AF_INET6 || family == AF_UNSPEC) {
    struct ares_in6_addr addr6;
    memset(&addr6, 0, sizeof(addr6)); /* wildcard "::" */
    if (!passive) {
      ares_inet_pton(AF_INET6, "::1", &addr6);
    }
    status = ares_append_ai_node(AF_INET6, port, 0, &addr6, &ai->nodes, &tail);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  if (family == AF_INET || family == AF_UNSPEC) {
    struct in_addr addr4;
    memset(&addr4, 0, sizeof(addr4)); /* wildcard "0.0.0.0" */
    if (!passive) {
      ares_inet_pton(AF_INET, "127.0.0.1", &addr4);
    }
    status = ares_append_ai_node(AF_INET, port, 0, &addr4, &ai->nodes, &tail);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  for (node = ai->nodes; node != NULL; node = node->ai_next) {
    node->ai_socktype = hints->ai_socktype;
    node->ai_protocol = hints->ai_protocol;
  }

  return ARES_SUCCESS;
}

static void ares_getaddrinfo_int(ares_channel_t *channel, const char *name,
                                 const char                       *service,
                                 const struct ares_addrinfo_hints *hints,
                                 ares_addrinfo_callback callback, void *arg)
{
  struct host_query *hquery;
  unsigned short     port = 0;
  int                family;
  ares_status_t      status;
  ares_bool_t        is_onion = ARES_FALSE;

  /* Nothing would free hquery */
  if (ares_channel_refuses_silently(channel)) {
    return;
  }

  if (!hints) {
    hints = &default_hints;
  }

  /* Part of allocating the request: on failure it is reported inline, before
   * any channel state changes, as ares_getaddrinfo(3) documents. */
  hquery = ares_malloc_zero(sizeof(*hquery));
  if (!hquery) {
    callback(arg, ARES_ENOMEM, 0, NULL);
    return;
  }

  hquery->channel     = channel;
  hquery->hints       = *hints;
  hquery->sent_family = -1; /* nothing is sent yet */
  hquery->callback    = callback;
  hquery->arg         = arg;

  /* From here on the request owns hquery, and every outcome, including the
   * input errors below, is delivered through the completion list. */
  if (ares_request_start(channel, hquery_deliver, hquery, &hquery->request) !=
      ARES_SUCCESS) {
    return;
  }

  family = hints->ai_family;

  /* Right now we only know how to look up Internet addresses
     and unspec means try both basically. */
  if (family != AF_INET && family != AF_INET6 && family != AF_UNSPEC) {
    status = ARES_ENOTIMP;
    goto done;
  }

  /* POSIX getaddrinfo() requires that at least one of node (name) or service
   * be provided. */
  if (name == NULL && service == NULL) {
    status = ARES_ENOTFOUND;
    goto done;
  }

  /* Per RFC 7686, reject queries for ".onion" domain names with NXDOMAIN. */
  status = ares_is_onion_domain(name, &is_onion);
  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: OutOfMemory */
  }
  if (is_onion) {
    status = ARES_ENOTFOUND;
    goto done;
  }

  if (service) {
    /* A port number is used as it is and never looked up in a services
     * database, as glibc does: Windows getservbyname() matches a numeric
     * string against the ports it lists, in network byte order, so "56070"
     * would come back as 1755 (#1374). */
    if (!ares_parse_port(service, &port, ARES_TRUE)) {
      if ((hints->ai_flags & ARES_AI_NUMERICSERV) || ares_str_isnum(service)) {
        status = ARES_ESERVICE;
        goto done;
      }
      port = lookup_service_hints(service, hints);
      if (!port) {
        status = ARES_ESERVICE;
        goto done;
      }
    }
  }
  hquery->port = port;

  hquery->ai = ares_malloc_zero(sizeof(*hquery->ai));
  if (!hquery->ai) {
    status = ARES_ENOMEM;
    goto done;
  }

  /* No node/hostname was provided (service-only lookup): synthesize wildcard
   * or loopback addresses from the resolved port instead of issuing a query. */
  if (name == NULL) {
    status = ares_append_nulladdr(port, hints, hquery->ai);
    goto done;
  }

  if (fake_addrinfo(name, port, hints, hquery->ai, &status)) {
    goto done;
  }

  /* RFC 3493 section 6.1: with AI_NUMERICHOST a non-NULL name must be a
   * numeric host address string, otherwise EAI_NONAME (ARES_ENOTFOUND), and
   * no name resolution (hosts file or DNS) may be invoked. */
  if (hints->ai_flags & ARES_AI_NUMERICHOST) {
    status = ARES_ENOTFOUND;
    goto done;
  }

  hquery->name = ares_strdup(name);
  if (hquery->name == NULL) {
    status = ARES_ENOMEM;
    goto done;
  }

  status = ares_is_localhost(name, &hquery->is_localhost);
  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ares_search_name_list(channel, name, &hquery->names);
  if (status != ARES_SUCCESS) {
    goto done;
  }
  hquery->next_name_idx = 0;


  hquery->lookups = ares_strdup(channel->lookups);
  if (hquery->lookups == NULL) {
    status = ARES_ENOMEM;
    goto done;
  }
  hquery->remaining_lookups = hquery->lookups;

  /* Start performing lookups according to channel->lookups. */
  next_lookup(hquery, ARES_ENOTFOUND /* initial error code */);
  return;

done:
  /* Answered without a lookup, or failed before one */
  ares_request_complete(hquery->request, status, 0, NULL);
}

void ares_getaddrinfo(ares_channel_t *channel, const char *name,
                      const char                       *service,
                      const struct ares_addrinfo_hints *hints,
                      ares_addrinfo_callback callback, void *arg)
{
  if (channel == NULL) {
    return;
  }
  ares_channel_lock_notify(channel);
  ares_getaddrinfo_int(channel, name, service, hints, callback, arg);
  ares_channel_unlock_notify(channel);
}

static ares_bool_t next_dns_lookup(struct host_query *hquery)
{
  const char *name = NULL;

  if (hquery->next_name_idx >= ares_array_len(hquery->names)) {
    return ARES_FALSE;
  }

  name = ares_array_at_str(hquery->names, hquery->next_name_idx++);

  /* The continuations run later, from ares_channel_t.steps, and the request's
   * callback, which frees hquery, from the completion list.  So hquery stays
   * valid here whatever the queries do, even if one ends the request. */
  switch (hquery->hints.ai_family) {
    case AF_INET:
      hquery->remaining += 1;
      ares_request_query(hquery->request, name, ARES_CLASS_IN, ARES_REC_TYPE_A,
                         host_callback, hquery);
      break;
    case AF_INET6:
      hquery->remaining += 1;
      ares_request_query(hquery->request, name, ARES_CLASS_IN,
                         ARES_REC_TYPE_AAAA, host_callback, hquery);
      break;
    case AF_UNSPEC:
      hquery->remaining += 2;
      /* AAAA first, as RFC 8305 section 3 recommends */
      ares_request_query(hquery->request, name, ARES_CLASS_IN,
                         ARES_REC_TYPE_AAAA, host_callback, hquery);
      ares_request_query(hquery->request, name, ARES_CLASS_IN, ARES_REC_TYPE_A,
                         host_callback, hquery);
      break;
    default:
      break;
  }

  return ARES_TRUE;
}
