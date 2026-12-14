/* MIT License
 *
 * Copyright (c) 2005, 2013 Dominick Meglio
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

#ifdef HAVE_GETSERVBYPORT_R
#  if !defined(GETSERVBYPORT_R_ARGS) || (GETSERVBYPORT_R_ARGS < 4) || \
    (GETSERVBYPORT_R_ARGS > 6)
#    error "you MUST specify a valid number of arguments for getservbyport_r"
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

#ifdef HAVE_NET_IF_H
#  include <net/if.h>
#endif
#if defined(USE_WINSOCK) && defined(HAVE_IPHLPAPI_H)
#  include <iphlpapi.h>
#endif

#include "ares_ipv6.h"

#ifdef HAVE_STRUCT_SOCKADDR_IN6_SIN6_SCOPE_ID
#  define IPBUFSIZ \
    (sizeof("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255") + IF_NAMESIZE)
#else
#  define IPBUFSIZ (sizeof("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255"))
#endif

struct nameinfo_query {
  ares_nameinfo_callback callback;
  void                  *arg;

  union {
    struct sockaddr_in  addr4;
    struct sockaddr_in6 addr6;
  } addr;

  int          family;
  unsigned int flags;
  size_t       timeouts;

  /* Result of a lookup answered without DNS, for nameinfo_deliver().  node
   * and service point into the buffers or are NULL. */
  char         ipbuf[IPBUFSIZ];
  char         srvbuf[33];
  char        *node;
  char        *service;
};

static void nameinfo_callback(void *arg, int status, int timeouts,
                              struct hostent *host);
static char *lookup_service(unsigned short port, unsigned int flags, char *buf,
                            size_t buflen);
#ifdef HAVE_STRUCT_SOCKADDR_IN6_SIN6_SCOPE_ID
static void append_scopeid(const struct sockaddr_in6 *addr6, unsigned int flags,
                           char *buf, size_t buflen);
#endif

/* Callback of the request of a lookup answered without DNS from within a
 * callback; see ares_getnameinfo_int().  A lookup that needs DNS is a
 * gethostbyaddr lookup instead, which owns the request, and
 * nameinfo_callback() gets its result. */
static void nameinfo_deliver(void *arg, ares_status_t status, size_t timeouts,
                             const ares_dns_record_t *dnsrec)
{
  struct nameinfo_query *niquery = arg;

  (void)timeouts;
  (void)dnsrec;

  if (status == ARES_SUCCESS) {
    niquery->callback(niquery->arg, ARES_SUCCESS, 0, niquery->node,
                      niquery->service);
  } else {
    niquery->callback(niquery->arg, (int)status, 0, NULL, NULL);
  }
  ares_free(niquery);
}

static void ares_getnameinfo_int(ares_channel_t        *channel,
                                 const struct sockaddr *sa,
                                 ares_socklen_t salen, int flags_int,
                                 ares_nameinfo_callback callback, void *arg)
{
  const struct sockaddr_in  *addr  = NULL;
  const struct sockaddr_in6 *addr6 = NULL;
  struct nameinfo_query     *niquery;
  ares_request_t            *request;
  unsigned short             port   = 0;
  unsigned int               flags  = (unsigned int)flags_int;
  ares_status_t              status = ARES_SUCCESS;
  char                       ipbuf[IPBUFSIZ];
  char                       srvbuf[33];
  char                      *node    = NULL;
  char                      *service = NULL;

  /* Nothing would free the state allocated below */
  if (ares_channel_refuses_silently(channel)) {
    return;
  }

  /* Validate socket address family and length */
  if (sa && sa->sa_family == AF_INET &&
      salen >= (ares_socklen_t)sizeof(struct sockaddr_in)) {
    addr = CARES_INADDR_CAST(const struct sockaddr_in *, sa);
    port = addr->sin_port;
  } else if (sa && sa->sa_family == AF_INET6 &&
             salen >= (ares_socklen_t)sizeof(struct sockaddr_in6)) {
    addr6 = CARES_INADDR_CAST(const struct sockaddr_in6 *, sa);
    port  = addr6->sin6_port;
  } else {
    status = ARES_ENOTIMP;
    goto done;
  }

  /* If neither, assume they want a host */
  if (!(flags & ARES_NI_LOOKUPSERVICE) && !(flags & ARES_NI_LOOKUPHOST)) {
    flags |= ARES_NI_LOOKUPHOST;
  }

  /* All they want is a service, no need for DNS */
  if ((flags & ARES_NI_LOOKUPSERVICE) && !(flags & ARES_NI_LOOKUPHOST)) {
    service = lookup_service((unsigned short)(port & 0xffff), flags, srvbuf,
                             sizeof(srvbuf));
    goto done;
  }

  /* They want a host lookup.  A numeric host can be handled without DNS */
  if (flags & ARES_NI_NUMERICHOST) {
    /* Specifying not to lookup a host, but then saying a host
     * is required has to be illegal.
     */
    if (flags & ARES_NI_NAMEREQD) {
      status = ARES_EBADFLAGS;
      goto done;
    }
    if (sa->sa_family == AF_INET6) {
      ares_inet_ntop(AF_INET6, &addr6->sin6_addr, ipbuf, IPBUFSIZ);
      /* If the system supports scope IDs, use it */
#ifdef HAVE_STRUCT_SOCKADDR_IN6_SIN6_SCOPE_ID
      append_scopeid(addr6, flags, ipbuf, sizeof(ipbuf));
#endif
    } else {
      ares_inet_ntop(AF_INET, &addr->sin_addr, ipbuf, IPBUFSIZ);
    }
    node = ipbuf;
    /* They also want a service */
    if (flags & ARES_NI_LOOKUPSERVICE) {
      service = lookup_service((unsigned short)(port & 0xffff), flags, srvbuf,
                               sizeof(srvbuf));
    }
    goto done;
  }

  /* This is where a DNS lookup becomes necessary.  It is a gethostbyaddr
   * lookup and shares its request: nameinfo_callback() runs exactly once and
   * frees niquery.  Part of allocating the request: on failure it is reported
   * inline, before any channel state changes, as ares_getnameinfo(3)
   * documents. */
  niquery = ares_malloc_zero(sizeof(*niquery));
  if (!niquery) {
    callback(arg, ARES_ENOMEM, 0, NULL, NULL);
    return;
  }
  niquery->callback = callback;
  niquery->arg      = arg;
  niquery->flags    = flags;
  if (sa->sa_family == AF_INET) {
    niquery->family = AF_INET;
    memcpy(&niquery->addr.addr4, addr, sizeof(niquery->addr.addr4));
    ares_gethostbyaddr_nolock(channel, &addr->sin_addr, sizeof(struct in_addr),
                              AF_INET, nameinfo_callback, niquery);
  } else {
    niquery->family = AF_INET6;
    memcpy(&niquery->addr.addr6, addr6, sizeof(niquery->addr.addr6));
    ares_gethostbyaddr_nolock(channel, &addr6->sin6_addr,
                              sizeof(struct ares_in6_addr), AF_INET6,
                              nameinfo_callback, niquery);
  }
  return;

done:
  /* Answered without DNS, or failed.  Called from the top level, the only
   * region open is the one ares_getnameinfo() opened itself, so nothing else
   * is part-way through and the callback can run now.  This needs no
   * allocation: getnameinfo is called once per address, for example to format
   * log lines, and a numeric result must not cost memory or fail with
   * ARES_ENOMEM. */
  if (channel->deferred_cb_depth == 1) {
    callback(arg, (int)status, 0, node, service);
    return;
  }

  /* Called from within a callback, which must return first: deliver through
   * the completion list like any other result.  From here on the request owns
   * niquery. */
  niquery = ares_malloc_zero(sizeof(*niquery));
  if (!niquery) {
    callback(arg, ARES_ENOMEM, 0, NULL, NULL);
    return;
  }
  niquery->callback = callback;
  niquery->arg      = arg;
  if (node != NULL) {
    ares_strcpy(niquery->ipbuf, node, sizeof(niquery->ipbuf));
    niquery->node = niquery->ipbuf;
  }
  if (service != NULL) {
    ares_strcpy(niquery->srvbuf, service, sizeof(niquery->srvbuf));
    niquery->service = niquery->srvbuf;
  }
  if (ares_request_start(channel, nameinfo_deliver, niquery, &request) ==
      ARES_SUCCESS) {
    ares_request_complete(request, status, 0, NULL);
  }
}

void ares_getnameinfo(ares_channel_t *channel, const struct sockaddr *sa,
                      ares_socklen_t salen, int flags_int,
                      ares_nameinfo_callback callback, void *arg)
{
  if (channel == NULL) {
    return;
  }

  ares_channel_lock_notify(channel);
  ares_getnameinfo_int(channel, sa, salen, flags_int, callback, arg);
  ares_channel_unlock_notify(channel);
}

static void nameinfo_callback(void *arg, int status, int timeouts,
                              struct hostent *host)
{
  struct nameinfo_query *niquery = (struct nameinfo_query *)arg;
  char                   srvbuf[33];
  char                  *service = NULL;

  niquery->timeouts += (size_t)timeouts;
  if (status == ARES_SUCCESS) {
    /* They want a service too */
    if (niquery->flags & ARES_NI_LOOKUPSERVICE) {
      if (niquery->family == AF_INET) {
        service = lookup_service(niquery->addr.addr4.sin_port, niquery->flags,
                                 srvbuf, sizeof(srvbuf));
      } else {
        service = lookup_service(niquery->addr.addr6.sin6_port, niquery->flags,
                                 srvbuf, sizeof(srvbuf));
      }
    }
    /* NOFQDN means we have to strip off the domain name portion.  We do
       this by determining our own domain name, then searching the string
       for this domain name and removing it.
     */
#ifdef HAVE_GETHOSTNAME
    if (niquery->flags & ARES_NI_NOFQDN) {
      char        buf[255] = "";
      const char *domain;
      if (gethostname(buf, (GETHOSTNAME_TYPE_ARG2)sizeof(buf)) != 0) {
        buf[0] = '\0';
      }
      ARES_UNSAFE_BUFFERS(buf[sizeof(buf) - 1]) = '\0';
      /* Our domain is everything from the first dot of our own name on */
      domain = ares_strchr(buf, '.');
      if (domain != NULL) {
        ares_str_casestrip_suffix(host->h_name, domain);
      }
    }
#endif
    niquery->callback(niquery->arg, ARES_SUCCESS, (int)niquery->timeouts,
                      host->h_name, service);
    ares_free(niquery);
    return;
  }
  /* We couldn't find the host, but it's OK, we can use the IP.  A NOERROR
   * PTR reply carrying answers but no usable PTR record yields ARES_ENODATA
   * from ares_gethostbyaddr(); that also means the hostname is unavailable. */
  else if ((status == ARES_ENOTFOUND || status == ARES_ENODATA) &&
           !(niquery->flags & ARES_NI_NAMEREQD)) {
    char ipbuf[IPBUFSIZ];
    if (niquery->family == AF_INET) {
      ares_inet_ntop(AF_INET, &niquery->addr.addr4.sin_addr, ipbuf, IPBUFSIZ);
    } else {
      ares_inet_ntop(AF_INET6, &niquery->addr.addr6.sin6_addr, ipbuf, IPBUFSIZ);
#ifdef HAVE_STRUCT_SOCKADDR_IN6_SIN6_SCOPE_ID
      append_scopeid(&niquery->addr.addr6, niquery->flags, ipbuf,
                     sizeof(ipbuf));
#endif
    }
    /* They want a service too */
    if (niquery->flags & ARES_NI_LOOKUPSERVICE) {
      if (niquery->family == AF_INET) {
        service = lookup_service(niquery->addr.addr4.sin_port, niquery->flags,
                                 srvbuf, sizeof(srvbuf));
      } else {
        service = lookup_service(niquery->addr.addr6.sin6_port, niquery->flags,
                                 srvbuf, sizeof(srvbuf));
      }
    }
    niquery->callback(niquery->arg, ARES_SUCCESS, (int)niquery->timeouts, ipbuf,
                      service);
    ares_free(niquery);
    return;
  }
  /* ARES_ENODATA is not a documented ares_getnameinfo() status; when a name
   * was required and no usable PTR exists, report the host as not found. */
  if (status == ARES_ENODATA) {
    status = ARES_ENOTFOUND;
  }
  niquery->callback(niquery->arg, status, (int)niquery->timeouts, NULL, NULL);
  ares_free(niquery);
}

static char *lookup_service(unsigned short port, unsigned int flags, char *buf,
                            size_t buflen)
{
  const char     *proto;
  struct servent *sep;
#ifdef HAVE_GETSERVBYPORT_R
  struct servent se;
#endif
  char        tmpbuf[4096];
  const char *name;
  size_t      name_len;

  if (port) {
    if (flags & ARES_NI_NUMERICSERV) {
      sep = NULL;
    } else {
      if (flags & ARES_NI_UDP) {
        proto = "udp";
      } else if (flags & ARES_NI_SCTP) {
        proto = "sctp";
      } else if (flags & ARES_NI_DCCP) {
        proto = "dccp";
      } else {
        proto = "tcp";
      }
#ifdef HAVE_GETSERVBYPORT_R
      memset(&se, 0, sizeof(se));
      sep = &se;
      memset(tmpbuf, 0, sizeof(tmpbuf));
#  if GETSERVBYPORT_R_ARGS == 6
      if (getservbyport_r(port, proto, &se, (void *)tmpbuf, sizeof(tmpbuf),
                          &sep) != 0) {
        sep = NULL; /* LCOV_EXCL_LINE: buffer large so this never fails */
      }
#  elif GETSERVBYPORT_R_ARGS == 5
      sep = getservbyport_r(port, proto, &se, (void *)tmpbuf, sizeof(tmpbuf));
#  elif GETSERVBYPORT_R_ARGS == 4
      if (getservbyport_r(port, proto, &se, (void *)tmpbuf) != 0) {
        sep = NULL;
      }
#  else
      /* Lets just hope the OS uses TLS! */
      sep = getservbyport(port, proto);
#  endif
#else
      /* Lets just hope the OS uses TLS! */
#  if (defined(NETWARE) && !defined(__NOVELL_LIBC__))
      sep = getservbyport(port, (char *)proto);
#  else
      sep = getservbyport(port, proto);
#  endif
#endif
    }
    if (sep && sep->s_name) {
      /* get service name */
      name = sep->s_name;
    } else {
      /* get port as a string */
      snprintf(tmpbuf, sizeof(tmpbuf), "%u", (unsigned int)ntohs(port));
      name = tmpbuf;
    }
    name_len = ares_strlen(name);
    if (name_len < buflen) {
      /* return it if buffer big enough */
      memcpy(buf, name, name_len + 1);
    } else {
      /* avoid reusing previous one */
      buf[0] = '\0'; /* LCOV_EXCL_LINE: no real service names are too big */
    }
    return buf;
  }
  buf[0] = '\0';
  return NULL;
}

#ifdef HAVE_STRUCT_SOCKADDR_IN6_SIN6_SCOPE_ID
static void append_scopeid(const struct sockaddr_in6 *addr6, unsigned int flags,
                           char *buf, size_t buflen)
{
#  ifdef HAVE_IF_INDEXTONAME
  int is_ll;
  int is_mcll;
#  endif
  char tmpbuf[IF_NAMESIZE + 2] = "%";
  char scope[IF_NAMESIZE + 1];

#  ifdef HAVE_IF_INDEXTONAME
  is_ll   = ARES_UNSAFE_BUFFERS(IN6_IS_ADDR_LINKLOCAL(&addr6->sin6_addr));
  is_mcll = ARES_UNSAFE_BUFFERS(IN6_IS_ADDR_MC_LINKLOCAL(&addr6->sin6_addr));
  if ((flags & ARES_NI_NUMERICSCOPE) || (!is_ll && !is_mcll)) {
    snprintf(scope, sizeof(scope), "%lu", (unsigned long)addr6->sin6_scope_id);
  } else {
    if (if_indextoname(addr6->sin6_scope_id, scope) == NULL) {
      snprintf(scope, sizeof(scope), "%lu",
               (unsigned long)addr6->sin6_scope_id);
    }
  }
#  else
  snprintf(scope, sizeof(scope), "%lu", (unsigned long)addr6->sin6_scope_id);
  (void)flags;
#  endif
  ARES_UNSAFE_BUFFERS(scope[IF_NAMESIZE]) = '\0';

  ares_str_append(tmpbuf, scope, sizeof(tmpbuf));
  /* Only append the scope id if all of it fits in the target buffer */
  ares_str_append(buf, tmpbuf, buflen);
}
#endif

ares_status_t ares_is_onion_domain(const char *name, ares_bool_t *is_onion)
{
  if (is_onion == NULL) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  *is_onion = ARES_FALSE;

  if (name == NULL) {
    return ARES_SUCCESS;
  }

  /* An escape can change how the name splits into labels, e.g. "x.\111nion"
   * is sent as "x.onion" while "x\.onion" is the single label "x.onion".  So
   * a name with an escape is judged only by its decoded form. */
  if (ares_strchr(name, '\\') != NULL) {
    return ares_dns_name_in_tld(name, "onion", ARES_FALSE, is_onion);
  }

  /* RFC 7686 section 2: names ending in ".onion" must not be resolved via
   * DNS. */
  if (ares_str_caseendswith(name, ".onion") ||
      ares_str_caseendswith(name, ".onion.")) {
    *is_onion = ARES_TRUE;
  }

  return ARES_SUCCESS;
}
