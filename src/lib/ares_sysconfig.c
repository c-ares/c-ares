/* MIT License
 *
 * Copyright (c) 1998 Massachusetts Institute of Technology
 * Copyright (c) 2007 Daniel Stenberg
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

#ifdef HAVE_SYS_PARAM_H
#  include <sys/param.h>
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

#if defined(ANDROID) || defined(__ANDROID__)
#  include <sys/system_properties.h>
#  include "ares_android.h"
/* From the Bionic sources */
#  define DNS_PROP_NAME_PREFIX "net.dns"
#  define MAX_DNS_PROPERTIES   8
#endif

#if defined(__amigaos__) || defined(__amigaos4__)
#  include <proto/exec.h>
#  include <exec/lists.h>
#  include <exec/nodes.h>
#  include <bsdsocket/socketbasetags.h>
#endif

#if defined(CARES_USE_LIBRESOLV)
#  include <resolv.h>
#endif

#include "ares_inet_net_pton.h"


#if defined(__MVS__)
static ares_status_t ares_init_sysconfig_mvs(const ares_channel_t *channel,
                                             ares_sysconfig_t     *sysconfig)
{
  struct __res_state *res = 0;
  size_t              count4;
  size_t              count6;
  size_t              i;
  __STATEEXTIPV6     *v6;
  ares_status_t       status;

  if (0 == res) {
    int rc = res_init();
    while (rc == -1 && h_errno == TRY_AGAIN) {
      rc = res_init();
    }
    if (rc == -1) {
      return ARES_ENOMEM;
    }
    res = __res();
  }

  v6 = res->__res_extIPv6;
  if (res->nscount > 0) {
    count4 = (size_t)res->nscount;
  } else {
    count4 = 0;
  }

  if (v6 && v6->__stat_nscount > 0) {
    count6 = (size_t)v6->__stat_nscount;
  } else {
    count6 = 0;
  }

  for (i = 0; i < count4; i++) {
    /* count4 is no more than the number of entries in nsaddr_list */
    struct sockaddr_in *addr_in = ARES_UNSAFE_BUFFERS(&res->nsaddr_list[i]);
    ares_sconfig_t      sc;

    memset(&sc, 0, sizeof(sc));
    sc.addr.addr.addr4.s_addr = addr_in->sin_addr.s_addr;
    sc.addr.family            = AF_INET;
    sc.udp_port               = ntohs(addr_in->sin_port);
    sc.tcp_port               = sc.udp_port;

    status = ares_sconfig_append(channel, &sysconfig->sconfig, &sc);

    if (status != ARES_SUCCESS) {
      return status;
    }
  }

  for (i = 0; i < count6; i++) {
    /* count6 is no more than the number of entries in __stat_nsaddr_list */
    struct sockaddr_in6 *addr_in =
      ARES_UNSAFE_BUFFERS(&v6->__stat_nsaddr_list[i]);
    ares_sconfig_t sc;

    memset(&sc, 0, sizeof(sc));
    sc.addr.family = AF_INET6;
    memcpy(&(sc.addr.addr.addr6), &(addr_in->sin6_addr),
           sizeof(addr_in->sin6_addr));
    sc.udp_port = ntohs(addr_in->sin6_port);
    sc.tcp_port = sc.udp_port;

    status = ares_sconfig_append(channel, &sysconfig->sconfig, &sc);

    if (status != ARES_SUCCESS) {
      return status;
    }
  }

  return ARES_SUCCESS;
}
#endif

#if defined(__riscos__)
static ares_status_t ares_init_sysconfig_riscos(const ares_channel_t *channel,
                                                ares_sysconfig_t     *sysconfig)
{
  const char   *line;
  ares_status_t status = ARES_SUCCESS;

  /* Under RISC OS, name servers are listed in the
     system variable Inet$Resolvers, space separated. */
  line = ares_getenv("Inet$Resolvers");
  if (line) {
    /* Splits on spaces (and commas), skipping entries it can't parse */
    status = ares_sconfig_append_fromstr(channel, &sysconfig->sconfig, line,
                                         ARES_TRUE);
  }

  return status;
}
#endif

#if defined(__amigaos__) || defined(__amigaos4__)
#  ifndef __amigaos4__
static struct Node *GetHead(struct List *list)
{
  struct Node *res = NULL;

  if ((NULL != list) && (NULL != list->lh_Head->ln_Succ)) {
    res = list->lh_Head;
  }
  return res;
}

static struct Node *GetSucc(struct Node *node)
{
  if (node->ln_Succ->ln_Succ == NULL) {
    return NULL;
  }
  return node->ln_Succ;
}
#  endif

static ares_status_t ares_init_sysconfig_amiga(const ares_channel_t *channel,
                                               ares_sysconfig_t     *sysconfig)
{
  ares_status_t                status  = ARES_SUCCESS;
  ULONG                        dnsapi  = 0;
  struct List                 *dnslist = NULL;
  struct DomainNameServerNode *node;

  SocketBaseTags(SBTM_GETREF(SBTC_HAVE_DNS_API), (ULONG)&dnsapi, TAG_DONE);

  /* Only some TCP/IP stacks, such as Roadshow, provide the DNS API in
   * bsdsocket.library */
  if (!dnsapi) {
    return ARES_SUCCESS;
  }

  dnslist = ObtainDomainNameServerList();
  if (dnslist == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  for (node = (struct DomainNameServerNode *)GetHead(dnslist); node != NULL;
       node = (struct DomainNameServerNode *)GetSucc((struct Node *)node)) {
    status = ares_sconfig_append_fromstr(channel, &sysconfig->sconfig,
                                         node->dnsn_Address, ARES_TRUE);
    if (status != ARES_SUCCESS) {
      break;
    }
  }

  ReleaseDomainNameServerList(dnslist);
  return status;
}
#endif

#if defined(WATT32)
static ares_status_t ares_init_sysconfig_watt32(const ares_channel_t *channel,
                                                ares_sysconfig_t     *sysconfig)
{
  size_t        i;
  ares_status_t status;

  sock_init();

  /* def_nameservers ends with a 0 entry */
  for (i = 0; ARES_UNSAFE_BUFFERS(def_nameservers[i]); i++) {
    ares_sconfig_t sc;

    memset(&sc, 0, sizeof(sc));
    sc.addr.family            = AF_INET;
    sc.addr.addr.addr4.s_addr = htonl(ARES_UNSAFE_BUFFERS(def_nameservers[i]));

    status = ares_sconfig_append(channel, &sysconfig->sconfig, &sc);

    if (status != ARES_SUCCESS) {
      return status;
    }
  }

  return ARES_SUCCESS;
}
#endif

#if defined(ANDROID) || defined(__ANDROID__)
static ares_status_t ares_init_sysconfig_android(const ares_channel_t *channel,
                                                 ares_sysconfig_t *sysconfig)
{
  size_t        i;
  char        **dns_servers;
  char         *domains;
  size_t        num_servers;
  ares_status_t status = ARES_EFILE;
  ares_status_t dom_status;

  /* Use the Android connectivity manager to get a list
   * of DNS servers. As of Android 8 (Oreo) net.dns#
   * system properties are no longer available. Google claims this
   * improves privacy. Apps now need the ACCESS_NETWORK_STATE
   * permission and must use the ConnectivityManager which
   * is Java only. */
  dns_servers = ares_get_android_server_list(MAX_DNS_PROPERTIES, &num_servers);
  if (dns_servers != NULL) {
    /* dns_servers has num_servers entries */
    for (i = 0; i < num_servers; i++) {
      status = ares_sconfig_append_fromstr(channel, &sysconfig->sconfig,
                                           ARES_UNSAFE_BUFFERS(dns_servers[i]),
                                           ARES_TRUE);
      if (status != ARES_SUCCESS) {
        break;
      }
    }
    for (i = 0; i < num_servers; i++) {
      ares_free(ARES_UNSAFE_BUFFERS(dns_servers[i]));
    }
    ares_free(dns_servers);
    if (status != ARES_SUCCESS) {
      return status;
    }
  }

  domains    = ares_get_android_search_domains_list();
  dom_status = ares_array_strsplit(domains, ", ", &sysconfig->domains);
  ares_free(domains);
  if (dom_status != ARES_SUCCESS) {
    return dom_status;
  }

#  ifdef HAVE___SYSTEM_PROPERTY_GET
  /* Old way using the system property still in place as
   * a fallback. Older android versions can still use this.
   * it's possible for older apps not not have added the new
   * permission and we want to try to avoid breaking those.
   *
   * We'll only run this if we don't have any dns servers
   * because this will get the same ones (if it works). */
  if (sysconfig->sconfig == NULL) {
    char propname[PROP_NAME_MAX];
    char propvalue[PROP_VALUE_MAX] = "";
    for (i = 1; i <= MAX_DNS_PROPERTIES; i++) {
      snprintf(propname, sizeof(propname), "%s%zu", DNS_PROP_NAME_PREFIX, i);
      if (__system_property_get(propname, propvalue) < 1) {
        break;
      }
      status = ares_sconfig_append_fromstr(channel, &sysconfig->sconfig,
                                           propvalue, ARES_TRUE);
      if (status != ARES_SUCCESS) {
        return status;
      }
    }
  }
#  endif /* HAVE___SYSTEM_PROPERTY_GET */

  return status;
}
#endif

ares_status_t ares_sysconfig_append_confstr(ares_buf_t *buf, int name,
                                            ares_confstr_func_t func)
{
  size_t         space = 1024;
  size_t         len;
  unsigned char *data;

  data = ares_buf_append_start(buf, &space);
  if (data == NULL) {
    return ARES_ENOMEM;
  }

  /* The length includes the NULL terminator, and it is the length of the whole
   * string even when only part of it was written. */
  len = func(name, (char *)data, space);
  if (len > space) {
    space = len;
    data  = ares_buf_append_start(buf, &space);
    if (data == NULL) {
      return ARES_ENOMEM;
    }
    len = func(name, (char *)data, space);
  }

  /* If it grew again since the first call there is only part of it, which can't
   * be used. */
  if (len > 1 && len <= space) {
    ares_buf_append_finish(buf, len - 1);
  }

  return ARES_SUCCESS;
}

#if defined(__QNX__)
static ares_status_t ares_init_sysconfig_qnx(const ares_channel_t *channel,
                                             ares_sysconfig_t     *sysconfig)
{
  /* QNX:
   *   1. use confstr(_CS_RESOLVE, ...) as primary resolv.conf data, replacing
   *      "_" with " ".  If that is empty, then do normal /etc/resolv.conf
   *      processing.
   *   2. We want to process /etc/nsswitch.conf as normal.
   *   3. if confstr(_CS_DOMAIN, ...) this is the domain name.  Use this as
   *      preference over anything else found.
   */
  ares_buf_t   *buf                = NULL;
  ares_bool_t   process_resolvconf = ARES_TRUE;
  ares_status_t status             = ARES_SUCCESS;

  /* Prefer confstr(_CS_RESOLVE, ...) */
  buf = ares_buf_create();
  if (buf == NULL) {
    status = ARES_ENOMEM;
    goto done;
  }

  status = ares_sysconfig_append_confstr(buf, _CS_RESOLVE, confstr);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  if (ares_buf_len(buf) != 0) {
    /* Its odd, this uses _ instead of " " between keywords, otherwise the
     * format is the same as resolv.conf, replace. */
    ares_buf_replace(buf, (const unsigned char *)"_", 1,
                     (const unsigned char *)" ", 1);

    status = ares_sysconfig_process_buf(channel, sysconfig, buf,
                                        ares_sysconfig_parse_resolv_line);
    if (status != ARES_SUCCESS) {
      /* ENOMEM is really the only error we'll get here */
      goto done;
    }

    /* don't read resolv.conf if we processed *any* nameservers */
    if (ares_llist_len(sysconfig->sconfig) != 0) {
      process_resolvconf = ARES_FALSE;
    }
  }

  /* Process files */
  status = ares_init_sysconfig_files(channel, sysconfig, process_resolvconf);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  /* Read confstr(_CS_DOMAIN, ...), but if we had a search path specified with
   * more than one domain, lets prefer that instead.  Its not exactly clear
   * the best way to handle this. */
  if (ares_array_len(sysconfig->domains) <= 1) {
    char   domain[256];
    size_t domain_len;

    domain_len = confstr(_CS_DOMAIN, domain, sizeof(domain));
    if (domain_len != 0) {
      ares_array_destroy(sysconfig->domains);
      status = ares_array_strsplit(domain, ", ", &sysconfig->domains);
      if (status != ARES_SUCCESS) {
        goto done;
      }
    }
  }

done:
  ares_buf_destroy(buf);

  return status;
}
#endif

#if defined(CARES_USE_LIBRESOLV)
static ares_status_t
  ares_init_sysconfig_libresolv(const ares_channel_t *channel,
                                ares_sysconfig_t     *sysconfig)
{
  struct __res_state       res;
  ares_status_t            status = ARES_SUCCESS;
  union res_sockaddr_union addr[MAXNS];
  int                      nscount;
  size_t                   i;
  ares_buf_t              *ipbuf   = NULL;

  memset(&res, 0, sizeof(res));

  if (res_ninit(&res) != 0 || !(res.options & RES_INIT)) {
    return ARES_EFILE;
  }

  nscount = res_getservers(&res, addr, MAXNS);

  for (i = 0; i < (size_t)nscount; ++i) {
    /* res_getservers() returned no more than MAXNS entries */
    const union res_sockaddr_union *sa = ARES_UNSAFE_BUFFERS(&addr[i]);
    char                            ipaddr[INET6_ADDRSTRLEN] = "";
    char                           *ipstr                    = NULL;
    unsigned short                  port                     = 0;
    unsigned int                    ll_scope                 = 0;

    sa_family_t                     family = sa->sin.sin_family;
    if (family == AF_INET) {
      ares_inet_ntop(family, &sa->sin.sin_addr, ipaddr, sizeof(ipaddr));
      port = ntohs(sa->sin.sin_port);
    } else if (family == AF_INET6) {
      ares_inet_ntop(family, &sa->sin6.sin6_addr, ipaddr, sizeof(ipaddr));
      port     = ntohs(sa->sin6.sin6_port);
      ll_scope = sa->sin6.sin6_scope_id;
    } else {
      continue;
    }


    /* [ip]:port%iface */
    ipbuf = ares_buf_create();
    if (ipbuf == NULL) {
      status = ARES_ENOMEM;
      goto done;
    }

    status = ares_buf_append_str(ipbuf, "[");
    if (status != ARES_SUCCESS) {
      goto done;
    }

    status = ares_buf_append_str(ipbuf, ipaddr);
    if (status != ARES_SUCCESS) {
      goto done;
    }

    status = ares_buf_append_str(ipbuf, "]");
    if (status != ARES_SUCCESS) {
      goto done;
    }

    if (port) {
      status = ares_buf_append_str(ipbuf, ":");
      if (status != ARES_SUCCESS) {
        goto done;
      }
      status = ares_buf_append_num_dec(ipbuf, port, 0);
      if (status != ARES_SUCCESS) {
        goto done;
      }
    }

    if (ll_scope) {
      status = ares_buf_append_str(ipbuf, "%");
      if (status != ARES_SUCCESS) {
        goto done;
      }
      status = ares_buf_append_num_dec(ipbuf, ll_scope, 0);
      if (status != ARES_SUCCESS) {
        goto done;
      }
    }

    ipstr = ares_buf_finish_str(ipbuf, NULL);
    ipbuf = NULL;
    if (ipstr == NULL) {
      status = ARES_ENOMEM;
      goto done;
    }

    status = ares_sconfig_append_fromstr(channel, &sysconfig->sconfig, ipstr,
                                         ARES_TRUE);

    ares_free(ipstr);
    if (status != ARES_SUCCESS) {
      goto done;
    }
  }

  for (i = 0; i < MAXDNSRCH && ARES_UNSAFE_BUFFERS(res.dnsrch[i]) != NULL;
       i++) {
    status = ares_array_append_str(&sysconfig->domains,
                                   ARES_UNSAFE_BUFFERS(res.dnsrch[i]));
    if (status != ARES_SUCCESS) {
      goto done;
    }
  }

  if (res.ndots >= 0) {
    sysconfig->ndots = (size_t)res.ndots;
  }
/* Apple does not allow configuration of retry, so this is a static dummy
 * value, ignore */
#  ifndef __APPLE__
  if (res.retry > 0) {
    sysconfig->tries = (size_t)res.retry;
  }
#  endif
  if (res.options & RES_ROTATE) {
    sysconfig->rotate = ARES_TRUE;
  }

  if (res.retrans > 0) {
/* Apple does not allow configuration of retrans, so this is a dummy value
 * that is extremely high (5s) */
#  ifndef __APPLE__
    if (res.retrans > 0) {
      /* No overflow guard on purpose: wrapping needs a timeout over ~49 days,
       * which only local configuration can set, and each try is capped at 5s
       * unless maxtimeout is set. */
      sysconfig->timeout_ms = (unsigned int)res.retrans * 1000;
    }
#  endif
  }

done:
  ares_buf_destroy(ipbuf);
  res_ndestroy(&res);
  return status;
}
#endif

ares_status_t ares_sysconfig_domains_idna(ares_sysconfig_t *sysconfig)
{
  ares_array_t *domains = sysconfig->domains;
  ares_array_t *result  = NULL;
  size_t        count   = ares_array_len(domains);
  ares_status_t status;

  if (count == 0) {
    ares_array_destroy(domains);
    sysconfig->domains = NULL;
    return ARES_SUCCESS;
  }

  /* Limit the storage kept by the channel, even if the input was large.
   * Count usable suffixes only: a failed conversion must not cost a slot. */
  result = ares_array_create(sizeof(char *), ares_free_str_member);
  if (result == NULL) {
    return ARES_ENOMEM;
  }
  if (count > ARES_MAX_SEARCH_DOMAINS) {
    count = ARES_MAX_SEARCH_DOMAINS;
  }
  status = ares_array_set_size(result, count);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  while (ares_array_len(domains) != 0 && ares_array_len(result) < count) {
    char *domain = NULL;

    status = ares_array_claim_at(&domain, sizeof(domain), domains, 0);
    if (status != ARES_SUCCESS) {
      goto done;
    }
    if (!ares_str_isprint(domain, ares_strlen(domain))) {
      char *encoded = NULL;
      status        = ares_idna_encode_domain(domain, &encoded);
      ares_free(domain);
      if (status == ARES_ENOMEM) {
        goto done;
      }

      /* Encoding leaves ASCII control characters untouched. */
      if (status != ARES_SUCCESS ||
          !ares_str_isprint(encoded, ares_strlen(encoded))) {
        ares_free(encoded);
        continue;
      }
      domain = encoded;
    }

    status = ares_array_insertdata_last(result, &domain);
    if (status != ARES_SUCCESS) {
      ares_free(domain);
      goto done;
    }
  }

  /* An empty list clears the channel's search domains, or lets the
   * hostname-derived default apply. */
  ares_array_destroy(domains);
  sysconfig->domains = NULL;
  if (ares_array_len(result) != 0) {
    sysconfig->domains = result;
    result             = NULL;
  }
  status = ARES_SUCCESS;

done:
  ares_array_destroy(result);
  return status;
}

static void ares_sysconfig_free(ares_sysconfig_t *sysconfig)
{
  ares_llist_destroy(sysconfig->sconfig);
  ares_array_destroy(sysconfig->domains);
  ares_free(sysconfig->sortlist);
  ares_free(sysconfig->lookups);
  memset(sysconfig, 0, sizeof(*sysconfig));
}

/* "options trust-ad" is for all servers of the system configuration.  They are
 * only marked if the channel clears the AD bit of the other ones.  Otherwise
 * the mark has no effect, but would change what ares_get_servers_csv() returns
 * on every system with this option, for example those with systemd-resolved. */
static void ares_sysconfig_trust_servers(const ares_channel_t   *channel,
                                         const ares_sysconfig_t *sysconfig)
{
  ares_llist_node_t *node;

  if (!sysconfig->trust_ad ||
      !(channel->flags & ARES_FLAG_CLEAR_UNTRUSTED_AD)) {
    return;
  }

  for (node = ares_llist_node_first(sysconfig->sconfig); node != NULL;
       node = ares_llist_node_next(node)) {
    ares_sconfig_t *sconfig = ares_llist_node_val(node);

    sconfig->trust_ad = ARES_TRUE;
  }
}

static ares_status_t ares_sysconfig_apply(ares_channel_t   *channel,
                                          ares_sysconfig_t *sysconfig)
{
  ares_status_t status;

  if (sysconfig->sconfig && !(channel->optmask & ARES_OPT_SERVERS)) {
    ares_sysconfig_trust_servers(channel, sysconfig);
    status = ares_servers_update(channel, sysconfig->sconfig, ARES_FALSE);
    if (status != ARES_SUCCESS) {
      return status;
    }
  }

  if (sysconfig->lookups && !(channel->optmask & ARES_OPT_LOOKUPS)) {
    char *temp = ares_strdup(sysconfig->lookups);
    if (temp == NULL) {
      return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    ares_free(channel->lookups);
    channel->lookups = temp;
  }

  if (sysconfig->sortlist && !(channel->optmask & ARES_OPT_SORTLIST)) {
    struct apattern *temp =
      ares_malloc_array(sysconfig->nsortlist, sizeof(*channel->sortlist));
    if (temp == NULL) {
      return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    }
    memcpy(temp, sysconfig->sortlist,
           sizeof(*channel->sortlist) * sysconfig->nsortlist);

    ares_free(channel->sortlist);
    channel->sortlist = temp;
    channel->nsort    = sysconfig->nsortlist;
  }

  /* Replace the channel's search list with whatever system configuration
   * produced, unless the application passed ARES_OPT_DOMAINS.  This also
   * clears a list from an earlier configuration when the search directive
   * was removed (sysconfig->domains is NULL and domains_set is not set). */
  if (!(channel->optmask & ARES_OPT_DOMAINS)) {
    if (sysconfig->domains_set || sysconfig->domains != NULL) {
      ares_array_t *old  = channel->domains;
      channel->domains   = sysconfig->domains;
      sysconfig->domains = old;
      /* A search directive was seen, even if it was empty (e.g.
       * LOCALDOMAIN="").  Remember the list came from system configuration
       * so reinit replaces it and init does not add the hostname fallback. */
      channel->domains_from_sysconfig = ARES_TRUE;
    } else {
      /* No search directive at all: drop any list left from an earlier
       * configuration rather than keeping stale suffixes. */
      ares_array_destroy(channel->domains);
      channel->domains                = NULL;
      channel->domains_from_sysconfig = ARES_FALSE;
    }

    /* Re-derive the hostname fallback when no search list is present so an
     * initial init and a reinit agree, including on empty overrides. */
    status = ares_init_domains_by_default(channel);
    if (status != ARES_SUCCESS) {
      return status;
    }
  }

  if (!(channel->optmask & ARES_OPT_NDOTS)) {
    channel->ndots = sysconfig->ndots;
  }

  if (sysconfig->tries && !(channel->optmask & ARES_OPT_TRIES)) {
    channel->tries = sysconfig->tries;
  }

  if (sysconfig->timeout_ms && !(channel->optmask & ARES_OPT_TIMEOUTMS)) {
    channel->timeout = sysconfig->timeout_ms;
  }

  if (!(channel->optmask & (ARES_OPT_ROTATE | ARES_OPT_NOROTATE))) {
    channel->rotate = sysconfig->rotate;
  }

  /* resolv.conf "options use-vc" only ever adds TCP on top of the user's
   * flags.  Remember whether we added it so removing it from the system
   * configuration takes effect on reinit, without touching a USEVC the
   * application set itself. */
  if (sysconfig->usevc) {
    if (!(channel->flags & ARES_FLAG_USEVC)) {
      channel->flags                |= ARES_FLAG_USEVC;
      channel->usevc_from_sysconfig  = ARES_TRUE;
    }
  } else if (channel->usevc_from_sysconfig) {
    channel->flags                &= ~(unsigned int)ARES_FLAG_USEVC;
    channel->usevc_from_sysconfig  = ARES_FALSE;
  }

  return ARES_SUCCESS;
}

ares_status_t ares_init_by_sysconfig(ares_channel_t *channel)
{
  ares_status_t    status;
  ares_sysconfig_t sysconfig;

  memset(&sysconfig, 0, sizeof(sysconfig));
  sysconfig.ndots = 1; /* Default value if not otherwise set */

#if defined(USE_WINSOCK)
  status = ares_init_sysconfig_windows(channel, &sysconfig);
#elif defined(__MVS__)
  status = ares_init_sysconfig_mvs(channel, &sysconfig);
#elif defined(__riscos__)
  status = ares_init_sysconfig_riscos(channel, &sysconfig);
#elif defined(__amigaos__) || defined(__amigaos4__)
  status = ares_init_sysconfig_amiga(channel, &sysconfig);
#elif defined(WATT32)
  status = ares_init_sysconfig_watt32(channel, &sysconfig);
#elif defined(ANDROID) || defined(__ANDROID__)
  status = ares_init_sysconfig_android(channel, &sysconfig);
#elif defined(__APPLE__)
  status = ares_init_sysconfig_macos(channel, &sysconfig);
#elif defined(__PASE__)
  status = ares_init_sysconfig_pase(channel, &sysconfig);
#elif defined(CARES_USE_LIBRESOLV)
  status = ares_init_sysconfig_libresolv(channel, &sysconfig);
#elif defined(__QNX__)
  status = ares_init_sysconfig_qnx(channel, &sysconfig);
#else
  status = ares_init_sysconfig_files(channel, &sysconfig, ARES_TRUE);
#endif

  if (status != ARES_SUCCESS) {
    goto done;
  }

  /* Environment is supposed to override sysconfig, unless the application
   * asked for the environment to be ignored */
  if (!(channel->flags & ARES_FLAG_NOENV)) {
    status = ares_init_by_environment(&sysconfig);
    if (status != ARES_SUCCESS) {
      goto done;
    }
  }

  /* Search domains from any configuration source (registry, resolv.conf,
   * environment, ...) may be unicode (IDN); DNS needs the punycode form */
  status = ares_sysconfig_domains_idna(&sysconfig);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  /* Lock when applying the configuration to the channel.  Don't need to
   * lock prior to this. */

  ares_channel_lock(channel);

  status = ares_sysconfig_apply(channel, &sysconfig);
  ares_channel_unlock(channel);

  if (status != ARES_SUCCESS) {
    goto done;
  }

done:
  ares_sysconfig_free(&sysconfig);

  return status;
}
