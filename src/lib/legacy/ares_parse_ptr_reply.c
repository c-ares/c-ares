/* MIT License
 *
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

#ifdef HAVE_NETINET_IN_H
#  include <netinet/in.h>
#endif
#ifdef HAVE_NETDB_H
#  include <netdb.h>
#endif


ares_status_t ares_parse_ptr_reply_dnsrec(const ares_dns_record_t *dnsrec,
                                          const void *addr, int addrlen,
                                          int family, struct hostent **host)
{
  ares_status_t   status;
  struct hostent *hostent  = NULL;
  const char     *hostname = NULL;
  const char     *ptrname  = NULL;
  ares_array_t   *aliases  = NULL;
  char           *alias    = NULL;
  size_t          naliases = 0;
  size_t          i;
  size_t          ancount;

  *host = NULL;

  /* Fetch name from query as we will use it to compare later on.  Old code
   * did this check, so we'll retain it. */
  status = ares_dns_record_query_get(dnsrec, 0, &ptrname, NULL, NULL);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  ancount = ares_dns_record_rr_cnt(dnsrec, ARES_SECTION_ANSWER);
  if (ancount == 0) {
    status = ARES_ENODATA;
    goto done;
  }

  /* Response structure */
  hostent = ares_malloc(sizeof(*hostent));
  if (hostent == NULL) {
    status = ARES_ENOMEM;
    goto done;
  }

  memset(hostent, 0, sizeof(*hostent));

  hostent->h_addr_list =
    ares_malloc_zero_array(2, sizeof(*hostent->h_addr_list));
  if (hostent->h_addr_list == NULL) {
    status = ARES_ENOMEM;
    goto done;
  }
  if (addr != NULL && addrlen > 0) {
    char *addrcopy = ares_malloc((size_t)addrlen);
    if (addrcopy == NULL) {
      status = ARES_ENOMEM;
      goto done;
    }
    memcpy(addrcopy, addr, (size_t)addrlen);
    /* The one address, followed by the NULL terminator */
    *hostent->h_addr_list = addrcopy;
  }
  hostent->h_addrtype = (HOSTENT_ADDRTYPE_TYPE)family;
  hostent->h_length   = (HOSTENT_LENGTH_TYPE)addrlen;

  aliases = ares_array_create(sizeof(char *), ares_free_str_member);
  if (aliases == NULL) {
    status = ARES_ENOMEM;
    goto done;
  }


  /* Cycle through answers */
  for (i = 0; i < ancount; i++) {
    const char          *target;
    ares_bool_t          is_ipv4_form;
    const ares_dns_rr_t *rr =
      ares_dns_record_rr_get_const(dnsrec, ARES_SECTION_ANSWER, i);

    if (rr == NULL) {
      /* Shouldn't be possible */
      status = ARES_EBADRESP; /* LCOV_EXCL_LINE: DefensiveCoding */
      goto done;              /* LCOV_EXCL_LINE: DefensiveCoding */
    }

    if (ares_dns_rr_get_class(rr) != ARES_CLASS_IN) {
      continue;
    }

    /* Any time we see a CNAME, replace our ptrname with its value */
    if (ares_dns_rr_get_type(rr) == ARES_REC_TYPE_CNAME) {
      ptrname = ares_dns_rr_get_str(rr, ARES_RR_CNAME_CNAME);
      /* The CNAME target is not returned to the application, but the
       * CVE-2021-3672 fix rejected responses where it was not a valid
       * hostname; keep doing so.  See ares_is_hostnamech(). */
      if (ptrname == NULL || !ares_is_hostname(ptrname)) {
        status = ARES_EBADRESP;
        goto done;
      }
    }

    /* Handling for PTR records below this, otherwise skip */
    if (ares_dns_rr_get_type(rr) != ARES_REC_TYPE_PTR) {
      continue;
    }

    /* Issue #683
     * Old code compared the name in the rr to the ptrname, but I think this
     * is wrong since it was proven wrong for A & AAAA records.  Leaving
     * this code commented out for future reference
     *
     * rname = ares_dns_rr_get_name(rr);
     * if (rname == NULL) {
     *   status = ARES_EBADRESP;
     *   goto done;
     * }
     * if (!ares_strcaseeq(ptrname, rname)) {
     *   continue;
     * }
     */

    target = ares_dns_rr_get_str(rr, ARES_RR_PTR_DNAME);
    /* The target is returned to the application as a hostname. Reject
     * characters outside the hostname set so a malicious response cannot
     * inject them (CVE-2021-3672); see ares_is_hostnamech(). */
    if (target == NULL || !ares_is_hostname(target)) {
      status = ARES_EBADRESP;
      goto done;
    }

    /* Whoever controls the reverse zone of an address chooses this name.  If
     * it has the form of an IPv4 address, an application would take it for the
     * address of the peer, e.g. in the node returned by ares_getnameinfo(),
     * which is also where the real address goes if there is no name.  It can't
     * be a hostname (RFC 1123 section 2.1), so ignore the record. */
    status = ares_str_is_ipv4_form(target, ares_strlen(target), &is_ipv4_form);
    if (status != ARES_SUCCESS) {
      goto done;
    }
    if (is_ipv4_form) {
      continue;
    }

    /* Save most recent PTR record as the hostname */
    hostname = target;

    /* Append as an alias */
    alias = ares_strdup(hostname);
    if (alias == NULL) {
      status = ARES_ENOMEM;
      goto done;
    }
    status = ares_array_insertdata_last(aliases, &alias);
    if (status != ARES_SUCCESS) {
      goto done;
    }
    alias = NULL;
  }

  if (ares_array_len(aliases) == 0) {
    status = ARES_ENODATA;
    goto done;
  }

  /* h_aliases is NULL-terminated */
  status = ares_array_insert_last(NULL, aliases);
  if (status != ARES_SUCCESS) {
    goto done;
  }
  hostent->h_aliases = ares_array_finish(aliases, &naliases);
  if (hostent->h_aliases == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: DefensiveCoding */
    goto done;            /* LCOV_EXCL_LINE: DefensiveCoding */
  }
  aliases = NULL;

  /* Fill in hostname */
  hostent->h_name = ares_strdup(hostname);
  if (hostent->h_name == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }

done:
  ares_free(alias);
  ares_array_destroy(aliases);
  if (status != ARES_SUCCESS) {
    ares_free_hostent(hostent);
    /* Compatibility */
    if (status == ARES_EBADNAME) {
      status = ARES_EBADRESP;
    }
  } else {
    *host = hostent;
  }
  return status;
}

int ares_parse_ptr_reply(const unsigned char *abuf, int alen_int,
                         const void *addr, int addrlen, int family,
                         struct hostent **host)
{
  size_t             alen;
  ares_dns_record_t *dnsrec = NULL;
  ares_status_t      status;

  *host = NULL;

  if (alen_int < 0) {
    return ARES_EBADRESP;
  }

  alen = (size_t)alen_int;

  status = ares_dns_parse(abuf, alen, 0, &dnsrec);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  status = ares_parse_ptr_reply_dnsrec(dnsrec, addr, addrlen, family, host);

done:
  ares_dns_record_destroy(dnsrec);
  if (status == ARES_EBADNAME) {
    status = ARES_EBADRESP;
  }
  return (int)status;
}
