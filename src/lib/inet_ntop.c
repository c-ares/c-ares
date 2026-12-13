/*
 * Copyright (c) 2004 by Internet Systems Consortium, Inc. ("ISC")
 * Copyright (c) 1996-1999 by Internet Software Consortium.
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND ISC DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS.  IN NO EVENT SHALL ISC BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT
 * OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 *
 * SPDX-License-Identifier: MIT
 */

#include "ares_private.h"

#ifdef HAVE_NETINET_IN_H
#  include <netinet/in.h>
#endif
#ifdef HAVE_ARPA_INET_H
#  include <arpa/inet.h>
#endif

#include "ares_nameser.h"
#include "ares_ipv6.h"

#ifdef USE_WINSOCK
#  define SOCKERRNO        ((int)WSAGetLastError())
#  define SET_SOCKERRNO(x) (WSASetLastError((int)(x)))
#  undef EMSGSIZE
#  define EMSGSIZE WSAEMSGSIZE
#  undef ENOENT
#  define ENOENT WSA_INVALID_PARAMETER
#  undef EAFNOSUPPORT
#  define EAFNOSUPPORT WSAEAFNOSUPPORT
#  undef ENOSPC
#  define ENOSPC WSA_INVALID_PARAMETER
#else
#  define SOCKERRNO        (errno)
#  define SET_SOCKERRNO(x) (errno = (x))
#endif

/* Format the next 4 bytes of `in` as a dotted-quad IPv4 address.
 *
 * Neither this nor inet_ntop6_buf() can fail in practice: the caller sizes
 * `in` to the address and `out` to the longest possible text, and neither
 * buffer allocates.  The status checks are there so that a mistake here would
 * surface as an error rather than as truncated output.
 */
static ares_status_t inet_ntop4_buf(ares_buf_t *in, ares_buf_t *out)
{
  size_t i;

  for (i = 0; i < NS_INADDRSZ; i++) {
    unsigned char octet = 0;
    ares_status_t status;

    if (i > 0) {
      status = ares_buf_append_byte(out, '.');
      if (status != ARES_SUCCESS) {
        return status; /* LCOV_EXCL_LINE: DefensiveCoding */
      }
    }

    status = ares_buf_fetch_bytes(in, &octet, 1);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: DefensiveCoding */
    }

    status = ares_buf_append_num_dec(out, octet, 0);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: DefensiveCoding */
    }
  }

  return ARES_SUCCESS;
}

/* Format the 16 bytes of `in` as an IPv6 address, see inet_ntop4_buf() for
 * why the status checks can't trigger. */
static ares_status_t inet_ntop6_buf(ares_buf_t *in, ares_buf_t *out)
{
  struct {
    ares_ssize_t base;
    size_t       len;
  } best, cur;

  unsigned short word5 = 0;
  unsigned short word7 = 0;
  size_t         i;
  ares_status_t  status;

  /*
   * Pass 1: find the longest run of zero 16-bit words for :: shorthanding
   * (RFC 5952 section 4.2), and record words 5 and 7 for the IPv4-embedded
   * check below.
   */
  best.base = -1;
  best.len  = 0;
  cur.base  = -1;
  cur.len   = 0;

  ares_buf_tag(in);

  for (i = 0; i < (NS_IN6ADDRSZ / NS_INT16SZ); i++) {
    unsigned short u16 = 0;

    status = ares_buf_fetch_be16(in, &u16);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: DefensiveCoding */
    }

    if (i == 5) {
      word5 = u16;
    } else if (i == 7) {
      word7 = u16;
    }

    if (u16 == 0) {
      if (cur.base == -1) {
        cur.base = (ares_ssize_t)i;
        cur.len  = 1;
      } else {
        cur.len++;
      }
    } else {
      if (cur.base != -1) {
        if (best.base == -1 || cur.len > best.len) {
          best = cur;
        }
        cur.base = -1;
      }
    }
  }

  if (cur.base != -1) {
    if (best.base == -1 || cur.len > best.len) {
      best = cur;
    }
  }
  if (best.base != -1 && best.len < 2) {
    best.base = -1;
  }

  /* Pass 2: back to the start of the address, format the result into out. */
  status = ares_buf_tag_rollback(in);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  for (i = 0; i < (NS_IN6ADDRSZ / NS_INT16SZ); i++) {
    unsigned short u16 = 0;

    /* Are we inside the best run of 0x00's? */
    if (best.base != -1 && i >= (size_t)best.base &&
        i < ((size_t)best.base + best.len)) {
      status = ares_buf_consume(in, NS_INT16SZ);
      if (status != ARES_SUCCESS) {
        return status; /* LCOV_EXCL_LINE: DefensiveCoding */
      }
      if (i == (size_t)best.base) {
        status = ares_buf_append_byte(out, ':');
        if (status != ARES_SUCCESS) {
          return status; /* LCOV_EXCL_LINE: DefensiveCoding */
        }
      }
      continue;
    }

    /* Are we following an initial run of 0x00s or any real hex? */
    if (i != 0) {
      status = ares_buf_append_byte(out, ':');
      if (status != ARES_SUCCESS) {
        return status; /* LCOV_EXCL_LINE: DefensiveCoding */
      }
    }

    /* Is this address an encapsulated IPv4? */
    if (i == 6 && best.base == 0 &&
        (best.len == 6 || (best.len == 7 && word7 != 0x0001) ||
         (best.len == 5 && word5 == 0xffff))) {
      status = inet_ntop4_buf(in, out);
      if (status != ARES_SUCCESS) {
        return status; /* LCOV_EXCL_LINE: DefensiveCoding */
      }
      break;
    }

    status = ares_buf_fetch_be16(in, &u16);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: DefensiveCoding */
    }

    /* Lowercase, no leading zeros (RFC 5952 sections 4.1 and 4.3) */
    status = ares_buf_append_num_hex_lower(out, u16, 0);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: DefensiveCoding */
    }
  }

  /* Was it a trailing run of 0x00's? */
  if (best.base != -1 &&
      ((size_t)best.base + best.len) == (NS_IN6ADDRSZ / NS_INT16SZ)) {
    status = ares_buf_append_byte(out, ':');
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: DefensiveCoding */
    }
  }

  return ARES_SUCCESS;
}

/* char *
 * inet_ntop(af, src, dst, size)
 *     convert a network format address to presentation format.
 * return:
 *     pointer to presentation format address (`dst'), or NULL (see errno).
 * author:
 *     Paul Vixie, 1996.
 */
const char *ares_inet_ntop(int af, const void *src, char *dst,
                           ares_socklen_t size)
{
  /* Longest possible text.  The NULL terminator counted by sizeof() is the
   * byte ares_buf_init_fixed() holds back. */
  unsigned char tmp[sizeof("ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255")];
  ares_buf_t    in;
  ares_buf_t    out;
  size_t        src_len;
  size_t        min_size = 0;
  ares_status_t status;

  switch (af) {
    case AF_INET:
      src_len = NS_INADDRSZ;
      /* An IPv4 destination has always needed room for the longest address,
       * whatever the address being formatted. */
      min_size = sizeof("255.255.255.255");
      break;
    case AF_INET6:
      src_len = NS_IN6ADDRSZ;
      break;
    default:
      SET_SOCKERRNO(EAFNOSUPPORT);
      return NULL;
  }

  if ((size_t)size < min_size) {
    SET_SOCKERRNO(ENOSPC);
    return NULL;
  }

  /* Both buffer objects and the storage for the text live on the stack.
   * Nothing below allocates, so formatting a valid address can't fail and
   * there is nothing to clean up. */
  status = ares_buf_init_const(&in, (const unsigned char *)src, src_len);
  if (status == ARES_SUCCESS) {
    status = ares_buf_init_fixed(&out, tmp, sizeof(tmp));
  }

  if (status == ARES_SUCCESS) {
    if (af == AF_INET) {
      status = inet_ntop4_buf(&in, &out);
    } else {
      status = inet_ntop6_buf(&in, &out);
    }
  }

  /*
   * Check for overflow, copy, and we're done.  The fetch fails without
   * touching dst if the text and its NULL terminator don't fit in size.
   */
  if (status == ARES_SUCCESS) {
    ares_buf_tag(&out);
    status = ares_buf_consume(&out, ares_buf_len(&out));
  }

  if (status == ARES_SUCCESS) {
    status = ares_buf_tag_fetch_string(&out, dst, (size_t)size,
                                       ARES_BUF_CHARSET_ASCII);
  }

  if (status != ARES_SUCCESS) {
    SET_SOCKERRNO(ENOSPC);
    return NULL;
  }

  return dst;
}
