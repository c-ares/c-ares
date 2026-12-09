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
#  undef ENOMEM
#  define ENOMEM WSA_NOT_ENOUGH_MEMORY
#else
#  define SOCKERRNO        (errno)
#  define SET_SOCKERRNO(x) (errno = (x))
#endif

static ares_status_t append_hex_lower(ares_buf_t *buf, unsigned short num)
{
  size_t len;
  size_t i;

  len = ares_count_hexdigits(num);
  for (i = len; i > 0; i--) {
    unsigned int  nibble = (unsigned int)((num >> ((i - 1) * 4)) & 0xFU);
    unsigned char ch =
      (unsigned char)((nibble < 10) ? ('0' + nibble) : ('a' + (nibble - 10)));
    ares_status_t status = ares_buf_append_byte(buf, ch);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }
  return ARES_SUCCESS;
}

static ares_status_t inet_ntop4_buf(ares_buf_t *in, ares_buf_t *out)
{
  size_t i;

  for (i = 0; i < NS_INADDRSZ; i++) {
    unsigned char octet = 0;
    ares_status_t status;

    if (i > 0) {
      status = ares_buf_append_byte(out, '.');
      if (status != ARES_SUCCESS) {
        return status; /* LCOV_EXCL_LINE: OutOfMemory */
      }
    }

    status = ares_buf_fetch_bytes(in, &octet, 1);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: DefensiveCoding */
    }

    status = ares_buf_append_num_dec(out, octet, 0);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  return ARES_SUCCESS;
}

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

  for (i = 0; i < (NS_IN6ADDRSZ / NS_INT16SZ); i++) {
    unsigned short word = 0;

    status = ares_buf_fetch_be16(in, &word);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: DefensiveCoding */
    }

    if (i == 5) {
      word5 = word;
    } else if (i == 7) {
      word7 = word;
    }

    if (word == 0) {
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

  /* Pass 2: format the result into out. */
  status = ares_buf_set_position(in, 0);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  for (i = 0; i < (NS_IN6ADDRSZ / NS_INT16SZ); i++) {
    unsigned short word = 0;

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
          return status; /* LCOV_EXCL_LINE: OutOfMemory */
        }
      }
      continue;
    }

    /* Are we following an initial run of 0x00s or any real hex? */
    if (i != 0) {
      status = ares_buf_append_byte(out, ':');
      if (status != ARES_SUCCESS) {
        return status; /* LCOV_EXCL_LINE: OutOfMemory */
      }
    }

    /* Is this address an encapsulated IPv4? */
    if (i == 6 && best.base == 0 &&
        (best.len == 6 || (best.len == 7 && word7 != 0x0001) ||
         (best.len == 5 && word5 == 0xffff))) {
      status = inet_ntop4_buf(in, out);
      if (status != ARES_SUCCESS) {
        return status; /* LCOV_EXCL_LINE: OutOfMemory */
      }
      break;
    }

    status = ares_buf_fetch_be16(in, &word);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: DefensiveCoding */
    }

    status = append_hex_lower(out, word);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  /* Was it a trailing run of 0x00's? */
  if (best.base != -1 &&
      ((size_t)best.base + best.len) == (NS_IN6ADDRSZ / NS_INT16SZ)) {
    status = ares_buf_append_byte(out, ':');
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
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
  ares_buf_t   *in      = NULL;
  ares_buf_t   *out     = NULL;
  char         *str     = NULL;
  size_t        str_len = 0;
  size_t        in_len;
  size_t        dst_size;
  ares_status_t status;
  const char   *ret = NULL;

  switch (af) {
    case AF_INET:
      in_len = NS_INADDRSZ;
      break;
    case AF_INET6:
      in_len = NS_IN6ADDRSZ;
      break;
    default:
      SET_SOCKERRNO(EAFNOSUPPORT);
      return NULL;
  }

  if (src == NULL || dst == NULL || (ares_ssize_t)size <= 0) {
    SET_SOCKERRNO(ENOSPC);
    return NULL;
  }

  dst_size = (size_t)size;

  in = ares_buf_create_const((const unsigned char *)src, in_len);
  if (in == NULL) {
    SET_SOCKERRNO(ENOMEM); /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;             /* LCOV_EXCL_LINE: OutOfMemory */
  }

  out = ares_buf_create();
  if (out == NULL) {
    SET_SOCKERRNO(ENOMEM); /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;             /* LCOV_EXCL_LINE: OutOfMemory */
  }

  if (af == AF_INET) {
    status = inet_ntop4_buf(in, out);
  } else {
    status = inet_ntop6_buf(in, out);
  }

  if (status != ARES_SUCCESS) {
    SET_SOCKERRNO(ENOMEM); /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;             /* LCOV_EXCL_LINE: OutOfMemory */
  }

  str = ares_buf_finish_str(out, &str_len);
  out = NULL;
  if (str == NULL) {
    SET_SOCKERRNO(ENOMEM); /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;             /* LCOV_EXCL_LINE: OutOfMemory */
  }

  if (str_len >= dst_size) {
    SET_SOCKERRNO(ENOSPC);
    goto done;
  }

  ares_strcpy(dst, str, dst_size);
  ret = dst;

done:
  ares_free(str);
  ares_buf_destroy(out);
  ares_buf_destroy(in);
  return ret;
}
