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

/*
 * WARNING: Don't even consider trying to compile this on a system where
 * sizeof(int) < 4.  sizeof(int) > 4 is fine; all the world's not a VAX.
 */

static const char *inet_ntop4(const unsigned char *src, char *dst, size_t size);
static const char *inet_ntop6(const unsigned char *src, char *dst, size_t size);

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
  switch (af) {
    case AF_INET:
      return inet_ntop4(src, dst, (size_t)size);
    case AF_INET6:
      return inet_ntop6(src, dst, (size_t)size);
    default:
      break;
  }
  SET_SOCKERRNO(EAFNOSUPPORT);
  return NULL;
}

static ares_status_t inet_ntop_append_ipv4(ares_buf_t *in, ares_buf_t *out)
{
  size_t          i;
  unsigned char   byte   = 0;
  ares_status_t   status = ARES_SUCCESS;

  for (i = 0; i < 4 && status == ARES_SUCCESS; i++) {
    status = ares_buf_fetch_bytes(in, &byte, 1);
    if (status == ARES_SUCCESS && i != 0) {
      status = ares_buf_append_byte(out, (unsigned char)'.');
    }
    if (status == ARES_SUCCESS) {
      status = ares_buf_append_num_dec(out, byte, 0);
    }
  }
  return status;
}

static ares_status_t inet_ntop_append_hex_word(ares_buf_t *out,
                                               unsigned short word)
{
  size_t        i;
  unsigned int  digit;
  ares_bool_t   started = ARES_FALSE;
  ares_status_t status  = ARES_SUCCESS;

  for (i = 0; i < 4 && status == ARES_SUCCESS; i++) {
    digit = ((unsigned int)word >> ((3 - i) * 4)) & 0xf;
    if (digit == 0 && !started && i < 3) {
      continue;
    }
    started = ARES_TRUE;
    status  = ares_buf_append_byte(
      out, (unsigned char)(digit < 10 ? '0' + digit : 'a' + digit - 10));
  }
  return status;
}

static const char *inet_ntop_copy_result(ares_buf_t *buf, char *dst,
                                         size_t size)
{
  char  *str;
  size_t len = 0;

  str = ares_buf_finish_str(buf, &len);
  if (str == NULL) {
    SET_SOCKERRNO(ENOMEM); /* LCOV_EXCL_LINE: OutOfMemory */
    return NULL;
  }
  if (len >= size) {
    ares_free(str);
    SET_SOCKERRNO(ENOSPC);
    return NULL;
  }
  memcpy(dst, str, len + 1);
  ares_free(str);
  return dst;
}

/* const char *
 * inet_ntop4(src, dst, size)
 *     format an IPv4 address
 * return:
 *     `dst' (as a const)
 * notes:
 *     (1) uses no statics
 *     (2) takes a unsigned char* not an in_addr as input
 * author:
 *     Paul Vixie, 1996.
 */
static const char *inet_ntop4(const unsigned char *src, char *dst, size_t size)
{
  ares_buf_t   *in;
  ares_buf_t   *out;
  ares_status_t status;

  in  = ares_buf_create_const(src, 4);
  out = ares_buf_create();
  if (in == NULL || out == NULL) {
    ares_buf_destroy(in);
    ares_buf_destroy(out);
    SET_SOCKERRNO(ENOMEM); /* LCOV_EXCL_LINE: OutOfMemory */
    return NULL;
  }
  status = inet_ntop_append_ipv4(in, out);
  ares_buf_destroy(in);
  if (status != ARES_SUCCESS) {
    ares_buf_destroy(out);
    SET_SOCKERRNO(ENOMEM); /* LCOV_EXCL_LINE: OutOfMemory */
    return NULL;
  }
  return inet_ntop_copy_result(out, dst, size);
}

/* const char *
 * inet_ntop6(src, dst, size)
 *     convert IPv6 binary address into presentation (printable) format
 * author:
 *     Paul Vixie, 1996.
 */
static const char *inet_ntop6(const unsigned char *src, char *dst, size_t size)
{
  ares_buf_t    *in;
  ares_buf_t    *out;
  ares_status_t  status = ARES_SUCCESS;
  struct {
    ares_ssize_t base;
    size_t       len;
  } best, cur;
  unsigned short word       = 0;
  unsigned short word5      = 0;
  unsigned short word7      = 0;
  size_t         i;
  ares_bool_t    need_colon = ARES_FALSE;
  ares_bool_t    ipv4       = ARES_FALSE;

  in  = ares_buf_create_const(src, NS_IN6ADDRSZ);
  out = ares_buf_create();
  if (in == NULL || out == NULL) {
    ares_buf_destroy(in);
    ares_buf_destroy(out);
    SET_SOCKERRNO(ENOMEM); /* LCOV_EXCL_LINE: OutOfMemory */
    return NULL;
  }

  /*
   * Find the longest run of 0x00's in src[] for :: shorthanding.
   */
  best.base = -1;
  best.len  = 0;
  cur.base  = -1;
  cur.len   = 0;
  for (i = 0; i < (NS_IN6ADDRSZ / NS_INT16SZ) && status == ARES_SUCCESS;
       i++) {
    status = ares_buf_fetch_be16(in, &word);
    if (status != ARES_SUCCESS) {
      break;
    }
    if (i == 5) {
      word5 = word;
    }
    if (i == 7) {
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
  /* Is this address an encapsulated IPv4? */
  ipv4 = (best.base == 0 &&
          (best.len == 6 || (best.len == 7 && word7 != 0x0001) ||
           (best.len == 5 && word5 == 0xffff)))
           ? ARES_TRUE
           : ARES_FALSE;

  /*
   * Format the result.
   */
  ares_buf_rewind(in);
  for (i = 0; i < (NS_IN6ADDRSZ / NS_INT16SZ) && status == ARES_SUCCESS;
       i++) {
    /* Are we inside the best run of 0x00's? */
    if (best.base != -1 && i >= (size_t)best.base &&
        i < ((size_t)best.base + best.len)) {
      if (i == (size_t)best.base) {
        status = ares_buf_append_str(out, "::");
      }
      if (status == ARES_SUCCESS) {
        status = ares_buf_fetch_be16(in, &word);
      }
      need_colon = ARES_FALSE;
      continue;
    }
    /* Are we following an initial run of 0x00s or any real hex? */
    if (need_colon) {
      status = ares_buf_append_byte(out, (unsigned char)':');
    }
    if (status == ARES_SUCCESS && i == 6 && ipv4) {
      status = inet_ntop_append_ipv4(in, out);
      break;
    }
    if (status == ARES_SUCCESS) {
      status = ares_buf_fetch_be16(in, &word);
    }
    if (status == ARES_SUCCESS) {
      status = inet_ntop_append_hex_word(out, word);
    }
    need_colon = ARES_TRUE;
  }
  ares_buf_destroy(in);
  if (status != ARES_SUCCESS) {
    ares_buf_destroy(out);
    SET_SOCKERRNO(ENOMEM); /* LCOV_EXCL_LINE: OutOfMemory */
    return NULL;
  }

  /*
   * Check for overflow, copy, and we're done.
   */
  return inet_ntop_copy_result(out, dst, size);
}
