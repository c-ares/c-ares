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

static const char *inet_ntop4(const unsigned char *src, char *dst, size_t size);
static const char *inet_ntop6(const unsigned char *src, char *dst, size_t size);

static unsigned char hex_digit(unsigned int digit)
{
  if (digit < 10) {
    return (unsigned char)('0' + digit);
  }
  return (unsigned char)('a' + digit - 10);
}

static ares_status_t fetch_word(ares_buf_t *in, unsigned short *word)
{
  unsigned char  hi     = 0;
  unsigned char  lo     = 0;
  ares_status_t  status = ARES_SUCCESS;

  status = ares_buf_fetch_bytes(in, &hi, 1);
  if (status != ARES_SUCCESS) {
    return status;
  }
  status = ares_buf_fetch_bytes(in, &lo, 1);
  if (status != ARES_SUCCESS) {
    return status;
  }
  *word = (unsigned short)(((unsigned int)hi << 8) | (unsigned int)lo);
  return ARES_SUCCESS;
}

static ares_status_t append_ipv4(ares_buf_t *in, ares_buf_t *out)
{
  size_t         i;
  unsigned char  byte   = 0;
  ares_status_t  status = ARES_SUCCESS;

  for (i = 0; i < 4; i++) {
    status = ares_buf_fetch_bytes(in, &byte, 1);
    if (status != ARES_SUCCESS) {
      return status;
    }
    if (i != 0) {
      status = ares_buf_append_byte(out, (unsigned char)'.');
      if (status != ARES_SUCCESS) {
        return status;
      }
    }
    status = ares_buf_append_num_dec(out, byte, 0);
    if (status != ARES_SUCCESS) {
      return status;
    }
  }
  return ARES_SUCCESS;
}

static ares_status_t append_hex_word(ares_buf_t *out, unsigned short word)
{
  size_t         i;
  unsigned int   digit;
  ares_bool_t    started = ARES_FALSE;
  ares_status_t  status  = ARES_SUCCESS;

  for (i = 0; i < 4; i++) {
    digit = ((unsigned int)word >> ((3 - i) * 4)) & 0xf;
    if (digit == 0 && !started && i < 3) {
      continue;
    }
    started = ARES_TRUE;
    status  = ares_buf_append_byte(out, hex_digit(digit));
    if (status != ARES_SUCCESS) {
      return status;
    }
  }
  return ARES_SUCCESS;
}

static const char *finish_ntop(ares_buf_t *out, char *dst, size_t size)
{
  char  *str;
  size_t len = 0;

  str = ares_buf_finish_str(out, &len);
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

static const char *inet_ntop4(const unsigned char *src, char *dst, size_t size)
{
  ares_buf_t    *in;
  ares_buf_t    *out;
  ares_status_t  status;

  in  = ares_buf_create_const(src, 4);
  out = ares_buf_create();
  if (in == NULL || out == NULL) {
    ares_buf_destroy(in);
    ares_buf_destroy(out);
    SET_SOCKERRNO(ENOMEM); /* LCOV_EXCL_LINE: OutOfMemory */
    return NULL;
  }
  status = append_ipv4(in, out);
  ares_buf_destroy(in);
  if (status != ARES_SUCCESS) {
    ares_buf_destroy(out);
    SET_SOCKERRNO(ENOMEM); /* LCOV_EXCL_LINE: OutOfMemory */
    return NULL;
  }
  return finish_ntop(out, dst, size);
}

static const char *inet_ntop6(const unsigned char *src, char *dst, size_t size)
{
  ares_buf_t     *in;
  ares_buf_t     *out;
  ares_status_t   status     = ARES_SUCCESS;
  ares_ssize_t    best_base  = -1;
  size_t          best_len   = 0;
  ares_ssize_t    cur_base   = -1;
  size_t          cur_len    = 0;
  unsigned short  word       = 0;
  unsigned short  word5      = 0;
  unsigned short  word7      = 0;
  size_t          i;
  ares_bool_t     need_colon = ARES_FALSE;
  ares_bool_t     ipv4       = ARES_FALSE;

  in  = ares_buf_create_const(src, NS_IN6ADDRSZ);
  out = ares_buf_create();
  if (in == NULL || out == NULL) {
    ares_buf_destroy(in);
    ares_buf_destroy(out);
    SET_SOCKERRNO(ENOMEM); /* LCOV_EXCL_LINE: OutOfMemory */
    return NULL;
  }

  for (i = 0; i < (NS_IN6ADDRSZ / NS_INT16SZ); i++) {
    status = fetch_word(in, &word);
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
      if (cur_base == -1) {
        cur_base = (ares_ssize_t)i;
        cur_len  = 1;
      } else {
        cur_len++;
      }
    } else {
      if (cur_base != -1) {
        if (best_base == -1 || cur_len > best_len) {
          best_base = cur_base;
          best_len  = cur_len;
        }
        cur_base = -1;
        cur_len  = 0;
      }
    }
  }
  if (cur_base != -1) {
    if (best_base == -1 || cur_len > best_len) {
      best_base = cur_base;
      best_len  = cur_len;
    }
  }
  if (best_base != -1 && best_len < 2) {
    best_base = -1;
    best_len  = 0;
  }
  ipv4 = (best_base == 0 &&
          (best_len == 6 || (best_len == 7 && word7 != 0x0001) ||
           (best_len == 5 && word5 == 0xffff)))
           ? ARES_TRUE
           : ARES_FALSE;

  ares_buf_rewind(in);
  for (i = 0; i < (NS_IN6ADDRSZ / NS_INT16SZ) && status == ARES_SUCCESS;
       i++) {
    if (best_base != -1 && i >= (size_t)best_base &&
        i < ((size_t)best_base + best_len)) {
      if (i == (size_t)best_base) {
        status = ares_buf_append_str(out, "::");
        if (status != ARES_SUCCESS) {
          break;
        }
      }
      status     = fetch_word(in, &word);
      need_colon = ARES_FALSE;
      continue;
    }
    if (need_colon) {
      status = ares_buf_append_byte(out, (unsigned char)':');
      if (status != ARES_SUCCESS) {
        break;
      }
    }
    if (i == 6 && ipv4) {
      status = append_ipv4(in, out);
      break;
    }
    status = fetch_word(in, &word);
    if (status != ARES_SUCCESS) {
      break;
    }
    status     = append_hex_word(out, word);
    need_colon = ARES_TRUE;
  }
  ares_buf_destroy(in);
  if (status != ARES_SUCCESS) {
    ares_buf_destroy(out);
    SET_SOCKERRNO(ENOMEM); /* LCOV_EXCL_LINE: OutOfMemory */
    return NULL;
  }
  return finish_ntop(out, dst, size);
}
