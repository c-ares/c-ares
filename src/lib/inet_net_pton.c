/*
 * Copyright (c) 2012 by Gilles Chehade <gilles@openbsd.org>
 * Copyright (c) 1996,1999 by Internet Software Consortium.
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND INTERNET SOFTWARE CONSORTIUM DISCLAIMS
 * ALL WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL INTERNET SOFTWARE
 * CONSORTIUM BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL
 * DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR
 * PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS
 * ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS
 * SOFTWARE.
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
#include "ares_inet_net_pton.h"

#ifdef USE_WINSOCK
#  define SET_SOCKERRNO(x) (WSASetLastError((int)(x)))
#  undef EMSGSIZE
#  define EMSGSIZE WSAEMSGSIZE
#  undef ENOENT
#  define ENOENT WSA_INVALID_PARAMETER
#  undef EAFNOSUPPORT
#  define EAFNOSUPPORT WSAEAFNOSUPPORT
#  undef ENOMEM
#  define ENOMEM WSA_NOT_ENOUGH_MEMORY
#else
#  define SET_SOCKERRNO(x) (errno = (x))
#endif

const struct ares_in6_addr ares_in6addr_any = { { { 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                                    0, 0, 0, 0, 0, 0, 0 } } };

/* The parsers in this file read their input through ares_buf_t and report
 * one of these outcomes.  The public entry points translate them to the
 * historic errno values:
 *   ARES_SUCCESS  - parsed
 *   ARES_EBADSTR  - not a valid address or network (ENOENT)
 *   ARES_EBADRESP - valid so far, but does not fit in the destination
 *                   (EMSGSIZE)
 *   ARES_ENOMEM   - out of memory (ENOMEM)
 */

/*! Value of an ASCII hexadecimal digit.
 *
 *  \param[in] c  Character for which ares_isxdigit() is true.
 *  \return value 0 to 15
 */
static unsigned int ares_pton_xdigit_val(unsigned char c)
{
  if (ares_isdigit(c)) {
    return (unsigned int)(c - '0');
  }
  return (unsigned int)(ares_tolower(c) - 'a') + 10;
}

/*! Consume a run of decimal digits and return their value.  At least one
 *  digit must be present.  Leading zeros are accepted.
 *
 *  \param[in]  buf  Buffer positioned at the first digit.
 *  \param[in]  max  Largest value accepted.
 *  \param[out] val  Parsed value.
 *  \return ARES_SUCCESS, or ARES_EBADSTR if there is no digit or the value
 *          exceeds max.
 */
static ares_status_t ares_pton_fetch_dec(ares_buf_t *buf, size_t max,
                                         size_t *val)
{
  unsigned char c;
  size_t        ndigits = 0;

  *val = 0;
  while (ares_buf_peek_byte(buf, &c) == ARES_SUCCESS && ares_isdigit(c)) {
    ares_buf_consume(buf, 1);
    *val = (*val * 10) + (size_t)(c - '0');
    if (*val > max) {
      return ARES_EBADSTR;
    }
    ndigits++;
  }

  return (ndigits == 0) ? ARES_EBADSTR : ARES_SUCCESS;
}

/*! Check for a "0x" or "0X" prefix that is followed by a hexadecimal digit
 *  and, if found, consume the prefix.
 *
 *  \param[in] buf  Buffer to inspect.
 *  \return ARES_TRUE if the prefix was found and consumed, otherwise
 *          ARES_FALSE with the buffer unchanged.
 */
static ares_bool_t ares_pton_consume_hex_prefix(ares_buf_t *buf)
{
  unsigned char c;

  if (!ares_buf_begins_with(buf, (const unsigned char *)"0x", 2) &&
      !ares_buf_begins_with(buf, (const unsigned char *)"0X", 2)) {
    return ARES_FALSE;
  }

  ares_buf_tag(buf);
  ares_buf_consume(buf, 2);
  if (ares_buf_peek_byte(buf, &c) != ARES_SUCCESS || !ares_isxdigit(c)) {
    ares_buf_tag_rollback(buf);
    return ARES_FALSE;
  }
  ares_buf_tag_clear(buf);
  return ARES_TRUE;
}

/*! Convert an IPv4 network number from presentation to network format.
 *  Accepts a hexadecimal string ("0x" followed by nybbles) or dotted decimal
 *  octets, and, if allow_cidr is true, a trailing "/bits" width.  The whole
 *  remaining buffer must be consumed for the parse to succeed.
 *
 *  Without a "/bits" width the width is imputed from the address class and
 *  widened to cover the octets that were given.  Network byte order is
 *  assumed, so 192.5.5.240/28 has 0b11110000 in its fourth octet.
 *
 *  \param[in]  buf         Buffer holding the text to parse.
 *  \param[out] dst         Destination, must be zero filled by the caller.
 *  \param[in]  size        Size of dst in bytes.
 *  \param[in]  allow_cidr  Whether a "/bits" suffix is accepted.
 *  \param[out] bits        Number of bits in the network, given or imputed.
 *  \return ARES_SUCCESS, ARES_EBADSTR if this is not an IPv4 network
 *          specification (including a "/bits" suffix when allow_cidr is
 *          false), or ARES_EBADRESP if it does not fit in dst.
 */
static ares_status_t ares_pton_ipv4_buf(ares_buf_t *buf, unsigned char *dst,
                                        size_t size, ares_bool_t allow_cidr,
                                        size_t *bits)
{
  unsigned char c;
  size_t        cnt       = 0; /* octets written to dst */
  ares_bool_t   have_bits = ARES_FALSE;

  *bits = 0;

  if (ares_pton_consume_hex_prefix(buf)) {
    /* Hexadecimal: eat nybble string. */
    unsigned int nybble      = 0;
    ares_bool_t  have_nybble = ARES_FALSE;

    if (size == 0) {
      return ARES_EBADRESP;
    }
    while (ares_buf_peek_byte(buf, &c) == ARES_SUCCESS && ares_isxdigit(c)) {
      ares_buf_consume(buf, 1);
      if (!have_nybble) {
        nybble      = ares_pton_xdigit_val(c);
        have_nybble = ARES_TRUE;
        continue;
      }
      if (cnt >= size) {
        return ARES_EBADRESP;
      }
      dst[cnt++]  = (unsigned char)((nybble << 4) | ares_pton_xdigit_val(c));
      have_nybble = ARES_FALSE;
    }
    if (have_nybble) { /* Odd trailing nybble */
      if (cnt >= size) {
        return ARES_EBADRESP;
      }
      dst[cnt++] = (unsigned char)(nybble << 4);
    }
  } else {
    /* Decimal: eat dotted digit string. */
    for (;;) {
      size_t octet;

      if (ares_pton_fetch_dec(buf, 255, &octet) != ARES_SUCCESS) {
        return ARES_EBADSTR;
      }
      if (cnt >= size) {
        return ARES_EBADRESP;
      }
      dst[cnt++] = (unsigned char)octet;

      if (ares_buf_peek_byte(buf, &c) != ARES_SUCCESS || c == '/') {
        break;
      }
      if (c != '.') {
        return ARES_EBADSTR;
      }
      ares_buf_consume(buf, 1);
    }
  }

  /* CIDR width specifier.  Nothing can follow it. */
  if (ares_buf_peek_byte(buf, &c) == ARES_SUCCESS) {
    if (!allow_cidr || c != '/') {
      return ARES_EBADSTR;
    }
    ares_buf_consume(buf, 1);
    if (ares_pton_fetch_dec(buf, 32, bits) != ARES_SUCCESS) {
      return ARES_EBADSTR;
    }
    if (ares_buf_len(buf) != 0) {
      return ARES_EBADSTR;
    }
    have_bits = ARES_TRUE;
  }

  /* If no CIDR spec was given, infer width from net class. */
  if (!have_bits) {
    if (dst[0] >= 240) {        /* Class E */
      *bits = 32;
    } else if (dst[0] >= 224) { /* Class D */
      *bits = 8;
    } else if (dst[0] >= 192) { /* Class C */
      *bits = 24;
    } else if (dst[0] >= 128) { /* Class B */
      *bits = 16;
    } else {                    /* Class A */
      *bits = 8;
    }
    /* If imputed mask is narrower than specified octets, widen. */
    if (*bits < cnt * 8) {
      *bits = cnt * 8;
    }
    /* If there are no additional bits specified for a class D address adjust
     * bits to 4. */
    if (*bits == 8 && dst[0] == 224) {
      *bits = 4;
    }
  }

  /* The network must cover the actual mask.  dst is already zero filled, so
   * only the room needs checking. */
  if ((*bits + 7) / 8 > size) {
    return ARES_EBADRESP;
  }

  return ARES_SUCCESS;
}

/*! Convert an IPv6 address from presentation to network format, RFC 4291
 *  Section 2.2: groups of up to 4 hexadecimal digits separated by ':', at
 *  most one "::" standing for one or more zero groups, and optionally a
 *  dotted decimal IPv4 address in the last 32 bits.  The whole buffer must
 *  be consumed for the parse to succeed.
 *
 *  \param[in]  buf  Buffer holding the text to parse.
 *  \param[out] dst  Destination of NS_IN6ADDRSZ bytes, written only on
 *                   success.
 *  \return ARES_SUCCESS, or ARES_EBADSTR if this is not an IPv6 address.
 */
static ares_status_t ares_pton_ipv6_buf(ares_buf_t *buf, unsigned char *dst)
{
  unsigned char tmp[NS_IN6ADDRSZ];
  unsigned char c;
  size_t        cnt      = 0; /* bytes written to tmp */
  size_t        gap      = 0; /* offset in tmp where "::" was seen */
  ares_bool_t   have_gap = ARES_FALSE;
  unsigned int  val      = 0; /* value of the current group */
  size_t        ndigits  = 0; /* hex digits in the current group */

  memset(tmp, 0, sizeof(tmp));

  /* A leading ':' is only valid as part of "::".  Consume the first one so
   * the loop below sees the second as an empty group. */
  if (ares_buf_begins_with(buf, (const unsigned char *)":", 1)) {
    if (!ares_buf_begins_with(buf, (const unsigned char *)"::", 2)) {
      return ARES_EBADSTR;
    }
    ares_buf_consume(buf, 1);
  }

  /* The tag always marks the start of the current group so an embedded IPv4
   * address can be re-read from there. */
  ares_buf_tag(buf);

  while (ares_buf_peek_byte(buf, &c) == ARES_SUCCESS) {
    if (ares_isxdigit(c)) {
      if (ndigits >= 4) {
        return ARES_EBADSTR;
      }
      ares_buf_consume(buf, 1);
      val = (val << 4) | ares_pton_xdigit_val(c);
      ndigits++;
      continue;
    }

    if (c == ':') {
      ares_buf_consume(buf, 1);
      ares_buf_tag(buf);
      if (ndigits == 0) {
        /* "::", allowed once */
        if (have_gap) {
          return ARES_EBADSTR;
        }
        have_gap = ARES_TRUE;
        gap      = cnt;
        continue;
      }
      /* A group may not be followed by a lone trailing ':' */
      if (ares_buf_len(buf) == 0) {
        return ARES_EBADSTR;
      }
      if (cnt + NS_INT16SZ > sizeof(tmp)) {
        return ARES_EBADSTR;
      }
      tmp[cnt++] = (unsigned char)((val >> 8) & 0xff);
      tmp[cnt++] = (unsigned char)(val & 0xff);
      val        = 0;
      ndigits    = 0;
      continue;
    }

    if (c == '.' && cnt + NS_INADDRSZ <= sizeof(tmp)) {
      /* Embedded IPv4: re-read the current group as dotted decimal, it must
       * run to the end of the input. */
      size_t bits;

      ares_buf_tag_rollback(buf);
      if (ares_pton_ipv4_buf(buf, tmp + cnt, NS_INADDRSZ, ARES_FALSE, &bits) !=
          ARES_SUCCESS) {
        return ARES_EBADSTR;
      }
      cnt     += NS_INADDRSZ;
      ndigits  = 0;
      break;
    }

    return ARES_EBADSTR;
  }

  if (ndigits > 0) {
    if (cnt + NS_INT16SZ > sizeof(tmp)) {
      return ARES_EBADSTR;
    }
    tmp[cnt++] = (unsigned char)((val >> 8) & 0xff);
    tmp[cnt++] = (unsigned char)(val & 0xff);
  }

  if (have_gap) {
    /* "::" must stand for at least one group.  Move what followed it to the
     * end and zero the gap. */
    size_t tail = cnt - gap;

    if (cnt == sizeof(tmp)) {
      return ARES_EBADSTR;
    }
    memmove(tmp + sizeof(tmp) - tail, tmp + gap, tail);
    memset(tmp + gap, 0, sizeof(tmp) - cnt);
    cnt = sizeof(tmp);
  }

  if (cnt != sizeof(tmp)) {
    return ARES_EBADSTR;
  }

  memcpy(dst, tmp, sizeof(tmp));
  return ARES_SUCCESS;
}

/*! Convert an IPv6 network, an address optionally followed by "/bits", from
 *  presentation to network format (RFC 4291 Section 2.3).  The width is in
 *  the range 0 to 128, has no leading zeros, and defaults to 128.
 *
 *  \param[in]  buf   Buffer holding the text to parse.
 *  \param[out] dst   Destination.  On success it is zero filled and the
 *                    first (bits + 7) / 8 bytes of the address are written.
 *  \param[in]  size  Size of dst in bytes.
 *  \param[out] bits  Number of bits in the network.
 *  \return ARES_SUCCESS, ARES_EBADSTR if this is not an IPv6 network,
 *          ARES_EBADRESP if it does not fit in dst, or ARES_ENOMEM.
 */
static ares_status_t ares_pton_ipv6_net_buf(ares_buf_t *buf, unsigned char *dst,
                                            size_t size, size_t *bits)
{
  struct ares_in6_addr in6;
  ares_buf_t          *addrbuf = NULL;
  ares_status_t        status;
  unsigned char        c;
  size_t               bytes;

  *bits = 128;

  /* Address is everything up to the first '/' */
  ares_buf_tag(buf);
  if (ares_buf_consume_until_charset(buf, (const unsigned char *)"/", 1,
                                     ARES_FALSE) == 0) {
    return ARES_EBADSTR;
  }
  status = ares_buf_tag_fetch_constbuf(buf, &addrbuf);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }
  status = ares_pton_ipv6_buf(addrbuf, (unsigned char *)&in6);
  ares_buf_destroy(addrbuf);
  if (status != ARES_SUCCESS) {
    return status;
  }

  if (ares_buf_len(buf) != 0) {
    /* Skip over the '/', nothing but the width can follow it. */
    ares_buf_consume(buf, 1);

    /* No leading zeros */
    if (ares_buf_len(buf) > 1 && ares_buf_peek_byte(buf, &c) == ARES_SUCCESS &&
        c == '0') {
      return ARES_EBADSTR;
    }
    if (ares_pton_fetch_dec(buf, 128, bits) != ARES_SUCCESS) {
      return ARES_EBADSTR;
    }
    if (ares_buf_len(buf) != 0) {
      return ARES_EBADSTR;
    }
  }

  bytes = (*bits + 7) / 8;
  if (bytes > size) {
    return ARES_EBADRESP;
  }

  /* Only the first (bits+7)/8 bytes carry the network, zero the remainder of
   * the caller's buffer so it never holds uninitialized data. */
  memset(dst, 0, size);
  memcpy(dst, &in6, bytes);
  return ARES_SUCCESS;
}

/*! Address family specific parser selection for ares_pton_parse() */
typedef enum {
  ARES_PTON_IPV4_NET, /*!< IPv4 network, "/bits" allowed */
  ARES_PTON_IPV4,     /*!< IPv4 address, "/bits" rejected */
  ARES_PTON_IPV6_NET, /*!< IPv6 network, "/bits" allowed */
  ARES_PTON_IPV6      /*!< IPv6 address, "/bits" rejected */
} ares_pton_form_t;

/*! Wrap a NUL terminated string in an ares_buf_t and run the requested
 *  parser over it.
 *
 *  \param[in]  form  Which parser to run.
 *  \param[in]  src   NUL terminated presentation form.
 *  \param[out] dst   Destination buffer.
 *  \param[in]  size  Size of dst in bytes (unused for ARES_PTON_IPV6, which
 *                    always writes NS_IN6ADDRSZ bytes).
 *  \param[out] bits  Number of bits in the network (unchanged for
 *                    ARES_PTON_IPV6).
 *  \return ARES_SUCCESS, ARES_EBADSTR (not valid), ARES_EBADRESP (does not
 *          fit) or ARES_ENOMEM.
 */
static ares_status_t ares_pton_parse(ares_pton_form_t form, const char *src,
                                     unsigned char *dst, size_t size,
                                     size_t *bits)
{
  ares_buf_t   *buf    = NULL;
  ares_status_t status = ARES_EBADSTR;
  size_t        len    = ares_strlen(src);

  if (form == ARES_PTON_IPV4_NET || form == ARES_PTON_IPV4) {
    /* Zero filled even when the parse fails */
    memset(dst, 0, size);
  }

  if (form == ARES_PTON_IPV6_NET && len >= INET6_ADDRSTRLEN + sizeof("/128")) {
    /* Longer than any valid IPv6 network */
    status = ARES_EBADRESP;
    goto done;
  }

  /* An empty string is never valid, and can't be wrapped. */
  if (len == 0) {
    goto done;
  }

  buf = ares_buf_create_const((const unsigned char *)src, len);
  if (buf == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }

  switch (form) {
    case ARES_PTON_IPV4_NET:
      status = ares_pton_ipv4_buf(buf, dst, size, ARES_TRUE, bits);
      break;
    case ARES_PTON_IPV4:
      status = ares_pton_ipv4_buf(buf, dst, size, ARES_FALSE, bits);
      break;
    case ARES_PTON_IPV6_NET:
      status = ares_pton_ipv6_net_buf(buf, dst, size, bits);
      break;
    case ARES_PTON_IPV6:
      status = ares_pton_ipv6_buf(buf, dst);
      break;
  }

done:
  ares_buf_destroy(buf);
  return status;
}

/*! Set the errno the public functions have always used for a failed parse.
 *
 *  \param[in] status  Failure returned by ares_pton_parse().
 */
static void ares_pton_set_errno(ares_status_t status)
{
  if (status == ARES_EBADRESP) {
    SET_SOCKERRNO(EMSGSIZE);
  } else if (status == ARES_ENOMEM) {
    SET_SOCKERRNO(ENOMEM); /* LCOV_EXCL_LINE: OutOfMemory */
  } else {
    SET_SOCKERRNO(ENOENT);
  }
}

/* Parse a network, not an address.  See ares_inet_net_pton.h for the
 * contract and how it differs from ares_inet_pton().
 */
int ares_inet_net_pton(int af, const char *src, void *dst, size_t size)
{
  ares_status_t status;
  size_t        bits = 0;

  switch (af) {
    case AF_INET:
      status = ares_pton_parse(ARES_PTON_IPV4_NET, src, (unsigned char *)dst,
                               size, &bits);
      break;
    case AF_INET6:
      status = ares_pton_parse(ARES_PTON_IPV6_NET, src, (unsigned char *)dst,
                               size, &bits);
      break;
    default:
      return -1;
  }

  if (status != ARES_SUCCESS) {
    ares_pton_set_errno(status);
    return -1;
  }
  return (int)bits;
}

/*
 * int
 * inet_pton(af, src, dst)
 *      convert an address (not a network) from presentation to network
 *      format, like POSIX inet_pton().  A "/bits" prefix length denotes a
 *      prefix, not an address (RFC 4291 Section 2.3 vs. the address text
 *      forms of Section 2.2), and is rejected; dst is always fully written
 *      on success (4 bytes for AF_INET, 16 bytes for AF_INET6).
 *      For a network with a prefix length, use ares_inet_net_pton().
 * return:
 *      1 on success, 0 if src is not a valid address for af (as POSIX
 *      inet_pton() does for any unparsable input), or -1 with errno set to
 *      EAFNOSUPPORT if af is not supported or to ENOMEM if out of memory.
 */
int ares_inet_pton(int af, const char *src, void *dst)
{
  ares_status_t status;
  size_t        bits = 0;

  if (af == AF_INET) {
    status = ares_pton_parse(ARES_PTON_IPV4, src, (unsigned char *)dst,
                             sizeof(struct in_addr), &bits);
  } else if (af == AF_INET6) {
    status = ares_pton_parse(ARES_PTON_IPV6, src, (unsigned char *)dst,
                             NS_IN6ADDRSZ, &bits);
  } else {
    SET_SOCKERRNO(EAFNOSUPPORT);
    return -1;
  }

  if (status == ARES_SUCCESS) {
    return 1;
  }

  ares_pton_set_errno(status);

  /* Out of memory is the only system reason a parser can fail for.  Any
   * other failure (not valid, or too many IPv4 octets as in "1.2.3.4.5")
   * means src is not a valid address. */
  return (status == ARES_ENOMEM) ? -1 : 0;
}
