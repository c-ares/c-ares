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
#else
#  define SET_SOCKERRNO(x) (errno = (x))
#endif

const struct ares_in6_addr ares_in6addr_any = { { { 0, 0, 0, 0, 0, 0, 0, 0, 0,
                                                    0, 0, 0, 0, 0, 0, 0 } } };

/* The parsers in this file read their input through a stack ares_buf_t over
 * the source string, and write their output through a fixed-size ares_buf_t
 * over the destination (or over a local array), so a parse never allocates.
 * They report one of these outcomes, which the public entry points translate
 * to the historic errno values:
 *   ARES_SUCCESS  - parsed
 *   ARES_EBADSTR  - not a valid address or network (ENOENT)
 *   ARES_EBADRESP - valid so far, but does not fit in the destination
 *                   (EMSGSIZE)
 */

/*! What a parser does with a "/bits" suffix */
typedef enum {
  ARES_PTON_NO_CIDR,     /*!< Not accepted, the whole input is the address */
  ARES_PTON_CIDR,        /*!< Parsed, nothing may follow it */
  ARES_PTON_STOP_AT_CIDR /*!< The address ends in front of the first '/', the
                          *   caller parses the rest */
} ares_pton_cidr_t;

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

  /* Most input does not start with '0', one peek settles it */
  if (ares_buf_peek_byte(buf, &c) != ARES_SUCCESS || c != '0' ||
      (!ares_buf_begins_with(buf, (const unsigned char *)"0x", 2) &&
       !ares_buf_begins_with(buf, (const unsigned char *)"0X", 2))) {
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

/*! Append zero bytes.
 *
 *  \param[in] out  Output buffer.
 *  \param[in] cnt  Number of zero bytes to append.
 *  \return ARES_SUCCESS, or ARES_ENOMEM if out has no room for them.
 */
static ares_status_t ares_pton_append_zeros(ares_buf_t *out, size_t cnt)
{
  static const unsigned char zeros[NS_IN6ADDRSZ] = { 0 };

  while (cnt > 0) {
    size_t        len    = (cnt > sizeof(zeros)) ? sizeof(zeros) : cnt;
    ares_status_t status = ares_buf_append(out, zeros, len);
    if (status != ARES_SUCCESS) {
      return status;
    }
    cnt -= len;
  }
  return ARES_SUCCESS;
}

/*! Convert an IPv4 network number from presentation to network format.
 *  Accepts a hexadecimal string ("0x" followed by nybbles) or dotted decimal
 *  octets, and, if cidr is ARES_PTON_CIDR, a trailing "/bits" width.
 *
 *  Without a "/bits" width the width is imputed from the address class and
 *  widened to cover the octets that were given.  Network byte order is
 *  assumed, so 192.5.5.240/28 has 0b11110000 in its fourth octet.
 *
 *  \param[in]  buf   Buffer holding the text to parse.
 *  \param[out] out   Empty fixed buffer of size bytes over the destination,
 *                    the octets are appended to it.
 *  \param[in]  size  Size of the destination in bytes.
 *  \param[in]  cidr  What to do with a "/bits" suffix.
 *  \param[out] bits  Number of bits in the network, given or imputed.
 *  \return ARES_SUCCESS, ARES_EBADSTR if this is not an IPv4 network
 *          specification (including a "/bits" suffix when cidr is
 *          ARES_PTON_NO_CIDR), or ARES_EBADRESP if it does not fit.
 */
static ares_status_t ares_pton_ipv4_buf(ares_buf_t *buf, ares_buf_t *out,
                                        size_t size, ares_pton_cidr_t cidr,
                                        size_t *bits)
{
  unsigned char c;
  unsigned char first     = 0;
  size_t        cnt       = 0; /* octets written */
  ares_bool_t   have_bits = ARES_FALSE;

  *bits = 0;

  if (ares_pton_consume_hex_prefix(buf)) {
    /* Hexadecimal: eat nybble string. */
    unsigned int nybble      = 0;
    ares_bool_t  have_nybble = ARES_FALSE;

    while (ares_buf_peek_byte(buf, &c) == ARES_SUCCESS && ares_isxdigit(c)) {
      ares_buf_consume(buf, 1);
      if (!have_nybble) {
        nybble      = ares_pton_xdigit_val(c);
        have_nybble = ARES_TRUE;
        continue;
      }
      if (ares_buf_append_byte(
            out, (unsigned char)((nybble << 4) | ares_pton_xdigit_val(c))) !=
          ARES_SUCCESS) {
        return ARES_EBADRESP;
      }
      have_nybble = ARES_FALSE;
    }
    /* Odd trailing nybble */
    if (have_nybble && ares_buf_append_byte(
                         out, (unsigned char)(nybble << 4)) != ARES_SUCCESS) {
      return ARES_EBADRESP;
    }
  } else {
    /* Decimal: eat dotted digit string. */
    for (;;) {
      size_t octet;

      if (ares_buf_fetch_num_dec(buf, 255, &octet) != ARES_SUCCESS) {
        return ARES_EBADSTR;
      }
      if (ares_buf_append_byte(out, (unsigned char)octet) != ARES_SUCCESS) {
        return ARES_EBADRESP;
      }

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
  if (ares_buf_peek_byte(buf, &c) == ARES_SUCCESS &&
      !(cidr == ARES_PTON_STOP_AT_CIDR && c == '/')) {
    if (cidr != ARES_PTON_CIDR || c != '/') {
      return ARES_EBADSTR;
    }
    ares_buf_consume(buf, 1);
    if (ares_buf_fetch_num_dec(buf, 32, bits) != ARES_SUCCESS) {
      return ARES_EBADSTR;
    }
    if (ares_buf_len(buf) != 0) {
      return ARES_EBADSTR;
    }
    have_bits = ARES_TRUE;
  }

  /* At least one octet was written to the start of out */
  cnt = ares_buf_len(out);
  ares_buf_peek_byte(out, &first);

  /* If no CIDR spec was given, infer width from net class. */
  if (!have_bits) {
    if (first >= 240) {        /* Class E */
      *bits = 32;
    } else if (first >= 224) { /* Class D */
      *bits = 8;
    } else if (first >= 192) { /* Class C */
      *bits = 24;
    } else if (first >= 128) { /* Class B */
      *bits = 16;
    } else {                   /* Class A */
      *bits = 8;
    }
    /* If imputed mask is narrower than specified octets, widen. */
    if (*bits < cnt * 8) {
      *bits = cnt * 8;
    }
    /* If there are no additional bits specified for a class D address adjust
     * bits to 4. */
    if (*bits == 8 && first == 224) {
      *bits = 4;
    }
  }

  /* The network must cover the actual mask.  The caller zero fills the rest
   * of the destination, so only the room needs checking. */
  if ((*bits + 7) / 8 > size) {
    return ARES_EBADRESP;
  }

  return ARES_SUCCESS;
}

/*! Whether an IPv6 address ends at the current position.
 *
 *  \param[in] buf   Buffer holding the text being parsed.
 *  \param[in] cidr  ARES_PTON_NO_CIDR or ARES_PTON_STOP_AT_CIDR.
 *  \return ARES_TRUE at the end of the buffer, or in front of a '/' when
 *          cidr is ARES_PTON_STOP_AT_CIDR.
 */
static ares_bool_t ares_pton_ipv6_at_end(const ares_buf_t *buf,
                                         ares_pton_cidr_t  cidr)
{
  unsigned char c;

  if (ares_buf_peek_byte(buf, &c) != ARES_SUCCESS) {
    return ARES_TRUE;
  }
  return (cidr == ARES_PTON_STOP_AT_CIDR && c == '/') ? ARES_TRUE : ARES_FALSE;
}

/*! Convert an IPv6 address from presentation to network format, RFC 4291
 *  Section 2.2: groups of up to 4 hexadecimal digits separated by ':', at
 *  most one "::" standing for one or more zero groups, and optionally a
 *  dotted decimal IPv4 address in the last 32 bits.
 *
 *  Groups in front of "::" are appended to out as they are parsed, the ones
 *  after it to a local buffer; at the end the zero groups and then that
 *  buffer are appended to out.
 *
 *  \param[in]  buf   Buffer holding the text to parse.
 *  \param[out] out   Empty fixed buffer of NS_IN6ADDRSZ bytes.  Holds the
 *                    address on success, undefined content on failure.
 *  \param[in]  cidr  ARES_PTON_NO_CIDR: the whole buffer is the address.
 *                    ARES_PTON_STOP_AT_CIDR: the address ends in front of
 *                    the first '/', if any, which is left unconsumed.
 *  \return ARES_SUCCESS, or ARES_EBADSTR if this is not an IPv6 address.
 */
static ares_status_t ares_pton_ipv6_buf(ares_buf_t *buf, ares_buf_t *out,
                                        ares_pton_cidr_t cidr)
{
  unsigned char tailmem[NS_IN6ADDRSZ];
  ares_buf_t    tail;
  ares_buf_t   *cur = out;             /* where the next group goes */
  unsigned char c;
  size_t        cnt      = 0;          /* bytes of the address parsed */
  ares_bool_t   have_gap = ARES_FALSE;
  size_t        val      = 0;          /* value of the current group */
  ares_bool_t   have_val = ARES_FALSE; /* current group has digits */

  ares_buf_init_fixed(&tail, tailmem, sizeof(tailmem));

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
    if (cidr == ARES_PTON_STOP_AT_CIDR && c == '/') {
      break;
    }

    if (ares_isxdigit(c)) {
      /* Up to 4 digits; afterwards c is never a hex digit */
      if (ares_buf_fetch_num_hex(buf, 4, &val) != ARES_SUCCESS) {
        return ARES_EBADSTR;
      }
      have_val = ARES_TRUE;
      continue;
    }

    if (c == ':') {
      ares_buf_consume(buf, 1);
      ares_buf_tag(buf);
      if (!have_val) {
        /* "::", allowed once */
        if (have_gap) {
          return ARES_EBADSTR;
        }
        have_gap = ARES_TRUE;
        cur      = &tail;
        continue;
      }
      /* A group may not be followed by a lone trailing ':' */
      if (ares_pton_ipv6_at_end(buf, cidr)) {
        return ARES_EBADSTR;
      }
      if (cnt + NS_INT16SZ > NS_IN6ADDRSZ ||
          ares_buf_append_be16(cur, (unsigned short)val) != ARES_SUCCESS) {
        return ARES_EBADSTR;
      }
      cnt      += NS_INT16SZ;
      val       = 0;
      have_val  = ARES_FALSE;
      continue;
    }

    if (c == '.' && cnt + NS_INADDRSZ <= NS_IN6ADDRSZ) {
      /* Embedded IPv4: re-read the current group as dotted decimal, it must
       * run to the end of the address.  Octets that are not given are 0. */
      unsigned char v4mem[NS_INADDRSZ] = { 0, 0, 0, 0 };
      ares_buf_t    v4;
      size_t        bits;

      ares_buf_init_fixed(&v4, v4mem, sizeof(v4mem));
      ares_buf_tag_rollback(buf);
      if (ares_pton_ipv4_buf(buf, &v4, sizeof(v4mem), cidr, &bits) !=
            ARES_SUCCESS ||
          ares_buf_append(cur, v4mem, sizeof(v4mem)) != ARES_SUCCESS) {
        return ARES_EBADSTR;
      }
      cnt      += NS_INADDRSZ;
      have_val  = ARES_FALSE;
      break;
    }

    return ARES_EBADSTR;
  }

  if (have_val) {
    if (cnt + NS_INT16SZ > NS_IN6ADDRSZ ||
        ares_buf_append_be16(cur, (unsigned short)val) != ARES_SUCCESS) {
      return ARES_EBADSTR;
    }
    cnt += NS_INT16SZ;
  }

  if (have_gap) {
    size_t tail_len = ares_buf_len(&tail);

    /* "::" must stand for at least one group */
    if (cnt == NS_IN6ADDRSZ) {
      return ARES_EBADSTR;
    }
    if (ares_pton_append_zeros(out, NS_IN6ADDRSZ - cnt) != ARES_SUCCESS ||
        (tail_len > 0 &&
         ares_buf_fetch_bytes_into_buf(&tail, out, tail_len) != ARES_SUCCESS)) {
      return ARES_EBADSTR; /* LCOV_EXCL_LINE: DefensiveCoding */
    }
    cnt = NS_IN6ADDRSZ;
  }

  if (cnt != NS_IN6ADDRSZ) {
    return ARES_EBADSTR;
  }

  return ARES_SUCCESS;
}

/*! Convert an IPv6 address from presentation to network format.  The whole
 *  buffer must be the address, see ares_pton_ipv6_buf().
 *
 *  \param[in]  buf  Buffer holding the text to parse.
 *  \param[out] out  Empty fixed buffer of NS_IN6ADDRSZ bytes over the
 *                   destination, which is written only on success.
 *  \return ARES_SUCCESS, or ARES_EBADSTR if this is not an IPv6 address.
 */
static ares_status_t ares_pton_ipv6_addr_buf(ares_buf_t *buf, ares_buf_t *out)
{
  unsigned char addrmem[NS_IN6ADDRSZ];
  ares_buf_t    addr;
  ares_status_t status;

  ares_buf_init_fixed(&addr, addrmem, sizeof(addrmem));
  status = ares_pton_ipv6_buf(buf, &addr, ARES_PTON_NO_CIDR);
  if (status != ARES_SUCCESS) {
    return status;
  }

  if (ares_buf_fetch_bytes_into_buf(&addr, out, NS_IN6ADDRSZ) != ARES_SUCCESS) {
    return ARES_EBADRESP; /* LCOV_EXCL_LINE: DefensiveCoding */
  }
  return ARES_SUCCESS;
}

/*! Convert an IPv6 network, an address optionally followed by "/bits", from
 *  presentation to network format (RFC 4291 Section 2.3).  The width is in
 *  the range 0 to 128, has no leading zeros, and defaults to 128.
 *
 *  \param[in]  buf   Buffer holding the text to parse.
 *  \param[out] out   Empty fixed buffer of size bytes over the destination.
 *                    Only written on success: the first (bits + 7) / 8 bytes
 *                    of the address, then zeros up to size bytes.
 *  \param[in]  size  Size of the destination in bytes.
 *  \param[out] bits  Number of bits in the network.
 *  \return ARES_SUCCESS, ARES_EBADSTR if this is not an IPv6 network, or
 *          ARES_EBADRESP if it does not fit in the destination.
 */
static ares_status_t ares_pton_ipv6_net_buf(ares_buf_t *buf, ares_buf_t *out,
                                            size_t size, size_t *bits)
{
  unsigned char addrmem[NS_IN6ADDRSZ];
  ares_buf_t    addr;
  ares_status_t status;
  unsigned char c;
  size_t        bytes;

  *bits = 128;

  /* The address is everything up to the first '/', parsed in place */
  ares_buf_init_fixed(&addr, addrmem, sizeof(addrmem));
  status = ares_pton_ipv6_buf(buf, &addr, ARES_PTON_STOP_AT_CIDR);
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
    if (ares_buf_fetch_num_dec(buf, 128, bits) != ARES_SUCCESS) {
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
  if ((bytes > 0 &&
       ares_buf_fetch_bytes_into_buf(&addr, out, bytes) != ARES_SUCCESS) ||
      ares_pton_append_zeros(out, size - bytes) != ARES_SUCCESS) {
    return ARES_EBADRESP; /* LCOV_EXCL_LINE: DefensiveCoding */
  }
  return ARES_SUCCESS;
}

/*! Address family specific parser selection for ares_pton_parse() */
typedef enum {
  ARES_PTON_IPV4_NET, /*!< IPv4 network, "/bits" allowed */
  ARES_PTON_IPV4,     /*!< IPv4 address, "/bits" rejected */
  ARES_PTON_IPV6_NET, /*!< IPv6 network, "/bits" allowed */
  ARES_PTON_IPV6      /*!< IPv6 address, "/bits" rejected */
} ares_pton_form_t;

/*! Run the requested parser over a NUL terminated string.  Nothing is
 *  allocated: both buffers live on the stack.
 *
 *  \param[in]  form  Which parser to run.
 *  \param[in]  src   NUL terminated presentation form.
 *  \param[out] dst   Destination buffer.
 *  \param[in]  size  Size of dst in bytes (NS_IN6ADDRSZ for ARES_PTON_IPV6).
 *  \param[out] bits  Number of bits in the network (unchanged for
 *                    ARES_PTON_IPV6).
 *  \return ARES_SUCCESS, ARES_EBADSTR (not valid) or ARES_EBADRESP (does not
 *          fit).
 */
static ares_status_t ares_pton_parse(ares_pton_form_t form, const char *src,
                                     unsigned char *dst, size_t size,
                                     size_t *bits)
{
  ares_buf_t    buf;
  ares_buf_t    out;
  ares_status_t status = ARES_EBADSTR;
  size_t        len    = ares_strlen(src);

  ares_buf_init_const(&buf, (const unsigned char *)src, len);
  ares_buf_init_fixed(&out, dst, size);

  switch (form) {
    case ARES_PTON_IPV4_NET:
    case ARES_PTON_IPV4:
      status = ares_pton_ipv4_buf(
        &buf, &out, size,
        (form == ARES_PTON_IPV4_NET) ? ARES_PTON_CIDR : ARES_PTON_NO_CIDR,
        bits);
      /* Zero filled after the octets written, even when the parse fails */
      ares_pton_append_zeros(&out, size - ares_buf_len(&out));
      break;
    case ARES_PTON_IPV6_NET:
      if (len >= INET6_ADDRSTRLEN + sizeof("/128")) {
        /* Longer than any valid IPv6 network */
        status = ARES_EBADRESP;
        break;
      }
      status = ares_pton_ipv6_net_buf(&buf, &out, size, bits);
      break;
    case ARES_PTON_IPV6:
      status = ares_pton_ipv6_addr_buf(&buf, &out);
      break;
  }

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
 *      EAFNOSUPPORT if af is not supported.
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

  /* Neither parser can fail for a system reason: any failure (ENOENT, or
   * EMSGSIZE for too many IPv4 octets as in "1.2.3.4.5") means src is not a
   * valid address. */
  ares_pton_set_errno(status);
  return 0;
}
