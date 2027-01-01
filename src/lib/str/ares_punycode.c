/* MIT License
 *
 * Copyright (C) 2011 by Ben Noordhuis <info@bnoordhuis.nl>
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

/* This code was originally derived from the code by Ben Noordhuis, however it
 * has been heavily modified by Brad House in these ways:
 *  - Does not take UTF32 input, instead operate directly on UTF8 input
 *  - Use c-ares buffer objects for reading and writing for memory safety
 *  - Output xn-- prefix on any encoded strings
 *  - Split domain into its components to be able to operate on domains
 * directly.
 */

#include "ares_private.h"
#include "ares_str.h"
#include "ares_punycode.h"
#include "ares_idnamap.h"

/* punycode parameters, see http://tools.ietf.org/html/rfc3492#section-5 */
#define BASE         36
#define TMIN         1
#define TMAX         26
#define SKEW         38
#define DAMP         700
#define INITIAL_N    128
#define INITIAL_BIAS 72

/* RFC 3492 requires detection of overflow in the delta arithmetic.  Deltas
 * are represented here as size_t but bounded to 32 bits as per the RFC's
 * recommendation for the minimum viable maxint. */
#define PUNY_MAXINT ((size_t)0xFFFFFFFF)

/* Maximum length of a single DNS label as per RFC 1035 */
#define MAX_DNS_LABEL_LEN 63

static size_t adapt_bias(size_t delta, size_t n_points, ares_bool_t is_first)
{
  size_t k;

  delta /= is_first ? DAMP : 2;
  delta += delta / n_points;

  /* while delta > 455: delta /= 35 */
  for (k = 0; delta > ((BASE - TMIN) * TMAX) / 2; k += BASE) {
    delta /= (BASE - TMIN);
  }

  return k + (((BASE - TMIN + 1) * delta) / (delta + SKEW));
}

static unsigned char encode_digit(size_t c)
{
  if (c > 25) {
    return (unsigned char)(c + 22);  /* '0'..'9' */
  } else {
    return (unsigned char)(c + 'a'); /* 'a'..'z' */
  }
}

/* Encode as a generalized variable-length integer. */
static ares_status_t encode_var_int(const size_t bias, const size_t delta,
                                    ares_buf_t *buf)
{
  ares_status_t status;
  size_t        k;
  size_t        q;
  size_t        t;

  k = BASE;
  q = delta;

  while (1) {
    if (k <= bias) {
      t = TMIN;
    } else if (k >= bias + TMAX) {
      t = TMAX;
    } else {
      t = k - bias;
    }

    if (q < t) {
      break;
    }

    status = ares_buf_append_byte(buf, encode_digit(t + (q - t) % (BASE - t)));
    if (status != ARES_SUCCESS) {
      return status;
    }

    q  = (q - t) / (BASE - t);
    k += BASE;
  }

  return ares_buf_append_byte(buf, encode_digit(q));
}

/*! The ACE prefix "xn--" is case-insensitive as per RFC 5890 Section
 *  2.3.2.1 */
static ares_bool_t ares_buf_begins_with_ace_prefix(const ares_buf_t *buf)
{
  return ares_buf_begins_with_ci(buf, (const unsigned char *)"xn--", 4);
}

static ares_status_t punycode_encode(ares_buf_t *inbuf, ares_buf_t *buf)
{
  ares_status_t status = ARES_SUCCESS;
  size_t        b;
  size_t        h;
  size_t        delta;
  size_t        bias;
  size_t        m;
  size_t        n;
  size_t        utf8_cnt;
  size_t        initial_len;
  unsigned int  cp;

  /* Get the total number of characters */
  status = ares_buf_len_utf8(inbuf, &utf8_cnt);
  if (status != ARES_SUCCESS) {
    return status;
  }

  /* If count matches the number of bytes, it is all ASCII */
  if (utf8_cnt == ares_buf_len(inbuf)) {
    size_t               len;
    const unsigned char *ptr = ares_buf_peek(inbuf, &len);
    return ares_buf_append(buf, ptr, len);
  }

  /* RFC 5891 section 4.2.3.1 / 4.2.3.2: a U-label containing non-ASCII
   * characters must not begin with the "xn--" ACE prefix (which would
   * otherwise double-encode as "xn--xn--...").  Pure-ASCII A-labels already
   * returned above untouched. */
  if (ares_buf_begins_with_ace_prefix(inbuf)) {
    return ARES_EBADNAME;
  }

  /* A non-ASCII label encodes to the "xn--" prefix plus at least one output
   * character per code point, so it can never fit in a 63-octet DNS label
   * (RFC 1035 section 2.3.4, which limits labels to 63 octets) if it has more
   * than 59 code points.  Reject it before the encoding loop below, whose cost
   * grows with the square of the number of distinct code points. */
  if (utf8_cnt > MAX_DNS_LABEL_LEN - 4) {
    return ARES_EBADNAME;
  }

  /* Output prefix */
  status = ares_buf_append_str(buf, "xn--");
  if (status != ARES_SUCCESS) {
    return status;
  }

  initial_len = ares_buf_len(buf);

  /* Output all ASCII characters to output buffer in order */
  ares_buf_tag(inbuf);
  while (ares_buf_len(inbuf)) {
    status = ares_buf_fetch_codepoint(inbuf, &cp);
    if (status != ARES_SUCCESS) {
      return status;
    }

    if (cp < 128) {
      status = ares_buf_append_byte(buf, (unsigned char)cp);
      if (status != ARES_SUCCESS) {
        return status;
      }
    }
  }
  ares_buf_tag_rollback(inbuf);

  b = h = ares_buf_len(buf) - initial_len;

  /* If any data written, output '-' as a delimiter */
  if (b > 0) {
    status = ares_buf_append_byte(buf, '-');
    if (status != ARES_SUCCESS) {
      return status;
    }
  }

  n     = INITIAL_N;
  bias  = INITIAL_BIAS;
  delta = 0;

  while (h < utf8_cnt) {
    /* Find next smallest non-basic code point. */
    ares_buf_tag(inbuf);
    m = SIZE_MAX;
    while (ares_buf_len(inbuf)) {
      status = ares_buf_fetch_codepoint(inbuf, &cp);
      if (status != ARES_SUCCESS) {
        return status;
      }
      if (cp >= n && cp < m) {
        m = cp;
      }
    }
    ares_buf_tag_rollback(inbuf);

    /* Overflow check as per RFC 3492 Section 6.3 */
    if (m - n > (PUNY_MAXINT - delta) / (h + 1)) {
      return ARES_EBADNAME;
    }

    delta += (m - n) * (h + 1);
    n      = m;

    ares_buf_tag(inbuf);
    while (ares_buf_len(inbuf)) {
      status = ares_buf_fetch_codepoint(inbuf, &cp);
      if (status != ARES_SUCCESS) {
        return status;
      }
      if (cp < n) {
        /* RFC 3492 Section 6.3: increment delta, fail on overflow.  Checked
         * before incrementing since size_t may be exactly 32 bits */
        if (delta == PUNY_MAXINT) {
          return ARES_EBADNAME;
        }
        delta++;
      } else if (cp == n) {
        status = encode_var_int(bias, delta, buf);
        if (status != ARES_SUCCESS) {
          return status;
        }
        bias  = adapt_bias(delta, h + 1, h == b ? ARES_TRUE : ARES_FALSE);
        delta = 0;
        h++;
      }
    }
    ares_buf_tag_rollback(inbuf);

    /* RFC 3492 Section 6.3: increment delta and n, fail on overflow */
    if (delta == PUNY_MAXINT) {
      return ARES_EBADNAME;
    }
    delta++;
    n++;
  }

  return ARES_SUCCESS;
}

ares_status_t ares_punycode_encode_domain_buf(ares_buf_t *inbuf,
                                              ares_buf_t *outbuf)
{
  ares_status_t status = ARES_SUCCESS;
  ares_array_t *split  = NULL;
  size_t        i;

  if (inbuf == NULL || outbuf == NULL) {
    return ARES_EFORMERR;
  }

  /* Each section of a domain must be punycode encoded separately.  Blank
   * sections are preserved so a fully-qualified domain's trailing dot (and
   * any malformed empty label, for downstream validation to see) survives */
  status = ares_buf_split(inbuf, (const unsigned char *)".", 1,
                          ARES_BUF_SPLIT_ALLOW_BLANK, 0, &split);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  for (i = 0; i < ares_array_len(split); i++) {
    ares_buf_t **sect = ares_array_at(split, i);
    size_t       label_start;

    if (i != 0) {
      status = ares_buf_append_byte(outbuf, '.');
      if (status != ARES_SUCCESS) {
        goto done;
      }
    }

    label_start = ares_buf_len(outbuf);

    status = punycode_encode(*sect, outbuf);
    if (status != ARES_SUCCESS) {
      goto done;
    }

    /* An encoded label that exceeds the DNS label limit can never be used */
    if (ares_buf_len(outbuf) - label_start > MAX_DNS_LABEL_LEN) {
      status = ARES_EBADNAME;
      goto done;
    }
  }

done:
  ares_array_destroy(split);
  return status;
}

ares_status_t ares_punycode_encode_domain(const char *domain, char **out)
{
  ares_buf_t   *inbuf  = NULL;
  ares_buf_t   *outbuf = NULL;
  ares_status_t status;

  if (domain == NULL || out == NULL) {
    return ARES_EFORMERR;
  }

  /* ares_buf_create_const() can't represent zero-length data, and an empty
   * domain trivially round-trips */
  if (ares_strlen(domain) == 0) {
    *out = ares_strdup(domain);
    return (*out == NULL) ? ARES_ENOMEM : ARES_SUCCESS;
  }

  inbuf =
    ares_buf_create_const((const unsigned char *)domain, ares_strlen(domain));
  if (inbuf == NULL) {
    status = ARES_ENOMEM;
    goto done;
  }

  outbuf = ares_buf_create();
  if (outbuf == NULL) {
    status = ARES_ENOMEM;
    goto done;
  }

  status = ares_punycode_encode_domain_buf(inbuf, outbuf);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  *out = ares_buf_finish_str(outbuf, NULL);
  if (*out == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }
  outbuf = NULL;

done:
  ares_buf_destroy(inbuf);
  ares_buf_destroy(outbuf);
  return status;
}

static size_t decode_digit(unsigned char v)
{
  if (ares_isdigit(v)) {
    return 26 + (v - '0');
  }
  if (ares_islower(v)) {
    return (size_t)(v - 'a');
  }
  if (ares_isupper(v)) {
    return (size_t)(v - 'A');
  }
  return BASE;
}

static ares_status_t punycode_decode(ares_buf_t *inbuf, ares_buf_t *outbuf)
{
  size_t        n;
  size_t        i;
  size_t        bias;
  ares_array_t *codepoints = NULL;
  ares_status_t status     = ARES_SUCCESS;
  size_t        num_ascii_chars;
  size_t        idx;

  if (inbuf == NULL || outbuf == NULL) {
    return ARES_EFORMERR;
  }

  /* Empty labels (e.g. the root from a fully-qualified domain's trailing
   * dot) pass through, same as the encode direction */
  if (ares_buf_len(inbuf) == 0) {
    return ARES_SUCCESS;
  }

  /* A label without the ACE prefix contains no encoded data and passes
   * through as-is (including labels already in unicode form) */
  if (!ares_buf_begins_with_ace_prefix(inbuf)) {
    size_t               len;
    const unsigned char *ptr = ares_buf_peek(inbuf, &len);
    return ares_buf_append(outbuf, ptr, len);
  }

  /* An encoded label is ASCII by definition */
  if (!ares_buf_isprint(inbuf)) {
    return ARES_EBADNAME;
  }

  /* A DNS label can't exceed 63 octets; enforcing this also bounds the
   * work performed decoding hostile input */
  if (ares_buf_len(inbuf) > MAX_DNS_LABEL_LEN) {
    return ARES_EBADNAME;
  }

  ares_buf_consume(inbuf, 4);

  codepoints = ares_array_create(sizeof(unsigned int), NULL);
  if (codepoints == NULL) {
    return ARES_ENOMEM;
  }

  ares_buf_tag(inbuf);

  /* Search for the delimiter and copy the basic codepoints preceding it.
   * RFC 3492 Section 6.2: the delimiter is only present (and consumed) when
   * more than zero basic code points were copied; a leading '-' is part of
   * the extended string and will fail digit decoding below */
  num_ascii_chars = ares_buf_consume_last_charset(
    inbuf, (const unsigned char *)"-", 1, ARES_TRUE);
  if (num_ascii_chars != SIZE_MAX && num_ascii_chars > 0) {
    size_t j;

    /* Return to the tag and read the basic code points again; this leaves
     * the position on the delimiter */
    /* Silence coverity: the tag was set above and nothing clears it, so this
     * cannot fail */
    status = ares_buf_tag_rollback(inbuf);
    if (status != ARES_SUCCESS) {
      goto done; /* LCOV_EXCL_LINE: DefensiveCoding */
    }

    for (j = 0; j < num_ascii_chars; j++) {
      unsigned int *cp = NULL;
      unsigned char ch = 0;

      status = ares_buf_fetch_bytes(inbuf, &ch, 1);
      if (status != ARES_SUCCESS) {
        goto done; /* LCOV_EXCL_LINE: DefensiveCoding */
      }

      /* RFC 5890 section 2.3.1: A-labels must obey the LDH rule
       * ([A-Za-z0-9-]); reject spaces, slashes, backslashes, or other
       * non-LDH ASCII in the basic codepoint prefix. */
      if (!ares_isalpha(ch) && !ares_isdigit(ch) && ch != '-') {
        status = ARES_EBADNAME;
        goto done;
      }

      status = ares_array_insert_last((void **)&cp, codepoints);
      if (status != ARES_SUCCESS) {
        goto done;
      }
      *cp = ch;
    }
    /* Consume '-' */
    ares_buf_consume(inbuf, 1);
  }

  ares_buf_tag_clear(inbuf);

  /* RFC 5891 section 5.4: a valid A-label must encode at least one non-ASCII
   * codepoint.  Reject empty "xn--" and ASCII-only "xn--foo-" labels, which
   * would otherwise decode to an empty label or spoof a plain ASCII label. */
  if (ares_buf_len(inbuf) == 0) {
    status = ARES_EBADNAME;
    goto done;
  }

  i    = 0;
  n    = INITIAL_N;
  bias = INITIAL_BIAS;

  while (ares_buf_len(inbuf) > 0) {
    size_t        org_i = i;
    size_t        cnt   = ares_array_len(codepoints);
    size_t        k;
    size_t        w;
    unsigned int *cp = NULL;

    /* Decode a generalized variable-length integer into delta as per
     * RFC 3492 Section 6.2, with the Section 6.4 overflow checks */
    for (w = 1, k = BASE;; k += BASE) {
      unsigned char b;
      size_t        digit;
      size_t        t;

      status = ares_buf_fetch_bytes(inbuf, &b, 1);
      if (status != ARES_SUCCESS) {
        /* A truncated variable-length integer is malformed punycode; don't
         * leak the buf layer's ARES_EBADRESP */
        status = ARES_EBADNAME;
        goto done;
      }

      digit = decode_digit(b);

      if (digit >= BASE) {
        status = ARES_EBADNAME;
        goto done;
      }

      if (digit > (PUNY_MAXINT - i) / w) {
        /* OVERFLOW */
        status = ARES_EBADNAME;
        goto done;
      }

      i += digit * w;

      if (k <= bias) {
        t = TMIN;
      } else if (k >= bias + TMAX) {
        t = TMAX;
      } else {
        t = k - bias;
      }

      if (digit < t) {
        break;
      }

      if (w > PUNY_MAXINT / (BASE - t)) {
        /* OVERFLOW */
        status = ARES_EBADNAME;
        goto done;
      }

      w *= BASE - t;
    }

    bias = adapt_bias(i - org_i, cnt + 1, org_i == 0 ? ARES_TRUE : ARES_FALSE);

    if (i / (cnt + 1) > PUNY_MAXINT - n) {
      /* OVERFLOW */
      status = ARES_EBADNAME;
      goto done;
    }

    n += i / (cnt + 1);
    i %= (cnt + 1);

    /* RFC 3492 Section 6.2: insert n into the output at position i */
    status = ares_array_insert_at((void **)&cp, codepoints, i);
    if (status != ARES_SUCCESS) {
      goto done;
    }
    *cp = (unsigned int)n;
    i++;
  }

  /* Convert to UTF8.  ares_buf_append_codepoint() rejects decoded values
   * that aren't valid Unicode scalar values (surrogates, > U+10FFFF). */
  for (idx = 0; idx < ares_array_len(codepoints); idx++) {
    const unsigned int *cp = ares_array_at(codepoints, idx);

    status = ares_buf_append_codepoint(outbuf, *cp);
    if (status != ARES_SUCCESS) {
      if (status != ARES_ENOMEM) {
        status = ARES_EBADNAME;
      }
      goto done;
    }
  }

done:
  ares_array_destroy(codepoints);
  return status;
}

ares_status_t ares_punycode_decode_domain_buf(ares_buf_t *inbuf,
                                              ares_buf_t *outbuf)
{
  ares_status_t status = ARES_SUCCESS;
  ares_array_t *split  = NULL;
  size_t        i;

  if (inbuf == NULL || outbuf == NULL) {
    return ARES_EFORMERR;
  }

  /* Each section of a domain must be punycode decoded separately.  Blank
   * sections are preserved, matching the encode direction */
  status = ares_buf_split(inbuf, (const unsigned char *)".", 1,
                          ARES_BUF_SPLIT_ALLOW_BLANK, 0, &split);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  for (i = 0; i < ares_array_len(split); i++) {
    ares_buf_t **sect = ares_array_at(split, i);
    if (i != 0) {
      status = ares_buf_append_byte(outbuf, '.');
      if (status != ARES_SUCCESS) {
        goto done;
      }
    }
    status = punycode_decode(*sect, outbuf);
    if (status != ARES_SUCCESS) {
      goto done;
    }
  }

done:
  ares_array_destroy(split);
  return status;
}

ares_status_t ares_punycode_decode_domain(const char *domain, char **out)
{
  ares_buf_t   *inbuf  = NULL;
  ares_buf_t   *outbuf = NULL;
  ares_status_t status;

  if (domain == NULL || out == NULL) {
    return ARES_EFORMERR;
  }

  /* ares_buf_create_const() can't represent zero-length data, and an empty
   * domain trivially round-trips */
  if (ares_strlen(domain) == 0) {
    *out = ares_strdup(domain);
    return (*out == NULL) ? ARES_ENOMEM : ARES_SUCCESS;
  }

  inbuf =
    ares_buf_create_const((const unsigned char *)domain, ares_strlen(domain));
  if (inbuf == NULL) {
    status = ARES_ENOMEM;
    goto done;
  }

  outbuf = ares_buf_create();
  if (outbuf == NULL) {
    status = ARES_ENOMEM;
    goto done;
  }

  status = ares_punycode_decode_domain_buf(inbuf, outbuf);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  *out = ares_buf_finish_str(outbuf, NULL);
  if (*out == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }
  outbuf = NULL;

done:
  ares_buf_destroy(inbuf);
  ares_buf_destroy(outbuf);
  return status;
}

static int ares_idnamap_cmp(const void *key, const void *member)
{
  const unsigned int        *cp = key;
  const ares_idnamap_data_t *e  = member;

  if (*cp < e->code_min) {
    return -1;
  }
  if (*cp > e->code_max) {
    return 1;
  }
  return 0;
}

/*! Search the UTS #46 IDNA mapping table.  Returns NULL if the codepoint has
 *  no entry, meaning it is valid and used as-is. */
static const ares_idnamap_data_t *ares_idnamap_lookup(unsigned int cp)
{
  return ares_bsearch(&cp, ares_idnamap_data, ares_idnamap_data_len,
                      sizeof(*ares_idnamap_data), ares_idnamap_cmp);
}

/*! Apply the UTS #46 mapping step to an entire domain.  This must occur
 *  before splitting into labels since some codepoints (e.g. U+3002
 *  IDEOGRAPHIC FULL STOP) map to '.'.
 *
 *  A label that contained input codepoints but emitted none has been reduced
 *  to nothing by ignored codepoints and can never form a valid DNS label
 *  (the UTS #46 VerifyDnsLength minimum), so it is rejected; blank labels
 *  already present in the input still pass through for downstream validation
 *  to see. */
static ares_status_t ares_idna_map_buf(ares_buf_t *inbuf, ares_buf_t *outbuf)
{
  ares_status_t status         = ARES_SUCCESS;
  ares_buf_t   *pool_buf       = NULL;
  size_t        label_consumed = 0; /* input codepoints in current label */
  size_t        label_emitted  = 0; /* output codepoints in current label */

  while (ares_buf_len(inbuf) > 0) {
    unsigned int               cp;
    const ares_idnamap_data_t *entry  = NULL;
    ares_bool_t                is_sep = ARES_FALSE;

    status = ares_buf_fetch_codepoint(inbuf, &cp);
    if (status != ARES_SUCCESS) {
      goto done;
    }

    if (cp == '.') {
      is_sep = ARES_TRUE;
    } else if (cp >= 0x80) {
      entry = ares_idnamap_lookup(cp);
      if (entry != NULL && entry->status == ARES_IDNAMAP_STATUS_MAPPED) {
        if (pool_buf == NULL) {
          pool_buf = ares_buf_create_const(ares_idnamap_data_pool,
                                           ares_idnamap_data_pool_len);
          if (pool_buf == NULL) {
            status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
            goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
          }
        }
        status = ares_buf_set_position(pool_buf, entry->map_offset);
        if (status != ARES_SUCCESS) {
          goto done; /* LCOV_EXCL_LINE: DefensiveCoding */
        }
        /* Label separator variants map to '.' */
        if (entry->map_len == 1) {
          unsigned char mapped_ch = 0;

          status = ares_buf_peek_byte(pool_buf, &mapped_ch);
          if (status != ARES_SUCCESS) {
            goto done; /* LCOV_EXCL_LINE: DefensiveCoding */
          }
          if (mapped_ch == '.') {
            is_sep = ARES_TRUE;
          }
        }
      }
    }

    if (is_sep) {
      if (label_consumed > 0 && label_emitted == 0) {
        status = ARES_EBADNAME;
        goto done;
      }
      label_consumed = 0;
      label_emitted  = 0;
      status         = ares_buf_append_byte(outbuf, '.');
      if (status != ARES_SUCCESS) {
        goto done;
      }
      continue;
    }

    label_consumed++;

    /* ASCII passes through directly (lowercased for canonical form) without
     * consulting the table.  The table marks some ASCII such as '_' as
     * disallowed via the non-normative NV8 IDNA2008 exclusions, but those
     * characters are in widespread DNS use (e.g. service labels like _ldap).
     * Hostname validity of ASCII is enforced when the query is written. */
    if (cp < 0x80) {
      status = ares_buf_append_byte(outbuf, ares_tolower((unsigned char)cp));
      if (status != ARES_SUCCESS) {
        goto done;
      }
      label_emitted++;
      continue;
    }

    if (entry == NULL) {
      /* Valid, used as-is */
      status = ares_buf_append_codepoint(outbuf, cp);
      if (status != ARES_SUCCESS) {
        goto done;
      }
      label_emitted++;
      continue;
    }

    switch (entry->status) {
      case ARES_IDNAMAP_STATUS_DISALLOWED:
        status = ARES_EBADNAME;
        goto done;
      case ARES_IDNAMAP_STATUS_IGNORED:
        break;
      case ARES_IDNAMAP_STATUS_MAPPED:
        /* Positioned above; ares_buf bounds-checks the read against the pool */
        status =
          ares_buf_fetch_bytes_into_buf(pool_buf, outbuf, entry->map_len);
        if (status != ARES_SUCCESS) {
          goto done;
        }
        label_emitted++;
        break;
      default:
        /* Can't happen with a well-formed table */
        status = ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
        goto done;              /* LCOV_EXCL_LINE: DefensiveCoding */
    }
  }

  /* Final label */
  if (label_consumed > 0 && label_emitted == 0) {
    status = ARES_EBADNAME;
  }

done:
  ares_buf_destroy(pool_buf);
  return status;
}

ares_status_t ares_idna_encode_domain_buf(ares_buf_t *inbuf, ares_buf_t *outbuf)
{
  ares_buf_t   *mapped = NULL;
  ares_status_t status;

  if (inbuf == NULL || outbuf == NULL) {
    return ARES_EFORMERR;
  }

  mapped = ares_buf_create();
  if (mapped == NULL) {
    return ARES_ENOMEM;
  }

  status = ares_idna_map_buf(inbuf, mapped);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  status = ares_punycode_encode_domain_buf(mapped, outbuf);

done:
  ares_buf_destroy(mapped);
  return status;
}

ares_status_t ares_idna_encode_domain(const char *domain, char **out)
{
  ares_buf_t   *inbuf  = NULL;
  ares_buf_t   *outbuf = NULL;
  ares_status_t status;

  if (domain == NULL || out == NULL) {
    return ARES_EFORMERR;
  }

  /* ares_buf_create_const() can't represent zero-length data, and an empty
   * domain trivially round-trips */
  if (ares_strlen(domain) == 0) {
    *out = ares_strdup(domain);
    return (*out == NULL) ? ARES_ENOMEM : ARES_SUCCESS;
  }

  inbuf =
    ares_buf_create_const((const unsigned char *)domain, ares_strlen(domain));
  if (inbuf == NULL) {
    status = ARES_ENOMEM;
    goto done;
  }

  outbuf = ares_buf_create();
  if (outbuf == NULL) {
    status = ARES_ENOMEM;
    goto done;
  }

  status = ares_idna_encode_domain_buf(inbuf, outbuf);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  *out = ares_buf_finish_str(outbuf, NULL);
  if (*out == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }
  outbuf = NULL;

done:
  ares_buf_destroy(inbuf);
  ares_buf_destroy(outbuf);
  return status;
}
