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

/* A name of <= 255 octets holds at most 128 labels, so it can never
 * legitimately require more than that many compression-pointer jumps.  Bounding
 * the number of indirections stops a name built purely from pointers (which
 * never adds label bytes, so the length cap never fires) from being walked
 * without limit. */
#define ARES_MAX_INDIRS 128

/* A previously written name that later names may point to (RFC 1035 4.1.4).
 * Names are matched on their wire form rather than their escaped presentation
 * text, so a match always covers whole labels and names that are spelled
 * differently but equal on the wire (e.g. "\099om" and "com") match. */
typedef struct {
  /* Wire form of the name: length-prefixed labels without the terminating
   * zero octet, e.g. "\x07example\x03com". */
  ares_buf_t *wire;
  /* Offset of the name from the start of the DNS message */
  size_t      idx;
} ares_nameoffset_t;

/* Hash table bucket destructor: frees the bucket and its data */
static void ares_nameoffset_free(void *arg)
{
  ares_nameoffset_t *off = arg;
  if (off == NULL) {
    return; /* LCOV_EXCL_LINE: DefensiveCoding */
  }
  ares_buf_destroy(off->wire);
  ares_free(off);
}

/* The hash table key is the bucket itself; the wire form inside it is what
 * gets hashed and compared.  A lookup key is a stack ares_nameoffset_t whose
 * wire buffer is positioned at the suffix being looked up, so only the
 * unprocessed remainder of that buffer takes part. */
static const void *ares_nameoffset_key(const void *bucket)
{
  return bucket;
}

static unsigned int ares_nameoffset_hash(const void *key, unsigned int seed)
{
  const ares_nameoffset_t *off = key;
  const unsigned char     *data;
  size_t                   len = 0;

  data = ares_buf_peek(off->wire, &len);
  return ares_htable_hash_FNV1a(data, len, seed);
}

/* Case-sensitive, like the scan this replaces: DNS 0x20 randomizes the
 * capitalization of query names, so names differing only in case are
 * different compression targets. */
static ares_bool_t ares_nameoffset_eq(const void *key1, const void *key2)
{
  const ares_nameoffset_t *off1 = key1;
  const ares_nameoffset_t *off2 = key2;

  return ares_buf_peek_equal(off1->wire, off2->wire);
}

/* Record the name whose wire form is in *wire, written at message offset idx,
 * as a compression target in the hash table *namehash (created on first
 * use).  If it is recorded, ownership of the buffer moves to the table and
 * *wire is set to NULL; otherwise the caller still owns it. */
static ares_status_t ares_nameoffset_create(ares_htable_t **namehash,
                                            ares_buf_t **wire, size_t idx)
{
  ares_nameoffset_t *off;
  ares_nameoffset_t  key;

  if (namehash == NULL || wire == NULL || ares_buf_len(*wire) == 0) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  /* Don't record a name as a compression target if it can't be referenced by
   * a pointer.  DNS name compression offsets are only 14 bits (RFC 1035
   * 4.1.4), so a name positioned beyond 0x3FFF would have its offset
   * truncated when written, producing a pointer to the wrong location. */
  if (idx > 0x3FFF) {
    return ARES_SUCCESS;
  }

  if (*namehash == NULL) {
    *namehash = ares_htable_create(ares_nameoffset_hash, ares_nameoffset_key,
                                   ares_nameoffset_free, ares_nameoffset_eq);
  }
  if (*namehash == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* Keep the earliest offset recorded for a name, matching the first match
   * the previous linear scan would have returned. */
  key.wire = *wire;
  key.idx  = idx;
  if (ares_htable_get(*namehash, &key) != NULL) {
    return ARES_SUCCESS;
  }

  off = ares_malloc(sizeof(*off));
  if (off == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }
  off->wire = *wire;
  off->idx  = idx;

  /* On failure nothing was inserted, so the caller still owns *wire */
  if (!ares_htable_insert(*namehash, off)) {
    ares_free(off);     /* LCOV_EXCL_LINE: OutOfMemory */
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  *wire = NULL;
  return ARES_SUCCESS;
}

static ares_bool_t ares_dns_name_char_ok(ares_dns_name_chars_t chars,
                                         unsigned char         c)
{
  switch (chars) {
    case ARES_DNS_NAME_CHARS_ANY:
      return ARES_TRUE;
    case ARES_DNS_NAME_CHARS_HOSTNAME:
      return ares_is_hostnamech(c) ? ARES_TRUE : ARES_FALSE;
    case ARES_DNS_NAME_CHARS_LDH:
      return (ares_isalpha(c) || ares_isdigit(c) || c == '-') ? ARES_TRUE
                                                              : ARES_FALSE;
  }
  return ARES_FALSE; /* LCOV_EXCL_LINE: DefensiveCoding */
}

static ares_status_t ares_parse_dns_name_escape(ares_buf_t           *namebuf,
                                                ares_buf_t           *label,
                                                ares_dns_name_chars_t chars)
{
  ares_status_t status;
  unsigned char c;

  status = ares_buf_fetch_bytes(namebuf, &c, 1);
  if (status != ARES_SUCCESS) {
    return ARES_EBADNAME;
  }

  /* If next character is a digit, read 2 more digits */
  if (ares_isdigit(c)) {
    size_t       i;
    unsigned int val = 0;

    val = c - '0';

    for (i = 0; i < 2; i++) {
      status = ares_buf_fetch_bytes(namebuf, &c, 1);
      if (status != ARES_SUCCESS) {
        return ARES_EBADNAME;
      }

      if (!ares_isdigit(c)) {
        return ARES_EBADNAME;
      }
      val *= 10;
      val += c - '0';
    }

    /* Out of range */
    if (val > 255) {
      return ARES_EBADNAME;
    }

    if (!ares_dns_name_char_ok(chars, (unsigned char)val)) {
      return ARES_EBADNAME;
    }

    return ares_buf_append_byte(label, (unsigned char)val);
  }

  /* We can just output the character */
  if (!ares_dns_name_char_ok(chars, c)) {
    return ARES_EBADNAME;
  }

  return ares_buf_append_byte(label, c);
}

/* Append the completed label in `label` to `wire` as a length octet followed by
 * the label data, consuming `label` so it can be reused for the next one.
 * Labels must be 1 to 63 octets (RFC 1035 2.3.4). */
static ares_status_t ares_dns_name_flush_label(ares_buf_t *wire,
                                               ares_buf_t *label)
{
  size_t        len = ares_buf_len(label);
  ares_status_t status;

  if (len == 0 || len > 63) {
    return ARES_EBADNAME;
  }

  status = ares_buf_append_byte(wire, (unsigned char)(len & 0xFF));
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  return ares_buf_fetch_bytes_into_buf(label, wire, len);
}

ares_status_t ares_dns_name_to_wire(ares_buf_t           *wire,
                                    ares_dns_name_chars_t chars,
                                    const char           *name)
{
  ares_status_t status;
  ares_buf_t   *namebuf = NULL;
  ares_buf_t   *label   = NULL;
  unsigned char c;
  ares_bool_t   ends_in_hyphen = ARES_FALSE;
  ares_bool_t   ldh            = chars == ARES_DNS_NAME_CHARS_LDH;

  if (wire == NULL || name == NULL) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  /* Root name, which is not a hostname */
  if (ares_streq(name, "") || ares_streq(name, ".")) {
    return ldh ? ARES_EBADNAME : ARES_SUCCESS;
  }

  namebuf =
    ares_buf_create_const((const unsigned char *)name, ares_strlen(name));
  label = ares_buf_create();
  if (namebuf == NULL || label == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }

  while (ares_buf_fetch_bytes(namebuf, &c, 1) == ARES_SUCCESS) {
    /* End of label.  An LDH label may not end with a hyphen (RFC 952). */
    if (c == '.') {
      if (ldh && ends_in_hyphen) {
        status = ARES_EBADNAME;
        goto done;
      }
      status = ares_dns_name_flush_label(wire, label);
      if (status != ARES_SUCCESS) {
        goto done;
      }
      continue;
    }

    /* Escape, which an LDH hostname can't hold */
    if (c == '\\') {
      if (ldh) {
        status = ARES_EBADNAME;
        goto done;
      }
      status = ares_parse_dns_name_escape(namebuf, label, chars);
      if (status != ARES_SUCCESS) {
        goto done;
      }
      continue;
    }

    /* Output direct character.  An LDH label may not begin with a hyphen
     * (RFC 952). */
    if (!ares_dns_name_char_ok(chars, c) ||
        (ldh && c == '-' && ares_buf_len(label) == 0)) {
      status = ARES_EBADNAME;
      goto done;
    }
    ends_in_hyphen = c == '-' ? ARES_TRUE : ARES_FALSE;

    status = ares_buf_append_byte(label, c);
    if (status != ARES_SUCCESS) {
      goto done; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  /* An LDH hostname has no trailing "." and its last label may not end with a
   * hyphen */
  if (ldh && (ares_buf_len(label) == 0 || ends_in_hyphen)) {
    status = ARES_EBADNAME;
    goto done;
  }

  /* Last label, unless the name ended with a "." */
  if (ares_buf_len(label) != 0) {
    status = ares_dns_name_flush_label(wire, label);
    if (status != ARES_SUCCESS) {
      goto done;
    }
  }

  /* Can't exceed maximum (unescaped) presentation length.  The wire form holds
   * each label plus one length octet, so it is one octet longer than the
   * presentation form's labels and separating dots. */
  if (ares_buf_len(wire) > ARES_MAX_NAME_PRESENTATION_LEN + 1) {
    status = ARES_EBADNAME;
    goto done;
  }

  /* An LDH hostname is at most 255 octets on the wire including the
   * terminating zero octet (RFC 1123 section 2.1, RFC 1035 section 2.3.4),
   * which is 253 characters */
  if (ldh && ares_buf_len(wire) + 1 > 255) {
    status = ARES_EBADNAME;
    goto done;
  }

  status = ARES_SUCCESS;

done:
  ares_buf_destroy(label);
  ares_buf_destroy(namebuf);
  return status;
}

/* Move past the first label of a name in wire form */
static ares_status_t ares_dns_name_skip_label(ares_buf_t *wire)
{
  unsigned char len;
  ares_status_t status;

  status = ares_buf_fetch_bytes(wire, &len, 1);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  return ares_buf_consume(wire, len);
}

/* Find the longest previously written name that equals a suffix of whole
 * labels of the name whose wire form is in `wire`, which must be positioned at
 * its start.  The wire form is walked one length-prefixed label at a time, so
 * suffixes are only tried at label boundaries and a pointer always replaces a
 * list of whole labels (RFC 1035 4.1.4); a root name has an empty wire form and
 * so never matches.
 *
 * On return `wire` is positioned at the start of the matched suffix, or at its
 * end if nothing matched.
 *
 * DNS 0x20 randomizes the capitalization of query names, so let's not
 * inadvertently mangle them: the byte comparison is case-sensitive.  This may
 * result in slightly larger DNS queries overall.
 */
static ares_status_t ares_nameoffset_find(const ares_htable_t      *namehash,
                                          ares_buf_t               *wire,
                                          const ares_nameoffset_t **match)
{
  *match = NULL;

  while (ares_buf_len(wire) > 0) {
    ares_nameoffset_t key;
    ares_status_t     status;

    /* One hash lookup per suffix instead of scanning every name written so
     * far, so writing many distinct names stays linear in the number of
     * names.  The longest matching suffix is still tried first, and the
     * comparison is still exact and case-sensitive, so the output is
     * unchanged. */
    key.wire = wire;
    key.idx  = 0;
    *match   = ares_htable_get(namehash, &key);
    if (*match != NULL) {
      return ARES_SUCCESS;
    }

    status = ares_dns_name_skip_label(wire);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: DefensiveCoding */
    }
  }

  return ARES_SUCCESS;
}

ares_status_t ares_dns_name_write(ares_buf_t *buf, ares_dns_write_ctx_t *ctx,
                                  ares_bool_t validate_hostname,
                                  const char *name)
{
  const ares_nameoffset_t *off        = NULL;
  size_t                   pos        = ares_buf_len(buf);
  size_t                   prefix_len = 0;
  ares_buf_t              *wire       = NULL;
  ares_status_t            status;

  if (buf == NULL || name == NULL) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  /* No valid name has a longer escaped presentation form; reject it before
   * doing any work on it */
  if (ares_strlen(name) > ARES_MAX_NAME_ESCAPED_LEN) {
    return ARES_EBADNAME;
  }

  wire = ares_buf_create();
  if (wire == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* Validate the whole name and build its wire form before looking for a
   * compression target, so every label is checked however the name ends up
   * encoded */
  status = ares_dns_name_to_wire(
    wire,
    validate_hostname ? ARES_DNS_NAME_CHARS_HOSTNAME : ARES_DNS_NAME_CHARS_ANY,
    name);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  /* Find longest match.  Afterwards the labels before the match (all of them
   * if none) lie between the tag at the start of `wire` and its position. */
  ares_buf_tag(wire);
  if (ctx != NULL && ctx->namehash != NULL) {
    status = ares_nameoffset_find(ctx->namehash, wire, &off);
  } else {
    /* Nothing to match against: the whole name is written out */
    status = ares_buf_consume(wire, ares_buf_len(wire));
  }
  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: DefensiveCoding */
  }
  prefix_len = ares_buf_tag_length(wire);

  /* Output the labels that precede the match */
  status = ares_buf_tag_fetch_into_buf(wire, buf);
  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  if (off != NULL) {
    /* Output name compression offset jump.  off->idx is guaranteed to fit in
     * 14 bits: ares_nameoffset_create() refuses to record offsets beyond
     * 0x3FFF, so the mask below never actually truncates. */
    unsigned short u16 =
      (unsigned short)0xC000 | (unsigned short)(off->idx & 0x3FFF);
    status = ares_buf_append_be16(buf, u16);
  } else {
    /* Not jumping to another name, output the terminator */
    status = ares_buf_append_byte(buf, 0);
  }
  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* Store the name for future jumps as long as it's not an exact match for a
   * prior entry.  A root name has an empty wire form and is never stored: a
   * pointer to it would be longer than the single zero octet.  Compression
   * offsets are relative to the start of the message, not the buffer
   * (RFC 1035 4.1.4). */
  if (ctx != NULL && prefix_len > 0) {
    /* Rewind so the stored wire form covers the whole name */
    status = ares_buf_tag_rollback(wire);
    if (status != ARES_SUCCESS) {
      goto done; /* LCOV_EXCL_LINE: DefensiveCoding */
    }
    status =
      ares_nameoffset_create(&ctx->namehash, &wire, pos - ctx->msg_start);
    if (status != ARES_SUCCESS) {
      goto done; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  status = ARES_SUCCESS;

done:
  ares_buf_destroy(wire);
  return status;
}

ares_status_t ares_dns_name_in_tld(const char *name, const char *tld,
                                   ares_bool_t allow_bare, ares_bool_t *match)
{
  ares_buf_t   *wire    = NULL;
  size_t        tld_len = ares_strlen(tld);
  size_t        nlabels = 0;
  unsigned char len;
  ares_status_t status;

  if (name == NULL || tld_len == 0 || match == NULL) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  *match = ARES_FALSE;

  /* No valid name has a longer escaped presentation form */
  if (ares_strlen(name) > ARES_MAX_NAME_ESCAPED_LEN) {
    return ARES_SUCCESS;
  }

  wire = ares_buf_create();
  if (wire == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* Decode the name exactly as ares_dns_name_write() would put it on the
   * wire.  A name it can't encode is never sent, so it isn't within any
   * domain. */
  status = ares_dns_name_to_wire(wire, ARES_DNS_NAME_CHARS_ANY, name);
  if (status == ARES_EBADNAME) {
    status = ARES_SUCCESS;
    goto done;
  }
  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* Walk the length-prefixed labels to the last one */
  while (ares_buf_fetch_bytes(wire, &len, 1) == ARES_SUCCESS) {
    nlabels++;
    if (ares_buf_len(wire) == (size_t)len) {
      if ((size_t)len == tld_len && (allow_bare || nlabels > 1) &&
          ares_buf_begins_with_ci(wire, (const unsigned char *)tld, tld_len)) {
        *match = ARES_TRUE;
      }
      break;
    }
    status = ares_buf_consume(wire, len);
    if (status != ARES_SUCCESS) {
      goto done; /* LCOV_EXCL_LINE: DefensiveCoding */
    }
  }

  status = ARES_SUCCESS;

done:
  ares_buf_destroy(wire);
  return status;
}

ares_status_t ares_dns_name_validate_ldh_hostname(const char *name,
                                                  size_t     *num_labels)
{
  ares_buf_t   *wire   = NULL;
  size_t        labels = 0;
  unsigned char len;
  ares_status_t status;

  if (num_labels != NULL) {
    *num_labels = 0;
  }

  if (name == NULL) {
    return ARES_EBADNAME;
  }

  wire = ares_buf_create();
  if (wire == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ares_dns_name_to_wire(wire, ARES_DNS_NAME_CHARS_LDH, name);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  /* Count the length-prefixed labels */
  while (ares_buf_fetch_bytes(wire, &len, 1) == ARES_SUCCESS) {
    labels++;
    status = ares_buf_consume(wire, len);
    if (status != ARES_SUCCESS) {
      goto done; /* LCOV_EXCL_LINE: DefensiveCoding */
    }
  }

  if (num_labels != NULL) {
    *num_labels = labels;
  }

done:
  ares_buf_destroy(wire);
  return status;
}

ares_status_t ares_dns_name_restore_case(const char *name,
                                         ares_buf_t *orig_wire, char **restored)
{
  ares_buf_t   *wire = NULL;
  ares_buf_t   *out  = NULL;
  ares_status_t status;

  if (orig_wire == NULL || restored == NULL) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  *restored = NULL;

  if (name == NULL) {
    return ARES_SUCCESS;
  }

  ares_buf_tag(orig_wire);

  wire = ares_buf_create();
  out  = ares_buf_create();
  if (wire == NULL || out == NULL) {
    status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    goto done;            /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ares_dns_name_to_wire(wire, ARES_DNS_NAME_CHARS_ANY, name);
  if (status == ARES_EBADNAME) {
    /* It can't have been on the wire */
    status = ARES_SUCCESS;
    goto done;
  }
  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  /* Skip labels from the front until the rest of the name and the rest of the
   * query name only differ in their case.  Such rests have the same length, so
   * skip one in the longer name, or in both.  The lengths of the labels are
   * below the ASCII letters, so ignoring the case doesn't change them. */
  ares_buf_tag(wire);
  while (!ares_buf_peek_equal_ci(wire, orig_wire)) {
    size_t len      = ares_buf_len(wire);
    size_t orig_len = ares_buf_len(orig_wire);

    if (len >= orig_len) {
      status = ares_dns_name_skip_label(wire);
    }
    if (status == ARES_SUCCESS && orig_len >= len) {
      status = ares_dns_name_skip_label(orig_wire);
    }
    if (status != ARES_SUCCESS) {
      goto done; /* LCOV_EXCL_LINE: DefensiveCoding */
    }
  }

  /* No label in common */
  if (ares_buf_len(wire) == 0) {
    goto done;
  }

  /* The labels that were skipped, and the rest from the query name */
  status = ares_buf_tag_fetch_into_buf(wire, out);
  if (status == ARES_SUCCESS) {
    status =
      ares_buf_fetch_bytes_into_buf(orig_wire, out, ares_buf_len(orig_wire));
  }
  if (status == ARES_SUCCESS) {
    status = ares_buf_append_byte(out, 0);
  }
  if (status == ARES_SUCCESS) {
    status = ares_dns_name_parse(out, restored, ARES_FALSE, ARES_FALSE);
  }

done:
  /* Back to the start for the next name */
  ares_buf_tag_rollback(orig_wire);
  ares_buf_destroy(wire);
  ares_buf_destroy(out);
  return status;
}

/* Reserved characters for names that need to be escaped */
static ares_bool_t is_reservedch(int ch)
{
  switch (ch) {
    case '"':
    case '.':
    case ';':
    case '\\':
    case '(':
    case ')':
    case '@':
    case '$':
      return ARES_TRUE;
    default:
      break;
  }

  return ARES_FALSE;
}

static ares_status_t ares_fetch_dnsname_into_buf(ares_buf_t *buf,
                                                 ares_buf_t *dest, size_t len,
                                                 ares_bool_t is_hostname)
{
  ares_status_t status;
  size_t        i;

  if (buf == NULL || len == 0 || ares_buf_len(buf) < len) {
    return ARES_EBADRESP;
  }

  for (i = 0; i < len; i++) {
    unsigned char c = 0;

    status = ares_buf_fetch_bytes(buf, &c, 1);
    if (status != ARES_SUCCESS) {
      goto fail; /* LCOV_EXCL_LINE: DefensiveCoding */
    }

    /* Hostnames have a very specific allowed character set.  Anything outside
     * of that (non-printable and reserved included) are disallowed */
    if (is_hostname && !ares_is_hostnamech(c)) {
      status = ARES_EBADRESP;
      goto fail;
    }

    /* NOTE: dest may be NULL if the user is trying to skip the name. validation
     *       still occurs above. */
    if (dest == NULL) {
      continue;
    }

    /* Non-printable characters need to be output as \DDD */
    if (!ares_isprint(c)) {
      status = ares_buf_append_byte(dest, '\\');
      if (status != ARES_SUCCESS) {
        goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
      }

      status = ares_buf_append_num_dec(dest, c, 3);
      if (status != ARES_SUCCESS) {
        goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
      }

      continue;
    }

    /* Reserved characters need to be escaped, otherwise normal */
    if (is_reservedch(c)) {
      status = ares_buf_append_byte(dest, '\\');
      if (status != ARES_SUCCESS) {
        goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
      }
    }

    status = ares_buf_append_byte(dest, c);
    if (status != ARES_SUCCESS) {
      goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  return ARES_SUCCESS;

fail:
  return status;
}

ares_status_t ares_dns_name_parse(ares_buf_t *buf, char **name,
                                  ares_bool_t is_hostname,
                                  ares_bool_t allow_compression)
{
  size_t        save_offset = 0;
  unsigned char c;
  ares_status_t status;
  ares_buf_t   *namebuf     = NULL;
  size_t        label_start = ares_buf_get_position(buf);
  size_t        name_len    = 0;
  size_t        indir       = 0;

  if (buf == NULL) {
    return ARES_EFORMERR;
  }

  if (name != NULL) {
    namebuf = ares_buf_create();
    if (namebuf == NULL) {
      status = ARES_ENOMEM;
      goto fail;
    }
  }

  /* The compression scheme allows a domain name in a message to be
   * represented as either:
   *
   * - a sequence of labels ending in a zero octet
   * - a pointer
   * - a sequence of labels ending with a pointer
   */
  while (1) {
    /* Keep track of the minimum label starting position to prevent forward
     * jumping */
    if (label_start > ares_buf_get_position(buf)) {
      label_start = ares_buf_get_position(buf);
    }

    status = ares_buf_fetch_bytes(buf, &c, 1);
    if (status != ARES_SUCCESS) {
      goto fail;
    }

    /* Pointer/Redirect */
    if ((c & 0xc0) == 0xc0) {
      /* The pointer takes the form of a two octet sequence:
       *
       *   +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
       *   | 1  1|                OFFSET                   |
       *   +--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+--+
       *
       * The first two bits are ones.  This allows a pointer to be distinguished
       * from a label, since the label must begin with two zero bits because
       * labels are restricted to 63 octets or less.  (The 10 and 01
       * combinations are reserved for future use.)  The OFFSET field specifies
       * an offset from the start of the message (i.e., the first octet of the
       * ID field in the domain header).  A zero offset specifies the first byte
       * of the ID field, etc.
       */
      size_t offset = (size_t)((c & 0x3F) << 8);

      /* Some RR types (e.g. SVCB) do not permit name compression within their
       * RDATA.  Reject a compression pointer when it is not allowed. */
      if (!allow_compression) {
        status = ARES_EBADNAME;
        goto fail;
      }

      /* Fetch second byte of the redirect length */
      status = ares_buf_fetch_bytes(buf, &c, 1);
      if (status != ARES_SUCCESS) {
        goto fail;
      }

      offset |= ((size_t)c);

      /* According to RFC 1035 4.1.4:
       *    In this scheme, an entire domain name or a list of labels at
       *    the end of a domain name is replaced with a pointer to a prior
       *    occurrence of the same name.
       * Note the word "prior", meaning it must go backwards.  This was
       * confirmed via the ISC BIND code that it also prevents forward
       * pointers.
       */
      if (offset >= label_start) {
        status = ARES_EBADNAME;
        goto fail;
      }

      /* Bound the number of indirections.  A name made purely of pointers never
       * adds label bytes, so the length cap below can't stop it; the
       * strictly-decreasing rule alone still allows thousands of jumps per
       * name. No legitimate <= 255 octet name needs more than 128 labels/jumps.
       */
      indir++;
      if (indir > ARES_MAX_INDIRS) {
        status = ARES_EBADNAME;
        goto fail;
      }

      /* First time we make a jump, save the current position */
      if (save_offset == 0) {
        save_offset = ares_buf_get_position(buf);
      }

      status = ares_buf_set_position(buf, offset);
      if (status != ARES_SUCCESS) {
        status = ARES_EBADNAME;
        goto fail;
      }

      continue;
    } else if ((c & 0xc0) != 0) {
      /* 10 and 01 are reserved */
      status = ARES_EBADNAME;
      goto fail;
    } else if (c == 0) {
      /* termination via zero octet*/
      break;
    }

    /* New label */

    /* RFC 1035 3.1 limits a name to 255 octets.  Enforce it during
     * decompression so labels reached through a chain of pointers can't expand
     * a single name without bound.  Track the presentation length (label data
     * plus the separator that precedes each label after the first), matching
     * ares_dns_name_to_wire() on the write side. */
    if (name_len) {
      name_len++;
    }
    name_len += c;
    if (name_len > ARES_MAX_NAME_PRESENTATION_LEN) {
      status = ARES_EBADNAME;
      goto fail;
    }

    /* Labels are separated by periods */
    if (ares_buf_len(namebuf) != 0 && name != NULL) {
      status = ares_buf_append_byte(namebuf, '.');
      if (status != ARES_SUCCESS) {
        goto fail; /* LCOV_EXCL_LINE: OutOfMemory */
      }
    }

    status = ares_fetch_dnsname_into_buf(buf, namebuf, c, is_hostname);
    if (status != ARES_SUCCESS) {
      goto fail;
    }
  }

  /* Restore offset read after first redirect/pointer as this is where the DNS
   * message continues */
  if (save_offset) {
    ares_buf_set_position(buf, save_offset);
  }

  if (name != NULL) {
    *name = ares_buf_finish_str(namebuf, NULL);
    if (*name == NULL) {
      status = ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
      goto fail;            /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  return ARES_SUCCESS;

fail:
  /* We want badname response if we couldn't parse */
  if (status == ARES_EBADRESP) {
    status = ARES_EBADNAME;
  }

  ares_buf_destroy(namebuf);
  return status;
}
