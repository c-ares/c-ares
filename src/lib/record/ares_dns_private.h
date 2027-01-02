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
#ifndef __ARES_DNS_PRIVATE_H
#define __ARES_DNS_PRIVATE_H

/* RFC 1035 3.1 limits a name to 255 octets.  We track presentation length
 * (label octets plus one separator before each label after the first), which is
 * up to ~2 octets looser than the strict wire limit and so never rejects a
 * compliant name.  Shared by the read and write paths. */
#define ARES_MAX_NAME_PRESENTATION_LEN 255

/* The presentation form escapes each octet as up to "\DDD" (4 chars), so a
 * valid name's escaped string can reach 4x its unescaped length.  Buffers and
 * limits that hold an already-escaped name must use this, not the 255 above. */
#define ARES_MAX_NAME_ESCAPED_LEN (ARES_MAX_NAME_PRESENTATION_LEN * 4)

ares_status_t ares_dns_record_duplicate_ex(ares_dns_record_t      **dest,
                                           const ares_dns_record_t *src);
ares_bool_t ares_dns_rec_allow_name_comp(ares_dns_rec_type_t type);
/*! Whether an RR's RDATA names may be decompressed on receipt (RFC3597).
 *  \param[in] type Record type.
 *  \return ARES_TRUE if compressed RDATA names may be parsed. */
ares_bool_t ares_dns_rec_allow_name_comp_read(ares_dns_rec_type_t type);
ares_bool_t ares_dns_opcode_isvalid(ares_dns_opcode_t opcode);

/*! Extract the OPCODE from the 16-bit flags word of a DNS message header
 *  (RFC 1035 section 4.1.1: the four bits after QR).
 *
 *  \param[in] flags Header flags word, the second 16-bit word of the header,
 *                   in host byte order
 *  \return the opcode, which may be one c-ares has no name for (see
 *          ares_dns_opcode_isvalid())
 */
ares_dns_opcode_t ares_dns_flags_get_opcode(unsigned short flags);
ares_bool_t ares_dns_rcode_isvalid(ares_dns_rcode_t rcode);
ares_bool_t ares_dns_flags_arevalid(unsigned short flags);
ares_bool_t ares_dns_rec_type_isvalid(ares_dns_rec_type_t type,
                                      ares_bool_t         is_query);
ares_bool_t ares_dns_class_isvalid(ares_dns_class_t    qclass,
                                   ares_dns_rec_type_t type,
                                   ares_bool_t         is_query);
ares_bool_t ares_dns_section_isvalid(ares_dns_section_t sect);

/*! Check the ALPN list of an SVCB or HTTPS record.
 *  \param[in] rr Record to inspect
 *  \param[in] protocol Protocol ID (case sensitive)
 *  \param[out] found True for a match, false if absent
 *  \return ARES_SUCCESS, ARES_ENODATA if absent, ARES_EBADRESP for malformed
 *          data or ARES_ENOMEM on allocation failure.
 */
ares_status_t ares_dns_svcb_alpn(const ares_dns_rr_t *rr, const char *protocol,
                                 ares_bool_t *found);

/*! Read the port of an SVCB or HTTPS record.
 *  \param[in] rr Record to inspect
 *  \param[out] port Port in host byte order, unchanged if absent
 *  \return ARES_SUCCESS, ARES_ENODATA if absent, ARES_EBADRESP for malformed
 *          data or ARES_ENOMEM on allocation failure.
 */
ares_status_t ares_dns_svcb_port(const ares_dns_rr_t *rr, unsigned short *port);

/*! Validate and search the address hint of an SVCB or HTTPS record for the
 *  family of an address.
 *  \param[in] rr Record to inspect
 *  \param[in] addr IPv4 or IPv6 address to match
 *  \param[out] found True for a match, false if absent
 *  \return ARES_SUCCESS, ARES_ENODATA if the family's hint is absent,
 *          ARES_EBADRESP for malformed data, ARES_EFORMERR for an invalid
 *          address or ARES_ENOMEM on allocation failure.
 */
ares_status_t ares_dns_svcb_hint(const ares_dns_rr_t    *rr,
                                 const struct ares_addr *addr,
                                 ares_bool_t            *found);

/*! Check the mandatory keys of an SVCB or HTTPS record.
 *  \param[in] rr Record to inspect
 *  \param[in] is_supported Whether the caller supports a key
 *  \param[out] supported False if any mandatory key is unsupported
 *  \return ARES_SUCCESS, ARES_ENODATA if absent, ARES_EBADRESP for malformed
 *          data or ARES_ENOMEM on allocation failure.
 */
ares_status_t
  ares_dns_svcb_mandatory(const ares_dns_rr_t *rr,
                          ares_bool_t (*is_supported)(unsigned short key),
                          ares_bool_t *supported);

/*! Undo the case randomization of the query name (DNS 0x20) in an answer, see
 *  ares_dns_name_restore_case().  This changes the question, the owner names,
 *  and the names in the record data except for RRSIG and NSEC.  Nothing is
 *  changed if the query name is NULL or not valid.
 *
 *  \param[in,out] dnsrec    DNS record object to modify
 *  \param[in]     orig_name Query name as it was requested
 *  \return ARES_SUCCESS, or ARES_ENOMEM on allocation failure, which can leave
 *          the case of some names restored.
 */
ares_status_t ares_dns_record_restore_case(ares_dns_record_t *dnsrec,
                                           const char        *orig_name);

ares_status_t ares_dns_rr_set_str_own(ares_dns_rr_t    *dns_rr,
                                      ares_dns_rr_key_t key, char *val);
ares_status_t ares_dns_rr_set_bin_own(ares_dns_rr_t    *dns_rr,
                                      ares_dns_rr_key_t key, unsigned char *val,
                                      size_t len);
ares_status_t ares_dns_rr_set_abin_own(ares_dns_rr_t          *dns_rr,
                                       ares_dns_rr_key_t       key,
                                       ares_dns_multistring_t *strs);
ares_status_t ares_dns_rr_set_opt_own(ares_dns_rr_t    *dns_rr,
                                      ares_dns_rr_key_t key, unsigned short opt,
                                      unsigned char *val, size_t val_len);
/*! Append an option to an RR without scanning for a duplicate, even if one
 *  with the same code is already present: RFC 8914 section 3 lets a message
 *  carry several Extended DNS Error options, and SVCB/HTTPS params parsed
 *  from the wire are sorted and deduplicated once by
 *  ares_dns_rr_opts_sort_dedupe() instead of on every insert.  Takes
 *  ownership of val on success.
 *  \param[in] dns_rr  Resource record
 *  \param[in] key     Option key for the record type
 *  \param[in] opt     Option code
 *  \param[in] val     Option value, may be NULL if val_len is 0
 *  \param[in] val_len Length of val
 *  \return ARES_SUCCESS, ARES_ENOMEM, or ARES_EFORMERR on misuse */
ares_status_t ares_dns_rr_add_opt_own(ares_dns_rr_t    *dns_rr,
                                      ares_dns_rr_key_t key, unsigned short opt,
                                      unsigned char *val, size_t val_len);
/*! Sort an RR's options by code and drop all but the last occurrence of each
 *  code, matching the replace-on-duplicate behaviour of
 *  ares_dns_rr_set_opt_own() in O(n log n) instead of the O(n^2) of inserting
 *  each parsed SVCB/HTTPS param at its sorted position.
 *  \param[in] dns_rr Resource record
 *  \param[in] key    Option key for the record type
 *  \return ARES_SUCCESS, ARES_ENOMEM, or ARES_EFORMERR on misuse */
ares_status_t ares_dns_rr_opts_sort_dedupe(ares_dns_rr_t    *dns_rr,
                                           ares_dns_rr_key_t key);
ares_status_t ares_dns_record_rr_prealloc(ares_dns_record_t *dnsrec,
                                          ares_dns_section_t sect, size_t cnt);
ares_dns_rr_t *ares_dns_get_opt_rr(ares_dns_record_t *rec);
const ares_dns_rr_t *ares_dns_get_opt_rr_const(const ares_dns_record_t *rec);

/*! Replace the flags in the header of a DNS message.
 *
 *  \param[in,out] dnsrec DNS record object to modify
 *  \param[in]     flags  One or more ares_dns_flags_t
 */
void ares_dns_record_set_flags(ares_dns_record_t *dnsrec, unsigned short flags);

/*! Age a message: reduce the TTL of every resource record, stopping at zero.
 *  OPT records are left alone, as their TTL field does not hold a TTL.
 *
 *  \param[in,out] dnsrec        DNS record object to modify
 *  \param[in]     ttl_decrement Seconds to take off each TTL
 */
void ares_dns_record_ttl_decrement(ares_dns_record_t *dnsrec,
                                   unsigned int       ttl_decrement);

/*! Parse only the header and the question of a DNS message, ignoring the
 *  resource records that follow.  Used to attribute a message that
 *  ares_dns_parse() rejects to the query it answers.
 *
 *  \param[in]  buf     DNS message
 *  \param[in]  buf_len Length of the message
 *  \param[out] dnsrec  Header and question; free with ares_dns_record_destroy()
 *  \return ARES_SUCCESS, ARES_ENOMEM, or the parse error */
ares_status_t ares_dns_parse_question(const unsigned char *buf, size_t buf_len,
                                      ares_dns_record_t **dnsrec);

/*! State shared by the DNS message writers while serializing one message. */
typedef struct {
  /*! Array of previously written names (ares_nameoffset_t, private to
   *  ares_dns_name.c) and their offsets, used for name compression.  Created
   *  on first use, destroyed by ares_dns_write_buf(). */
  ares_array_t *namelist;
  /*! Length of the output buffer when the message began.  Name compression
   *  offsets are relative to the start of the DNS message (RFC 1035 4.1.4),
   *  so this is subtracted from buffer positions. */
  size_t        msg_start;
  /*! Pad the message, see ares_dns_write_buf_tcp_padded() */
  ares_bool_t   pad;
} ares_dns_write_ctx_t;

/* Same as ares_dns_write() but appends to an existing buffer object.  The
 * buffer need not be empty: name compression offsets are calculated relative
 * to the start of the message being written, not the start of the buffer. */
ares_status_t ares_dns_write_buf(const ares_dns_record_t *dnsrec,
                                 ares_buf_t              *buf);

/* Same as ares_dns_write_buf(), but prepends a 16bit length */
ares_status_t ares_dns_write_buf_tcp(const ares_dns_record_t *dnsrec,
                                     ares_buf_t              *buf);

/*! Clients should pad queries to a multiple of 128 octets (RFC 8467 section
 *  4.1) */
#define ARES_DNS_QUERY_PADDING_BLOCK 128

/*! Same as ares_dns_write_buf_tcp(), but pads the message to a multiple of
 *  ARES_DNS_QUERY_PADDING_BLOCK octets, not counting the length prefix, with an
 *  EDNS padding option (RFC 7830).  Only for encrypted connections, RFC 7830
 *  section 6 forbids the option on others.
 *
 *  The DNS record itself is not changed.  The message is written without
 *  padding if the record has no OPT resource record, already has a padding
 *  option or other additional records (which may be a signature), or if the
 *  padded message would be larger than 64k.
 *
 *  \param[in]     dnsrec DNS record object to write
 *  \param[in,out] buf    Buffer the message is appended to
 *  \return ARES_SUCCESS, or the same errors as ares_dns_write() */
ares_status_t ares_dns_write_buf_tcp_padded(const ares_dns_record_t *dnsrec,
                                            ares_buf_t              *buf);

/*! Create a DNS record object for a query. The arguments are the same as
 *  those for ares_create_query().
 *
 *  \param[out] dnsrec       DNS record object to create.
 *  \param[in]  name         NUL-terminated name for the query.
 *  \param[in]  dnsclass     Class for the query.
 *  \param[in]  type         Type for the query.
 *  \param[in]  id           Identifier for the query.
 *  \param[in]  flags        Flags for the query.
 *  \param[in]  max_udp_size Maximum size of a UDP packet for EDNS.
 *  \return ARES_SUCCESS on success, otherwise an error code.
 */
ares_status_t
  ares_dns_record_create_query(ares_dns_record_t **dnsrec, const char *name,
                               ares_dns_class_t    dnsclass,
                               ares_dns_rec_type_t type, unsigned short id,
                               ares_dns_flags_t flags, size_t max_udp_size);

/*! Convert the RCODE and ANCOUNT from a DNS query reply into a status code.
 *
 *  \param[in] rcode   The RCODE from the reply.
 *  \param[in] ancount The ANCOUNT from the reply.
 *  \return An appropriate status code.
 */
ares_status_t ares_dns_query_reply_tostatus(ares_dns_rcode_t rcode,
                                            size_t           ancount);

struct ares_dns_qd {
  char               *name;
  ares_dns_rec_type_t qtype;
  ares_dns_class_t    qclass;
};

typedef struct {
  struct in_addr addr;
} ares_dns_a_t;

typedef struct {
  char *nsdname;
} ares_dns_ns_t;

typedef struct {
  char *cname;
} ares_dns_cname_t;

typedef struct {
  char        *mname;
  char        *rname;
  unsigned int serial;
  unsigned int refresh;
  unsigned int retry;
  unsigned int expire;
  unsigned int minimum;
} ares_dns_soa_t;

typedef struct {
  char *dname;
} ares_dns_ptr_t;

typedef struct {
  char *cpu;
  char *os;
} ares_dns_hinfo_t;

typedef struct {
  unsigned short preference;
  char          *exchange;
} ares_dns_mx_t;

typedef struct {
  ares_dns_multistring_t *strs;
} ares_dns_txt_t;

typedef struct {
  unsigned short type_covered;
  unsigned char  algorithm;
  unsigned char  labels;
  unsigned int   original_ttl;
  unsigned int   expiration;
  unsigned int   inception;
  unsigned short key_tag;
  char          *signers_name;
  unsigned char *signature;
  size_t         signature_len;
} ares_dns_sig_t;

/* RRSIG has the same wire format as SIG */
typedef ares_dns_sig_t ares_dns_rrsig_t;

typedef struct {
  unsigned short key_tag;
  unsigned char  algorithm;
  unsigned char  digest_type;
  unsigned char *digest;
  size_t         digest_len;
} ares_dns_ds_t;

typedef struct {
  unsigned char  algorithm;
  unsigned char  fp_type;
  unsigned char *fingerprint;
  size_t         fingerprint_len;
} ares_dns_sshfp_t;

typedef struct {
  char          *next_domain_name;
  unsigned char *type_bit_maps;
  size_t         type_bit_maps_len;
} ares_dns_nsec_t;

typedef struct {
  unsigned short flags;
  unsigned char  protocol;
  unsigned char  algorithm;
  unsigned char *public_key;
  size_t         public_key_len;
} ares_dns_dnskey_t;

typedef struct {
  unsigned char  hash_algorithm;
  unsigned char  flags;
  unsigned short iterations;
  unsigned char *salt;
  size_t         salt_len;
  unsigned char *next_hashed_owner_name;
  size_t         next_hashed_owner_name_len;
  unsigned char *type_bit_maps;
  size_t         type_bit_maps_len;
} ares_dns_nsec3_t;

typedef struct {
  unsigned char  hash_algorithm;
  unsigned char  flags;
  unsigned short iterations;
  unsigned char *salt;
  size_t         salt_len;
} ares_dns_nsec3param_t;

typedef struct {
  struct ares_in6_addr addr;
} ares_dns_aaaa_t;

typedef struct {
  unsigned short priority;
  unsigned short weight;
  unsigned short port;
  char          *target;
} ares_dns_srv_t;

typedef struct {
  unsigned short order;
  unsigned short preference;
  char          *flags;
  char          *services;
  char          *regexp;
  char          *replacement;
} ares_dns_naptr_t;

typedef struct {
  unsigned short opt;
  unsigned char *val;
  size_t         val_len;
  /*! Append order, used as the sort tie-break so that deduplication after
   *  sorting keeps the last occurrence of a repeated code */
  size_t         seq;
} ares_dns_optval_t;

typedef struct {
  unsigned short udp_size; /*!< taken from class */
  unsigned char  version;  /*!< taken from bits 8-16 of ttl */
  unsigned short flags;    /*!< Flags, remaining 16 bits, though only
                            *   1 currently defined */
  ares_array_t  *options;  /*!< Type is ares_dns_optval_t */
} ares_dns_opt_t;

typedef struct {
  unsigned char  cert_usage;
  unsigned char  selector;
  unsigned char  match;
  unsigned char *data;
  size_t         data_len;
} ares_dns_tlsa_t;

typedef struct {
  unsigned short priority;
  char          *target;
  ares_array_t  *params; /*!< Type is ares_dns_optval_t */
} ares_dns_svcb_t;

typedef struct {
  unsigned short priority;
  unsigned short weight;
  char          *target;
} ares_dns_uri_t;

typedef struct {
  unsigned char  critical;
  char          *tag;
  unsigned char *value;
  size_t         value_len;
} ares_dns_caa_t;

/*! Raw, unparsed RR data */
typedef struct {
  unsigned short type;   /*!< Not ares_rec_type_t because it likely isn't one
                          *   of those values since it wasn't parsed */
  unsigned char *data;   /*!< Raw RR data */
  size_t         length; /*!< Length of raw RR data */
} ares_dns_raw_rr_t;

/*! DNS RR data structure */
struct ares_dns_rr {
  ares_dns_record_t  *parent;
  char               *name;
  ares_dns_rec_type_t type;
  ares_dns_class_t    rclass;
  unsigned int        ttl;

  union {
    ares_dns_a_t          a;
    ares_dns_ns_t         ns;
    ares_dns_cname_t      cname;
    ares_dns_soa_t        soa;
    ares_dns_ptr_t        ptr;
    ares_dns_hinfo_t      hinfo;
    ares_dns_mx_t         mx;
    ares_dns_txt_t        txt;
    ares_dns_sig_t        sig;
    ares_dns_rrsig_t      rrsig;
    ares_dns_ds_t         ds;
    ares_dns_sshfp_t      sshfp;
    ares_dns_nsec_t       nsec;
    ares_dns_dnskey_t     dnskey;
    ares_dns_nsec3_t      nsec3;
    ares_dns_nsec3param_t nsec3param;
    ares_dns_aaaa_t       aaaa;
    ares_dns_srv_t        srv;
    ares_dns_naptr_t      naptr;
    ares_dns_opt_t        opt;
    ares_dns_tlsa_t       tlsa;
    ares_dns_svcb_t       svcb;
    ares_dns_svcb_t   https; /*!< https is a type of svcb, so this is right */
    ares_dns_uri_t    uri;
    ares_dns_caa_t    caa;
    ares_dns_raw_rr_t raw_rr;
  } r;
};

/*! DNS data structure */
struct ares_dns_record {
  unsigned short    id;            /*!< DNS query id */
  unsigned short    flags;         /*!< One or more ares_dns_flags_t */
  ares_dns_opcode_t opcode;        /*!< DNS Opcode */
  ares_dns_rcode_t  rcode;         /*!< DNS RCODE */
  unsigned short    raw_rcode;     /*!< Raw rcode, used to ultimately form real
                                    *   rcode after reading OPT record if it
                                    *   exists */

  ares_array_t     *qd;            /*!< Type is ares_dns_qd_t */
  ares_array_t     *an;            /*!< Type is ares_dns_rr_t */
  ares_array_t     *ns;            /*!< Type is ares_dns_rr_t */
  ares_array_t     *ar;            /*!< Type is ares_dns_rr_t */
};

#endif
