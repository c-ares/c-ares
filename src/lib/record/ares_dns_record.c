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
#include <limits.h>
#ifdef HAVE_STDINT_H
#  include <stdint.h>
#endif

static void ares_dns_rr_free(ares_dns_rr_t *rr);

static void ares_dns_qd_free_cb(void *arg)
{
  ares_dns_qd_t *qd = arg;
  if (qd == NULL) {
    return;
  }
  ares_free(qd->name);
}

static void ares_dns_rr_free_cb(void *arg)
{
  ares_dns_rr_t *rr = arg;
  if (rr == NULL) {
    return;
  }
  ares_dns_rr_free(rr);
}

ares_status_t ares_dns_record_create(ares_dns_record_t **dnsrec,
                                     unsigned short id, unsigned short flags,
                                     ares_dns_opcode_t opcode,
                                     ares_dns_rcode_t  rcode)
{
  if (dnsrec == NULL) {
    return ARES_EFORMERR;
  }

  *dnsrec = NULL;

  if (!ares_dns_opcode_isvalid(opcode) || !ares_dns_rcode_isvalid(rcode) ||
      !ares_dns_flags_arevalid(flags)) {
    return ARES_EFORMERR;
  }

  *dnsrec = ares_malloc_zero(sizeof(**dnsrec));
  if (*dnsrec == NULL) {
    return ARES_ENOMEM;
  }

  (*dnsrec)->id     = id;
  (*dnsrec)->flags  = flags;
  (*dnsrec)->opcode = opcode;
  (*dnsrec)->rcode  = rcode;
  (*dnsrec)->qd = ares_array_create(sizeof(ares_dns_qd_t), ares_dns_qd_free_cb);
  (*dnsrec)->an = ares_array_create(sizeof(ares_dns_rr_t), ares_dns_rr_free_cb);
  (*dnsrec)->ns = ares_array_create(sizeof(ares_dns_rr_t), ares_dns_rr_free_cb);
  (*dnsrec)->ar = ares_array_create(sizeof(ares_dns_rr_t), ares_dns_rr_free_cb);

  if ((*dnsrec)->qd == NULL || (*dnsrec)->an == NULL || (*dnsrec)->ns == NULL ||
      (*dnsrec)->ar == NULL) {
    ares_dns_record_destroy(*dnsrec);
    *dnsrec = NULL;
    return ARES_ENOMEM;
  }

  return ARES_SUCCESS;
}

unsigned short ares_dns_record_get_id(const ares_dns_record_t *dnsrec)
{
  if (dnsrec == NULL) {
    return 0;
  }
  return dnsrec->id;
}

ares_bool_t ares_dns_record_set_id(ares_dns_record_t *dnsrec, unsigned short id)
{
  if (dnsrec == NULL) {
    return ARES_FALSE;
  }
  dnsrec->id = id;
  return ARES_TRUE;
}

unsigned short ares_dns_record_get_flags(const ares_dns_record_t *dnsrec)
{
  if (dnsrec == NULL) {
    return 0;
  }
  return dnsrec->flags;
}

void ares_dns_record_set_flags(ares_dns_record_t *dnsrec, unsigned short flags)
{
  if (dnsrec == NULL) {
    return;
  }
  dnsrec->flags = flags;
}

ares_dns_opcode_t ares_dns_record_get_opcode(const ares_dns_record_t *dnsrec)
{
  if (dnsrec == NULL) {
    return 0;
  }
  return dnsrec->opcode;
}

ares_dns_rcode_t ares_dns_record_get_rcode(const ares_dns_record_t *dnsrec)
{
  if (dnsrec == NULL) {
    return 0;
  }
  return dnsrec->rcode;
}

static void ares_dns_rr_free(ares_dns_rr_t *rr)
{
  ares_free(rr->name);

  switch (rr->type) {
    case ARES_REC_TYPE_A:
    case ARES_REC_TYPE_AAAA:
    case ARES_REC_TYPE_ANY:
      /* Nothing to free */
      break;

    case ARES_REC_TYPE_NS:
      ares_free(rr->r.ns.nsdname);
      break;

    case ARES_REC_TYPE_CNAME:
      ares_free(rr->r.cname.cname);
      break;

    case ARES_REC_TYPE_SOA:
      ares_free(rr->r.soa.mname);
      ares_free(rr->r.soa.rname);
      break;

    case ARES_REC_TYPE_PTR:
      ares_free(rr->r.ptr.dname);
      break;

    case ARES_REC_TYPE_HINFO:
      ares_free(rr->r.hinfo.cpu);
      ares_free(rr->r.hinfo.os);
      break;

    case ARES_REC_TYPE_MX:
      ares_free(rr->r.mx.exchange);
      break;

    case ARES_REC_TYPE_TXT:
      ares_dns_multistring_destroy(rr->r.txt.strs);
      break;

    case ARES_REC_TYPE_SIG:
      ares_free(rr->r.sig.signers_name);
      ares_free(rr->r.sig.signature);
      break;

    case ARES_REC_TYPE_SRV:
      ares_free(rr->r.srv.target);
      break;

    case ARES_REC_TYPE_NAPTR:
      ares_free(rr->r.naptr.flags);
      ares_free(rr->r.naptr.services);
      ares_free(rr->r.naptr.regexp);
      ares_free(rr->r.naptr.replacement);
      break;

    case ARES_REC_TYPE_OPT:
      ares_array_destroy(rr->r.opt.options);
      break;

    case ARES_REC_TYPE_DS:
      ares_free(rr->r.ds.digest);
      break;

    case ARES_REC_TYPE_SSHFP:
      ares_free(rr->r.sshfp.fingerprint);
      break;

    case ARES_REC_TYPE_RRSIG:
      ares_free(rr->r.rrsig.signers_name);
      ares_free(rr->r.rrsig.signature);
      break;

    case ARES_REC_TYPE_NSEC:
      ares_free(rr->r.nsec.next_domain_name);
      ares_free(rr->r.nsec.type_bit_maps);
      break;

    case ARES_REC_TYPE_DNSKEY:
      ares_free(rr->r.dnskey.public_key);
      break;

    case ARES_REC_TYPE_NSEC3:
      ares_free(rr->r.nsec3.salt);
      ares_free(rr->r.nsec3.next_hashed_owner_name);
      ares_free(rr->r.nsec3.type_bit_maps);
      break;

    case ARES_REC_TYPE_NSEC3PARAM:
      ares_free(rr->r.nsec3param.salt);
      break;

    case ARES_REC_TYPE_TLSA:
      ares_free(rr->r.tlsa.data);
      break;

    case ARES_REC_TYPE_SVCB:
      ares_free(rr->r.svcb.target);
      ares_array_destroy(rr->r.svcb.params);
      break;

    case ARES_REC_TYPE_HTTPS:
      ares_free(rr->r.https.target);
      ares_array_destroy(rr->r.https.params);
      break;

    case ARES_REC_TYPE_URI:
      ares_free(rr->r.uri.target);
      break;

    case ARES_REC_TYPE_CAA:
      ares_free(rr->r.caa.tag);
      ares_free(rr->r.caa.value);
      break;

    case ARES_REC_TYPE_RAW_RR:
      ares_free(rr->r.raw_rr.data);
      break;
  }
}

void ares_dns_record_destroy(ares_dns_record_t *dnsrec)
{
  if (dnsrec == NULL) {
    return;
  }

  /* Free questions */
  ares_array_destroy(dnsrec->qd);

  /* Free answers */
  ares_array_destroy(dnsrec->an);

  /* Free authority */
  ares_array_destroy(dnsrec->ns);

  /* Free additional */
  ares_array_destroy(dnsrec->ar);

  ares_free(dnsrec);
}

size_t ares_dns_record_query_cnt(const ares_dns_record_t *dnsrec)
{
  if (dnsrec == NULL) {
    return 0;
  }
  return ares_array_len(dnsrec->qd);
}

ares_status_t ares_dns_record_query_add(ares_dns_record_t  *dnsrec,
                                        const char         *name,
                                        ares_dns_rec_type_t qtype,
                                        ares_dns_class_t    qclass)
{
  size_t         idx;
  ares_dns_qd_t *qd;
  ares_status_t  status;

  if (dnsrec == NULL || name == NULL ||
      !ares_dns_rec_type_isvalid(qtype, ARES_TRUE) ||
      !ares_dns_class_isvalid(qclass, qtype, ARES_TRUE)) {
    return ARES_EFORMERR;
  }

  idx    = ares_array_len(dnsrec->qd);
  status = ares_array_insert_last((void **)&qd, dnsrec->qd);
  if (status != ARES_SUCCESS) {
    return status;
  }

  qd->name = ares_strdup(name);
  if (qd->name == NULL) {
    ares_array_remove_at(dnsrec->qd, idx);
    return ARES_ENOMEM;
  }
  qd->qtype  = qtype;
  qd->qclass = qclass;
  return ARES_SUCCESS;
}

ares_status_t ares_dns_record_query_set_name(ares_dns_record_t *dnsrec,
                                             size_t idx, const char *name)
{
  char          *orig_name = NULL;
  ares_dns_qd_t *qd;

  if (dnsrec == NULL || idx >= ares_array_len(dnsrec->qd) || name == NULL) {
    return ARES_EFORMERR;
  }

  qd = ares_array_at(dnsrec->qd, idx);

  orig_name = qd->name;
  qd->name  = ares_strdup(name);
  if (qd->name == NULL) {
    qd->name = orig_name; /* LCOV_EXCL_LINE: OutOfMemory */
    return ARES_ENOMEM;   /* LCOV_EXCL_LINE: OutOfMemory */
  }

  ares_free(orig_name);
  return ARES_SUCCESS;
}

ares_status_t ares_dns_record_query_set_type(ares_dns_record_t  *dnsrec,
                                             size_t              idx,
                                             ares_dns_rec_type_t qtype)
{
  ares_dns_qd_t *qd;

  if (dnsrec == NULL || idx >= ares_array_len(dnsrec->qd) ||
      !ares_dns_rec_type_isvalid(qtype, ARES_TRUE)) {
    return ARES_EFORMERR;
  }

  qd        = ares_array_at(dnsrec->qd, idx);
  qd->qtype = qtype;

  return ARES_SUCCESS;
}

ares_status_t ares_dns_record_query_get(const ares_dns_record_t *dnsrec,
                                        size_t idx, const char **name,
                                        ares_dns_rec_type_t *qtype,
                                        ares_dns_class_t    *qclass)
{
  const ares_dns_qd_t *qd;

  if (name != NULL) {
    *name = NULL;
  }
  if (qtype != NULL) {
    *qtype = 0;
  }
  if (qclass != NULL) {
    *qclass = 0;
  }

  if (dnsrec == NULL || idx >= ares_array_len(dnsrec->qd)) {
    return ARES_EFORMERR;
  }

  qd = ares_array_at(dnsrec->qd, idx);
  if (name != NULL) {
    *name = qd->name;
  }

  if (qtype != NULL) {
    *qtype = qd->qtype;
  }

  if (qclass != NULL) {
    *qclass = qd->qclass;
  }

  return ARES_SUCCESS;
}

size_t ares_dns_record_rr_cnt(const ares_dns_record_t *dnsrec,
                              ares_dns_section_t       sect)
{
  if (dnsrec == NULL || !ares_dns_section_isvalid(sect)) {
    return 0;
  }

  switch (sect) {
    case ARES_SECTION_ANSWER:
      return ares_array_len(dnsrec->an);
    case ARES_SECTION_AUTHORITY:
      return ares_array_len(dnsrec->ns);
    case ARES_SECTION_ADDITIONAL:
      return ares_array_len(dnsrec->ar);
  }

  return 0; /* LCOV_EXCL_LINE: DefensiveCoding */
}

ares_status_t ares_dns_record_rr_prealloc(ares_dns_record_t *dnsrec,
                                          ares_dns_section_t sect, size_t cnt)
{
  ares_array_t *arr = NULL;

  if (dnsrec == NULL || !ares_dns_section_isvalid(sect)) {
    return ARES_EFORMERR;
  }

  switch (sect) {
    case ARES_SECTION_ANSWER:
      arr = dnsrec->an;
      break;
    case ARES_SECTION_AUTHORITY:
      arr = dnsrec->ns;
      break;
    case ARES_SECTION_ADDITIONAL:
      arr = dnsrec->ar;
      break;
  }

  if (cnt < ares_array_len(arr)) {
    return ARES_EFORMERR;
  }

  return ares_array_set_size(arr, cnt);
}

ares_status_t ares_dns_record_rr_add(ares_dns_rr_t    **rr_out,
                                     ares_dns_record_t *dnsrec,
                                     ares_dns_section_t sect, const char *name,
                                     ares_dns_rec_type_t type,
                                     ares_dns_class_t rclass, unsigned int ttl)
{
  ares_dns_rr_t *rr  = NULL;
  ares_array_t  *arr = NULL;
  ares_status_t  status;
  size_t         idx;

  if (rr_out == NULL) {
    return ARES_EFORMERR;
  }

  *rr_out = NULL;

  if (dnsrec == NULL || name == NULL || !ares_dns_section_isvalid(sect) ||
      !ares_dns_rec_type_isvalid(type, ARES_FALSE) ||
      !ares_dns_class_isvalid(rclass, type, ARES_FALSE)) {
    return ARES_EFORMERR;
  }

  switch (sect) {
    case ARES_SECTION_ANSWER:
      arr = dnsrec->an;
      break;
    case ARES_SECTION_AUTHORITY:
      arr = dnsrec->ns;
      break;
    case ARES_SECTION_ADDITIONAL:
      arr = dnsrec->ar;
      break;
  }

  idx    = ares_array_len(arr);
  status = ares_array_insert_last((void **)&rr, arr);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  rr->name = ares_strdup(name);
  if (rr->name == NULL) {
    ares_array_remove_at(arr, idx);
    return ARES_ENOMEM;
  }

  rr->parent = dnsrec;
  rr->type   = type;
  rr->rclass = rclass;
  rr->ttl    = ttl;

  *rr_out = rr;

  return ARES_SUCCESS;
}

ares_status_t ares_dns_record_rr_del(ares_dns_record_t *dnsrec,
                                     ares_dns_section_t sect, size_t idx)
{
  ares_array_t *arr = NULL;

  if (dnsrec == NULL || !ares_dns_section_isvalid(sect)) {
    return ARES_EFORMERR;
  }

  switch (sect) {
    case ARES_SECTION_ANSWER:
      arr = dnsrec->an;
      break;
    case ARES_SECTION_AUTHORITY:
      arr = dnsrec->ns;
      break;
    case ARES_SECTION_ADDITIONAL:
      arr = dnsrec->ar;
      break;
  }

  return ares_array_remove_at(arr, idx);
}

ares_dns_rr_t *ares_dns_record_rr_get(ares_dns_record_t *dnsrec,
                                      ares_dns_section_t sect, size_t idx)
{
  ares_array_t *arr = NULL;

  if (dnsrec == NULL || !ares_dns_section_isvalid(sect)) {
    return NULL;
  }

  switch (sect) {
    case ARES_SECTION_ANSWER:
      arr = dnsrec->an;
      break;
    case ARES_SECTION_AUTHORITY:
      arr = dnsrec->ns;
      break;
    case ARES_SECTION_ADDITIONAL:
      arr = dnsrec->ar;
      break;
  }

  return ares_array_at(arr, idx);
}

const ares_dns_rr_t *
  ares_dns_record_rr_get_const(const ares_dns_record_t *dnsrec,
                               ares_dns_section_t sect, size_t idx)
{
  return ares_dns_record_rr_get((void *)((size_t)dnsrec), sect, idx);
}

const char *ares_dns_rr_get_name(const ares_dns_rr_t *rr)
{
  if (rr == NULL) {
    return NULL;
  }
  return rr->name;
}

ares_dns_rec_type_t ares_dns_rr_get_type(const ares_dns_rr_t *rr)
{
  if (rr == NULL) {
    return 0;
  }
  return rr->type;
}

ares_dns_class_t ares_dns_rr_get_class(const ares_dns_rr_t *rr)
{
  if (rr == NULL) {
    return 0;
  }
  return rr->rclass;
}

unsigned int ares_dns_rr_get_ttl(const ares_dns_rr_t *rr)
{
  if (rr == NULL) {
    return 0;
  }
  return rr->ttl;
}

ares_status_t ares_dns_rr_set_ttl(ares_dns_rr_t *dns_rr, unsigned int ttl)
{
  if (dns_rr == NULL) {
    return ARES_EFORMERR;
  }
  dns_rr->ttl = ttl;
  return ARES_SUCCESS;
}

static void *ares_dns_rr_data_ptr(ares_dns_rr_t *dns_rr, ares_dns_rr_key_t key,
                                  size_t **lenptr)
{
  if (dns_rr == NULL || dns_rr->type != ares_dns_rr_key_to_rec_type(key)) {
    return NULL; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  switch (key) {
    case ARES_RR_A_ADDR:
      return &dns_rr->r.a.addr;

    case ARES_RR_NS_NSDNAME:
      return &dns_rr->r.ns.nsdname;

    case ARES_RR_CNAME_CNAME:
      return &dns_rr->r.cname.cname;

    case ARES_RR_SOA_MNAME:
      return &dns_rr->r.soa.mname;

    case ARES_RR_SOA_RNAME:
      return &dns_rr->r.soa.rname;

    case ARES_RR_SOA_SERIAL:
      return &dns_rr->r.soa.serial;

    case ARES_RR_SOA_REFRESH:
      return &dns_rr->r.soa.refresh;

    case ARES_RR_SOA_RETRY:
      return &dns_rr->r.soa.retry;

    case ARES_RR_SOA_EXPIRE:
      return &dns_rr->r.soa.expire;

    case ARES_RR_SOA_MINIMUM:
      return &dns_rr->r.soa.minimum;

    case ARES_RR_PTR_DNAME:
      return &dns_rr->r.ptr.dname;

    case ARES_RR_AAAA_ADDR:
      return &dns_rr->r.aaaa.addr;

    case ARES_RR_HINFO_CPU:
      return &dns_rr->r.hinfo.cpu;

    case ARES_RR_HINFO_OS:
      return &dns_rr->r.hinfo.os;

    case ARES_RR_MX_PREFERENCE:
      return &dns_rr->r.mx.preference;

    case ARES_RR_MX_EXCHANGE:
      return &dns_rr->r.mx.exchange;

    case ARES_RR_SIG_TYPE_COVERED:
      return &dns_rr->r.sig.type_covered;

    case ARES_RR_SIG_ALGORITHM:
      return &dns_rr->r.sig.algorithm;

    case ARES_RR_SIG_LABELS:
      return &dns_rr->r.sig.labels;

    case ARES_RR_SIG_ORIGINAL_TTL:
      return &dns_rr->r.sig.original_ttl;

    case ARES_RR_SIG_EXPIRATION:
      return &dns_rr->r.sig.expiration;

    case ARES_RR_SIG_INCEPTION:
      return &dns_rr->r.sig.inception;

    case ARES_RR_SIG_KEY_TAG:
      return &dns_rr->r.sig.key_tag;

    case ARES_RR_SIG_SIGNERS_NAME:
      return &dns_rr->r.sig.signers_name;

    case ARES_RR_SIG_SIGNATURE:
      if (lenptr == NULL) {
        return NULL;
      }
      *lenptr = &dns_rr->r.sig.signature_len;
      return &dns_rr->r.sig.signature;

    case ARES_RR_TXT_DATA:
      return &dns_rr->r.txt.strs;

    case ARES_RR_SRV_PRIORITY:
      return &dns_rr->r.srv.priority;

    case ARES_RR_SRV_WEIGHT:
      return &dns_rr->r.srv.weight;

    case ARES_RR_SRV_PORT:
      return &dns_rr->r.srv.port;

    case ARES_RR_SRV_TARGET:
      return &dns_rr->r.srv.target;

    case ARES_RR_NAPTR_ORDER:
      return &dns_rr->r.naptr.order;

    case ARES_RR_NAPTR_PREFERENCE:
      return &dns_rr->r.naptr.preference;

    case ARES_RR_NAPTR_FLAGS:
      return &dns_rr->r.naptr.flags;

    case ARES_RR_NAPTR_SERVICES:
      return &dns_rr->r.naptr.services;

    case ARES_RR_NAPTR_REGEXP:
      return &dns_rr->r.naptr.regexp;

    case ARES_RR_NAPTR_REPLACEMENT:
      return &dns_rr->r.naptr.replacement;

    case ARES_RR_OPT_UDP_SIZE:
      return &dns_rr->r.opt.udp_size;

    case ARES_RR_OPT_VERSION:
      return &dns_rr->r.opt.version;

    case ARES_RR_OPT_FLAGS:
      return &dns_rr->r.opt.flags;

    case ARES_RR_OPT_OPTIONS:
      return &dns_rr->r.opt.options;

    case ARES_RR_DS_KEY_TAG:
      return &dns_rr->r.ds.key_tag;

    case ARES_RR_DS_ALGORITHM:
      return &dns_rr->r.ds.algorithm;

    case ARES_RR_DS_DIGEST_TYPE:
      return &dns_rr->r.ds.digest_type;

    case ARES_RR_DS_DIGEST:
      if (lenptr == NULL) {
        return NULL;
      }
      *lenptr = &dns_rr->r.ds.digest_len;
      return &dns_rr->r.ds.digest;

    case ARES_RR_SSHFP_ALGORITHM:
      return &dns_rr->r.sshfp.algorithm;

    case ARES_RR_SSHFP_FP_TYPE:
      return &dns_rr->r.sshfp.fp_type;

    case ARES_RR_SSHFP_FINGERPRINT:
      if (lenptr == NULL) {
        return NULL;
      }
      *lenptr = &dns_rr->r.sshfp.fingerprint_len;
      return &dns_rr->r.sshfp.fingerprint;

    case ARES_RR_RRSIG_TYPE_COVERED:
      return &dns_rr->r.rrsig.type_covered;

    case ARES_RR_RRSIG_ALGORITHM:
      return &dns_rr->r.rrsig.algorithm;

    case ARES_RR_RRSIG_LABELS:
      return &dns_rr->r.rrsig.labels;

    case ARES_RR_RRSIG_ORIGINAL_TTL:
      return &dns_rr->r.rrsig.original_ttl;

    case ARES_RR_RRSIG_EXPIRATION:
      return &dns_rr->r.rrsig.expiration;

    case ARES_RR_RRSIG_INCEPTION:
      return &dns_rr->r.rrsig.inception;

    case ARES_RR_RRSIG_KEY_TAG:
      return &dns_rr->r.rrsig.key_tag;

    case ARES_RR_RRSIG_SIGNERS_NAME:
      return &dns_rr->r.rrsig.signers_name;

    case ARES_RR_RRSIG_SIGNATURE:
      if (lenptr == NULL) {
        return NULL;
      }
      *lenptr = &dns_rr->r.rrsig.signature_len;
      return &dns_rr->r.rrsig.signature;

    case ARES_RR_NSEC_NEXT_DOMAIN:
      return &dns_rr->r.nsec.next_domain_name;

    case ARES_RR_NSEC_TYPE_BIT_MAPS:
      if (lenptr == NULL) {
        return NULL;
      }
      *lenptr = &dns_rr->r.nsec.type_bit_maps_len;
      return &dns_rr->r.nsec.type_bit_maps;

    case ARES_RR_DNSKEY_FLAGS:
      return &dns_rr->r.dnskey.flags;

    case ARES_RR_DNSKEY_PROTOCOL:
      return &dns_rr->r.dnskey.protocol;

    case ARES_RR_DNSKEY_ALGORITHM:
      return &dns_rr->r.dnskey.algorithm;

    case ARES_RR_DNSKEY_PUBLIC_KEY:
      if (lenptr == NULL) {
        return NULL;
      }
      *lenptr = &dns_rr->r.dnskey.public_key_len;
      return &dns_rr->r.dnskey.public_key;

    case ARES_RR_NSEC3_HASH_ALGORITHM:
      return &dns_rr->r.nsec3.hash_algorithm;

    case ARES_RR_NSEC3_FLAGS:
      return &dns_rr->r.nsec3.flags;

    case ARES_RR_NSEC3_ITERATIONS:
      return &dns_rr->r.nsec3.iterations;

    case ARES_RR_NSEC3_SALT:
      if (lenptr == NULL) {
        return NULL;
      }
      *lenptr = &dns_rr->r.nsec3.salt_len;
      return &dns_rr->r.nsec3.salt;

    case ARES_RR_NSEC3_NEXT_HASHED_OWNER:
      if (lenptr == NULL) {
        return NULL;
      }
      *lenptr = &dns_rr->r.nsec3.next_hashed_owner_name_len;
      return &dns_rr->r.nsec3.next_hashed_owner_name;

    case ARES_RR_NSEC3_TYPE_BIT_MAPS:
      if (lenptr == NULL) {
        return NULL;
      }
      *lenptr = &dns_rr->r.nsec3.type_bit_maps_len;
      return &dns_rr->r.nsec3.type_bit_maps;

    case ARES_RR_NSEC3PARAM_HASH_ALGORITHM:
      return &dns_rr->r.nsec3param.hash_algorithm;

    case ARES_RR_NSEC3PARAM_FLAGS:
      return &dns_rr->r.nsec3param.flags;

    case ARES_RR_NSEC3PARAM_ITERATIONS:
      return &dns_rr->r.nsec3param.iterations;

    case ARES_RR_NSEC3PARAM_SALT:
      if (lenptr == NULL) {
        return NULL;
      }
      *lenptr = &dns_rr->r.nsec3param.salt_len;
      return &dns_rr->r.nsec3param.salt;

    case ARES_RR_TLSA_CERT_USAGE:
      return &dns_rr->r.tlsa.cert_usage;

    case ARES_RR_TLSA_SELECTOR:
      return &dns_rr->r.tlsa.selector;

    case ARES_RR_TLSA_MATCH:
      return &dns_rr->r.tlsa.match;

    case ARES_RR_TLSA_DATA:
      if (lenptr == NULL) {
        return NULL;
      }
      *lenptr = &dns_rr->r.tlsa.data_len;
      return &dns_rr->r.tlsa.data;

    case ARES_RR_SVCB_PRIORITY:
      return &dns_rr->r.svcb.priority;

    case ARES_RR_SVCB_TARGET:
      return &dns_rr->r.svcb.target;

    case ARES_RR_SVCB_PARAMS:
      return &dns_rr->r.svcb.params;

    case ARES_RR_HTTPS_PRIORITY:
      return &dns_rr->r.https.priority;

    case ARES_RR_HTTPS_TARGET:
      return &dns_rr->r.https.target;

    case ARES_RR_HTTPS_PARAMS:
      return &dns_rr->r.https.params;

    case ARES_RR_URI_PRIORITY:
      return &dns_rr->r.uri.priority;

    case ARES_RR_URI_WEIGHT:
      return &dns_rr->r.uri.weight;

    case ARES_RR_URI_TARGET:
      return &dns_rr->r.uri.target;

    case ARES_RR_CAA_CRITICAL:
      return &dns_rr->r.caa.critical;

    case ARES_RR_CAA_TAG:
      return &dns_rr->r.caa.tag;

    case ARES_RR_CAA_VALUE:
      if (lenptr == NULL) {
        return NULL;
      }
      *lenptr = &dns_rr->r.caa.value_len;
      return &dns_rr->r.caa.value;

    case ARES_RR_RAW_RR_TYPE:
      return &dns_rr->r.raw_rr.type;

    case ARES_RR_RAW_RR_DATA:
      if (lenptr == NULL) {
        return NULL;
      }
      *lenptr = &dns_rr->r.raw_rr.length;
      return &dns_rr->r.raw_rr.data;
  }

  return NULL;
}

static const void *ares_dns_rr_data_ptr_const(const ares_dns_rr_t *dns_rr,
                                              ares_dns_rr_key_t    key,
                                              const size_t       **lenptr)
{
  /* We're going to cast off the const */
  return ares_dns_rr_data_ptr((void *)((size_t)dns_rr), key,
                              (void *)((size_t)lenptr));
}

const struct in_addr *ares_dns_rr_get_addr(const ares_dns_rr_t *dns_rr,
                                           ares_dns_rr_key_t    key)
{
  const struct in_addr *addr;

  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_INADDR) {
    return NULL;
  }

  addr = ares_dns_rr_data_ptr_const(dns_rr, key, NULL);
  if (addr == NULL) {
    return NULL;
  }

  return addr;
}

const struct ares_in6_addr *ares_dns_rr_get_addr6(const ares_dns_rr_t *dns_rr,
                                                  ares_dns_rr_key_t    key)
{
  const struct ares_in6_addr *addr;

  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_INADDR6) {
    return NULL;
  }

  addr = ares_dns_rr_data_ptr_const(dns_rr, key, NULL);
  if (addr == NULL) {
    return NULL;
  }

  return addr;
}

unsigned char ares_dns_rr_get_u8(const ares_dns_rr_t *dns_rr,
                                 ares_dns_rr_key_t    key)
{
  const unsigned char *u8;

  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_U8) {
    return 0;
  }

  u8 = ares_dns_rr_data_ptr_const(dns_rr, key, NULL);
  if (u8 == NULL) {
    return 0;
  }

  return *u8;
}

unsigned short ares_dns_rr_get_u16(const ares_dns_rr_t *dns_rr,
                                   ares_dns_rr_key_t    key)
{
  const unsigned short *u16;

  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_U16) {
    return 0;
  }

  u16 = ares_dns_rr_data_ptr_const(dns_rr, key, NULL);
  if (u16 == NULL) {
    return 0;
  }

  return *u16;
}

unsigned int ares_dns_rr_get_u32(const ares_dns_rr_t *dns_rr,
                                 ares_dns_rr_key_t    key)
{
  const unsigned int *u32;

  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_U32) {
    return 0;
  }

  u32 = ares_dns_rr_data_ptr_const(dns_rr, key, NULL);
  if (u32 == NULL) {
    return 0;
  }

  return *u32;
}

const unsigned char *ares_dns_rr_get_bin(const ares_dns_rr_t *dns_rr,
                                         ares_dns_rr_key_t key, size_t *len)
{
  unsigned char * const *bin     = NULL;
  size_t const          *bin_len = NULL;

  if (len != NULL) {
    *len = 0;
  }

  if ((ares_dns_rr_key_datatype(key) != ARES_DATATYPE_BIN &&
       ares_dns_rr_key_datatype(key) != ARES_DATATYPE_BINP &&
       ares_dns_rr_key_datatype(key) != ARES_DATATYPE_ABINP) ||
      len == NULL) {
    return NULL;
  }

  /* Array of strings, return concatenated version */
  if (ares_dns_rr_key_datatype(key) == ARES_DATATYPE_ABINP) {
    ares_dns_multistring_t * const *strs =
      ares_dns_rr_data_ptr_const(dns_rr, key, NULL);

    if (strs == NULL) {
      return NULL;
    }

    return ares_dns_multistring_combined(*strs, len);
  }

  /* Not a multi-string, just straight binary data */
  bin = ares_dns_rr_data_ptr_const(dns_rr, key, &bin_len);
  if (bin == NULL) {
    return NULL;
  }

  /* Shouldn't be possible */
  if (bin_len == NULL) {
    return NULL;
  }
  *len = *bin_len;

  return *bin;
}

size_t ares_dns_rr_get_abin_cnt(const ares_dns_rr_t *dns_rr,
                                ares_dns_rr_key_t    key)
{
  ares_dns_multistring_t * const *strs;

  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_ABINP) {
    return 0;
  }

  strs = ares_dns_rr_data_ptr_const(dns_rr, key, NULL);
  if (strs == NULL) {
    return 0;
  }

  return ares_dns_multistring_cnt(*strs);
}

const unsigned char *ares_dns_rr_get_abin(const ares_dns_rr_t *dns_rr,
                                          ares_dns_rr_key_t key, size_t idx,
                                          size_t *len)
{
  ares_dns_multistring_t * const *strs;

  if (len != NULL) {
    *len = 0;
  }

  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_ABINP) {
    return NULL;
  }

  strs = ares_dns_rr_data_ptr_const(dns_rr, key, NULL);
  if (strs == NULL) {
    return NULL;
  }

  return ares_dns_multistring_get(*strs, idx, len);
}

ares_status_t ares_dns_rr_del_abin(ares_dns_rr_t *dns_rr, ares_dns_rr_key_t key,
                                   size_t idx)
{
  ares_dns_multistring_t **strs;

  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_ABINP) {
    return ARES_EFORMERR;
  }

  strs = ares_dns_rr_data_ptr(dns_rr, key, NULL);
  if (strs == NULL) {
    return ARES_EFORMERR;
  }

  return ares_dns_multistring_del(*strs, idx);
}

ares_status_t ares_dns_rr_add_abin(ares_dns_rr_t *dns_rr, ares_dns_rr_key_t key,
                                   const unsigned char *val, size_t len)
{
  ares_status_t            status;
  unsigned char           *temp;
  ares_dns_multistring_t **strs;

  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_ABINP) {
    return ARES_EFORMERR;
  }

  if (val == NULL && len != 0) {
    return ARES_EFORMERR;
  }

  if (len == SIZE_MAX) {
    return ARES_ENOMEM;
  }

  strs = ares_dns_rr_data_ptr(dns_rr, key, NULL);
  if (strs == NULL) {
    return ARES_EFORMERR;
  }

  if (*strs == NULL) {
    *strs = ares_dns_multistring_create();
    if (*strs == NULL) {
      return ARES_ENOMEM;
    }
  }

  /* Allocate one extra zeroed byte so the value is always NUL-terminated
   * without an indexed terminator write, and an empty value never depends
   * on a zero-size allocation returning non-NULL */
  temp = ares_malloc_zero(len + 1);
  if (temp == NULL) {
    return ARES_ENOMEM;
  }

  if (len != 0) {
    memcpy(temp, val, len);
  }

  status = ares_dns_multistring_add_own(*strs, temp, len);
  if (status != ARES_SUCCESS) {
    ares_free(temp);
  }

  return status;
}

const char *ares_dns_rr_get_str(const ares_dns_rr_t *dns_rr,
                                ares_dns_rr_key_t    key)
{
  char * const *str;

  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_STR &&
      ares_dns_rr_key_datatype(key) != ARES_DATATYPE_NAME) {
    return NULL;
  }

  str = ares_dns_rr_data_ptr_const(dns_rr, key, NULL);
  if (str == NULL) {
    return NULL;
  }

  return *str;
}

size_t ares_dns_rr_get_opt_cnt(const ares_dns_rr_t *dns_rr,
                               ares_dns_rr_key_t    key)
{
  ares_array_t * const *opts;

  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_OPT) {
    return 0;
  }

  opts = ares_dns_rr_data_ptr_const(dns_rr, key, NULL);
  if (opts == NULL || *opts == NULL) {
    return 0;
  }

  return ares_array_len(*opts);
}

unsigned short ares_dns_rr_get_opt(const ares_dns_rr_t *dns_rr,
                                   ares_dns_rr_key_t key, size_t idx,
                                   const unsigned char **val, size_t *val_len)
{
  ares_array_t * const    *opts;
  const ares_dns_optval_t *opt;

  if (val) {
    *val = NULL;
  }
  if (val_len) {
    *val_len = 0;
  }

  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_OPT) {
    return 65535;
  }

  opts = ares_dns_rr_data_ptr_const(dns_rr, key, NULL);
  if (opts == NULL || *opts == NULL) {
    return 65535;
  }

  opt = ares_array_at(*opts, idx);
  if (opt == NULL) {
    return 65535;
  }

  if (val) {
    *val = opt->val;
  }
  if (val_len) {
    *val_len = opt->val_len;
  }

  return opt->opt;
}

ares_bool_t ares_dns_rr_get_opt_byid(const ares_dns_rr_t *dns_rr,
                                     ares_dns_rr_key_t key, unsigned short opt,
                                     const unsigned char **val, size_t *val_len)
{
  ares_array_t * const    *opts;
  size_t                   i;
  size_t                   cnt;
  const ares_dns_optval_t *optptr = NULL;

  if (val) {
    *val = NULL;
  }
  if (val_len) {
    *val_len = 0;
  }

  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_OPT) {
    return ARES_FALSE;
  }

  opts = ares_dns_rr_data_ptr_const(dns_rr, key, NULL);
  if (opts == NULL || *opts == NULL) {
    return ARES_FALSE;
  }

  /* An EDNS option code may appear more than once (RFC 8914 section 3).  A
   * lookup by id returns the first occurrence: RFC 7873 section 5.3 says that
   * in a reply with multiple COOKIE options "all but the first (the one
   * closest to the DNS header) are ignored". */
  cnt = ares_array_len(*opts);
  for (i = 0; i < cnt; i++) {
    optptr = ares_array_at(*opts, i);
    if (optptr == NULL) {
      return ARES_FALSE;
    }
    if (optptr->opt == opt) {
      break;
    }
  }

  if (i >= cnt || optptr == NULL) {
    return ARES_FALSE;
  }

  if (val) {
    *val = optptr->val;
  }
  if (val_len) {
    *val_len = optptr->val_len;
  }
  return ARES_TRUE;
}

ares_status_t ares_dns_rr_set_addr(ares_dns_rr_t *dns_rr, ares_dns_rr_key_t key,
                                   const struct in_addr *addr)
{
  struct in_addr *a;

  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_INADDR || addr == NULL) {
    return ARES_EFORMERR;
  }

  a = ares_dns_rr_data_ptr(dns_rr, key, NULL);
  if (a == NULL) {
    return ARES_EFORMERR;
  }

  memcpy(a, addr, sizeof(*a));
  return ARES_SUCCESS;
}

ares_status_t ares_dns_rr_set_addr6(ares_dns_rr_t              *dns_rr,
                                    ares_dns_rr_key_t           key,
                                    const struct ares_in6_addr *addr)
{
  struct ares_in6_addr *a;

  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_INADDR6 || addr == NULL) {
    return ARES_EFORMERR;
  }

  a = ares_dns_rr_data_ptr(dns_rr, key, NULL);
  if (a == NULL) {
    return ARES_EFORMERR;
  }

  memcpy(a, addr, sizeof(*a));
  return ARES_SUCCESS;
}

ares_status_t ares_dns_rr_set_u8(ares_dns_rr_t *dns_rr, ares_dns_rr_key_t key,
                                 unsigned char val)
{
  unsigned char *u8;

  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_U8) {
    return ARES_EFORMERR;
  }

  u8 = ares_dns_rr_data_ptr(dns_rr, key, NULL);
  if (u8 == NULL) {
    return ARES_EFORMERR;
  }

  *u8 = val;
  return ARES_SUCCESS;
}

ares_status_t ares_dns_rr_set_u16(ares_dns_rr_t *dns_rr, ares_dns_rr_key_t key,
                                  unsigned short val)
{
  unsigned short *u16;

  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_U16) {
    return ARES_EFORMERR;
  }

  u16 = ares_dns_rr_data_ptr(dns_rr, key, NULL);
  if (u16 == NULL) {
    return ARES_EFORMERR;
  }

  *u16 = val;
  return ARES_SUCCESS;
}

ares_status_t ares_dns_rr_set_u32(ares_dns_rr_t *dns_rr, ares_dns_rr_key_t key,
                                  unsigned int val)
{
  unsigned int *u32;

  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_U32) {
    return ARES_EFORMERR;
  }

  u32 = ares_dns_rr_data_ptr(dns_rr, key, NULL);
  if (u32 == NULL) {
    return ARES_EFORMERR;
  }

  *u32 = val;
  return ARES_SUCCESS;
}

ares_status_t ares_dns_rr_set_bin_own(ares_dns_rr_t    *dns_rr,
                                      ares_dns_rr_key_t key, unsigned char *val,
                                      size_t len)
{
  unsigned char **bin;
  size_t         *bin_len = NULL;

  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_BIN &&
      ares_dns_rr_key_datatype(key) != ARES_DATATYPE_BINP &&
      ares_dns_rr_key_datatype(key) != ARES_DATATYPE_ABINP) {
    return ARES_EFORMERR;
  }

  if (ares_dns_rr_key_datatype(key) == ARES_DATATYPE_ABINP) {
    ares_dns_multistring_t **strs = ares_dns_rr_data_ptr(dns_rr, key, NULL);

    if (strs == NULL) {
      return ARES_EFORMERR;
    }

    if (*strs == NULL) {
      *strs = ares_dns_multistring_create();
      if (*strs == NULL) {
        return ARES_ENOMEM;
      }
    }

    return ares_dns_multistring_replace_own(*strs, val, len);
  }

  bin = ares_dns_rr_data_ptr(dns_rr, key, &bin_len);
  if (bin == NULL || bin_len == NULL) {
    return ARES_EFORMERR;
  }

  if (*bin) {
    ares_free(*bin);
  }
  *bin     = val;
  *bin_len = len;

  return ARES_SUCCESS;
}

ares_status_t ares_dns_rr_set_bin(ares_dns_rr_t *dns_rr, ares_dns_rr_key_t key,
                                  const unsigned char *val, size_t len)
{
  ares_status_t       status;
  ares_dns_datatype_t datatype = ares_dns_rr_key_datatype(key);
  unsigned char      *temp;

  if (datatype != ARES_DATATYPE_BIN && datatype != ARES_DATATYPE_BINP &&
      datatype != ARES_DATATYPE_ABINP) {
    return ARES_EFORMERR;
  }

  if (val == NULL && len != 0) {
    return ARES_EFORMERR;
  }

  if (len == SIZE_MAX) {
    return ARES_ENOMEM;
  }

  /* Allocate one extra zeroed byte so BINP/ABINP values are always
   * NUL-terminated without an indexed terminator write, and an empty
   * value never depends on a zero-size allocation returning non-NULL */
  temp = ares_malloc_zero(len + 1);
  if (temp == NULL) {
    return ARES_ENOMEM;
  }

  if (len != 0) {
    memcpy(temp, val, len);
  }

  status = ares_dns_rr_set_bin_own(dns_rr, key, temp, len);
  if (status != ARES_SUCCESS) {
    ares_free(temp);
  }

  return status;
}

ares_status_t ares_dns_rr_set_str_own(ares_dns_rr_t    *dns_rr,
                                      ares_dns_rr_key_t key, char *val)
{
  char **str;

  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_STR &&
      ares_dns_rr_key_datatype(key) != ARES_DATATYPE_NAME) {
    return ARES_EFORMERR;
  }

  str = ares_dns_rr_data_ptr(dns_rr, key, NULL);
  if (str == NULL) {
    return ARES_EFORMERR;
  }

  if (*str) {
    ares_free(*str);
  }
  *str = val;

  return ARES_SUCCESS;
}

ares_status_t ares_dns_rr_set_str(ares_dns_rr_t *dns_rr, ares_dns_rr_key_t key,
                                  const char *val)
{
  ares_status_t status;
  char         *temp = NULL;

  if (val != NULL) {
    temp = ares_strdup(val);
    if (temp == NULL) {
      return ARES_ENOMEM;
    }
  }

  status = ares_dns_rr_set_str_own(dns_rr, key, temp);
  if (status != ARES_SUCCESS) {
    ares_free(temp);
  }

  return status;
}

static ares_status_t ares_dns_rr_key_restore_case(ares_dns_rr_t    *rr,
                                                  ares_dns_rr_key_t key,
                                                  ares_buf_t       *orig_wire)
{
  char         *name = NULL;
  ares_status_t status;

  status =
    ares_dns_name_restore_case(ares_dns_rr_get_str(rr, key), orig_wire, &name);
  if (status != ARES_SUCCESS || name == NULL) {
    return status;
  }

  status = ares_dns_rr_set_str_own(rr, key, name);
  if (status != ARES_SUCCESS) {
    ares_free(name); /* LCOV_EXCL_LINE: DefensiveCoding */
  }
  return status;
}

static ares_status_t ares_dns_rr_restore_case(ares_dns_rr_t *rr,
                                              ares_buf_t    *orig_wire)
{
  char             *name = NULL;
  ares_dns_rr_key_t key;
  ares_status_t     status;

  status = ares_dns_name_restore_case(rr->name, orig_wire, &name);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }
  if (name != NULL) {
    ares_free(rr->name);
    rr->name = name;
  }

  /* The names in the data can also have the case of this question, or of an
   * earlier one from the cache of the server.  A new type with a name needs to
   * be added here.  RRSIG and NSEC are left out on purpose: the case of their
   * names can matter for DNSSEC. */
  switch (rr->type) {
    case ARES_REC_TYPE_NS:
      key = ARES_RR_NS_NSDNAME;
      break;
    case ARES_REC_TYPE_CNAME:
      key = ARES_RR_CNAME_CNAME;
      break;
    case ARES_REC_TYPE_SOA:
      status = ares_dns_rr_key_restore_case(rr, ARES_RR_SOA_MNAME, orig_wire);
      if (status != ARES_SUCCESS) {
        return status; /* LCOV_EXCL_LINE: OutOfMemory */
      }
      key = ARES_RR_SOA_RNAME;
      break;
    case ARES_REC_TYPE_PTR:
      key = ARES_RR_PTR_DNAME;
      break;
    case ARES_REC_TYPE_MX:
      key = ARES_RR_MX_EXCHANGE;
      break;
    case ARES_REC_TYPE_SIG:
      key = ARES_RR_SIG_SIGNERS_NAME;
      break;
    case ARES_REC_TYPE_SRV:
      key = ARES_RR_SRV_TARGET;
      break;
    case ARES_REC_TYPE_NAPTR:
      key = ARES_RR_NAPTR_REPLACEMENT;
      break;
    case ARES_REC_TYPE_SVCB:
      key = ARES_RR_SVCB_TARGET;
      break;
    case ARES_REC_TYPE_HTTPS:
      key = ARES_RR_HTTPS_TARGET;
      break;
    default:
      return ARES_SUCCESS;
  }

  return ares_dns_rr_key_restore_case(rr, key, orig_wire);
}

ares_status_t ares_dns_record_restore_case(ares_dns_record_t *dnsrec,
                                           const char        *orig_name)
{
  ares_buf_t        *orig_wire = NULL;
  ares_dns_section_t sect;
  ares_status_t      status;
  size_t             i;

  if (orig_name == NULL) {
    return ARES_SUCCESS;
  }

  orig_wire = ares_buf_create();
  if (orig_wire == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ares_dns_name_to_wire(orig_wire, ARES_DNS_NAME_CHARS_ANY, orig_name);
  if (status == ARES_EBADNAME) {
    /* It can't have been sent */
    status = ARES_SUCCESS;
    goto done;
  }
  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  for (i = 0; i < ares_dns_record_query_cnt(dnsrec); i++) {
    const char *qname = NULL;
    char       *name  = NULL;

    status = ares_dns_record_query_get(dnsrec, i, &qname, NULL, NULL);
    if (status == ARES_SUCCESS) {
      status = ares_dns_name_restore_case(qname, orig_wire, &name);
    }
    if (status == ARES_SUCCESS && name != NULL) {
      status = ares_dns_record_query_set_name(dnsrec, i, name);
    }
    ares_free(name);
    if (status != ARES_SUCCESS) {
      goto done; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  for (sect = ARES_SECTION_ANSWER; sect <= ARES_SECTION_ADDITIONAL; sect++) {
    for (i = 0; i < ares_dns_record_rr_cnt(dnsrec, sect); i++) {
      status = ares_dns_rr_restore_case(ares_dns_record_rr_get(dnsrec, sect, i),
                                        orig_wire);
      if (status != ARES_SUCCESS) {
        goto done; /* LCOV_EXCL_LINE: OutOfMemory */
      }
    }
  }

done:
  ares_buf_destroy(orig_wire);
  return status;
}

ares_status_t ares_dns_rr_set_abin_own(ares_dns_rr_t          *dns_rr,
                                       ares_dns_rr_key_t       key,
                                       ares_dns_multistring_t *strs)
{
  ares_dns_multistring_t **strs_ptr;

  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_ABINP) {
    return ARES_EFORMERR;
  }

  strs_ptr = ares_dns_rr_data_ptr(dns_rr, key, NULL);
  if (strs_ptr == NULL) {
    return ARES_EFORMERR;
  }

  if (*strs_ptr != NULL) {
    ares_dns_multistring_destroy(*strs_ptr);
  }
  *strs_ptr = strs;

  return ARES_SUCCESS;
}

static void ares_dns_opt_free_cb(void *arg)
{
  ares_dns_optval_t *opt = arg;
  if (opt == NULL) {
    return;
  }
  ares_free(opt->val);
}

ares_status_t ares_dns_rr_set_opt_own(ares_dns_rr_t    *dns_rr,
                                      ares_dns_rr_key_t key, unsigned short opt,
                                      unsigned char *val, size_t val_len)
{
  ares_array_t     **options;
  ares_dns_optval_t *optptr = NULL;
  size_t             idx;
  size_t             cnt;
  ares_status_t      status;
  ares_bool_t        sorted;

  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_OPT) {
    return ARES_EFORMERR;
  }

  /* RFC 9460 section 2.2: SvcParamKeys SHALL appear in increasing numeric
   * order, so keep SVCB/HTTPS params sorted by key and the writer emits them
   * in order.  EDNS options have no ordering requirement and keep insertion
   * order. */
  sorted = (key == ARES_RR_SVCB_PARAMS || key == ARES_RR_HTTPS_PARAMS)
             ? ARES_TRUE
             : ARES_FALSE;

  options = ares_dns_rr_data_ptr(dns_rr, key, NULL);
  if (options == NULL) {
    return ARES_EFORMERR;
  }

  if (*options == NULL) {
    *options =
      ares_array_create(sizeof(ares_dns_optval_t), ares_dns_opt_free_cb);
  }
  if (*options == NULL) {
    return ARES_ENOMEM;
  }

  cnt = ares_array_len(*options);
  for (idx = 0; idx < cnt; idx++) {
    optptr = ares_array_at(*options, idx);
    if (optptr == NULL) {
      return ARES_EFORMERR;
    }
    /* Duplicate entry, replace */
    if (optptr->opt == opt) {
      goto done;
    }
    if (sorted && optptr->opt > opt) {
      break;
    }
  }

  status = ares_array_insert_at((void **)&optptr, *options, idx);
  if (status != ARES_SUCCESS) {
    return status;
  }

done:
  ares_free(optptr->val);
  optptr->opt     = opt;
  optptr->val     = val;
  optptr->val_len = val_len;

  return ARES_SUCCESS;
}

/* Append without a duplicate scan.  EDNS options may repeat (RFC 8914
 * section 3); SVCB/HTTPS SvcParamKeys must be unique (RFC 9460 section 2.2),
 * but a record parsed from the wire is sorted and deduplicated once by
 * ares_dns_rr_opts_sort_dedupe() after all of its params are read.  Scanning
 * for a duplicate (and, for SVCB/HTTPS, shifting the array to insert at the
 * sorted position) on every param would make parsing a record with n params
 * O(n^2). */
ares_status_t ares_dns_rr_add_opt_own(ares_dns_rr_t    *dns_rr,
                                      ares_dns_rr_key_t key, unsigned short opt,
                                      unsigned char *val, size_t val_len)
{
  ares_array_t     **options;
  ares_dns_optval_t *optptr = NULL;
  ares_status_t      status;
  size_t             seq;

  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_OPT) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  options = ares_dns_rr_data_ptr(dns_rr, key, NULL);
  if (options == NULL) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  if (*options == NULL) {
    *options =
      ares_array_create(sizeof(ares_dns_optval_t), ares_dns_opt_free_cb);
    if (*options == NULL) {
      return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  seq    = ares_array_len(*options);
  status = ares_array_insert_last((void **)&optptr, *options);
  if (status != ARES_SUCCESS) {
    return status; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  optptr->opt     = opt;
  optptr->val     = val;
  optptr->val_len = val_len;
  optptr->seq     = seq;
  return ARES_SUCCESS;
}

static int ares_dns_opt_cmp(const void *data1, const void *data2)
{
  const ares_dns_optval_t *opt1 = data1;
  const ares_dns_optval_t *opt2 = data2;

  if (opt1->opt != opt2->opt) {
    return (opt1->opt < opt2->opt) ? -1 : 1;
  }
  if (opt1->seq != opt2->seq) {
    return (opt1->seq < opt2->seq) ? -1 : 1;
  }
  return 0;
}

/* ARES_TRUE when option codes are already in non-decreasing order, which
 * is the common case for wire-parsed SVCB/HTTPS params.  Sets *has_dupes
 * when any code repeats. */
static ares_bool_t ares_dns_opts_in_order(const ares_array_t *options,
                                          ares_bool_t        *has_dupes)
{
  size_t i;
  size_t cnt = ares_array_len(options);

  *has_dupes = ARES_FALSE;
  for (i = 1; i < cnt; i++) {
    const ares_dns_optval_t *prev = ares_array_at_const(options, i - 1);
    const ares_dns_optval_t *cur  = ares_array_at_const(options, i);

    if (cur->opt < prev->opt) {
      return ARES_FALSE;
    }
    if (cur->opt == prev->opt) {
      *has_dupes = ARES_TRUE;
    }
  }
  return ARES_TRUE;
}

ares_status_t ares_dns_rr_opts_sort_dedupe(ares_dns_rr_t    *dns_rr,
                                           ares_dns_rr_key_t key)
{
  ares_array_t **options;
  ares_array_t  *deduped   = NULL;
  ares_status_t  status    = ARES_SUCCESS;
  ares_bool_t    has_dupes = ARES_FALSE;
  size_t         cnt;
  size_t         i;

  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_OPT) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  options = ares_dns_rr_data_ptr(dns_rr, key, NULL);
  if (options == NULL) {
    return ARES_EFORMERR; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  if (*options == NULL || ares_array_len(*options) < 2) {
    return ARES_SUCCESS;
  }

  if (ares_dns_opts_in_order(*options, &has_dupes)) {
    if (!has_dupes) {
      /* Already sorted with unique codes: nothing to sort or copy. */
      return ARES_SUCCESS;
    }
    /* In order but repeated codes still need deduplication below. */
  } else {
    status = ares_array_sort(*options, ares_dns_opt_cmp);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: DefensiveCoding */
    }
  }

  deduped =
    ares_array_create(sizeof(ares_dns_optval_t), ares_dns_opt_free_cb);
  if (deduped == NULL) {
    return ARES_ENOMEM; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  cnt = ares_array_len(*options);
  for (i = 0; i < cnt; i++) {
    ares_dns_optval_t       *cur  = ares_array_at(*options, i);
    const ares_dns_optval_t *next = NULL;

    if (i + 1 < cnt) {
      next = ares_array_at_const(*options, i + 1);
    }

    /* Sorted by (code, append order), so every occurrence but the last of a
     * repeated code is followed by the same code.  Drop it, keeping the last
     * value as ares_dns_rr_set_opt_own() would have. */
    if (next != NULL && next->opt == cur->opt) {
      ares_free(cur->val);
      cur->val = NULL;
      continue;
    }

    status = ares_array_insertdata_last(deduped, cur);
    if (status != ARES_SUCCESS) {
      goto done; /* LCOV_EXCL_LINE: OutOfMemory */
    }
    /* Ownership of val moved to deduped */
    cur->val = NULL;
  }

done:
  if (status == ARES_SUCCESS) {
    ares_array_destroy(*options);
    *options = deduped;
  } else {
    /* Transferred and dropped values are NULL in *options, so destroying
     * both arrays frees every value exactly once */
    ares_array_destroy(deduped); /* LCOV_EXCL_LINE: OutOfMemory */
  }
  return status;
}

/* Remove every occurrence of option opt, or every one but the first if
 * keep_first is set.  Returns the number of occurrences found. */
static size_t ares_dns_opts_remove(ares_array_t *options, unsigned short opt,
                                   ares_bool_t keep_first)
{
  size_t idx   = 0;
  size_t found = 0;

  while (idx < ares_array_len(options)) {
    const ares_dns_optval_t *optptr = ares_array_at_const(options, idx);

    if (optptr != NULL && optptr->opt == opt) {
      found++;
      if ((!keep_first || found > 1) &&
          ares_array_remove_at(options, idx) == ARES_SUCCESS) {
        continue;
      }
    }
    idx++;
  }

  return found;
}

ares_status_t ares_dns_rr_set_opt(ares_dns_rr_t *dns_rr, ares_dns_rr_key_t key,
                                  unsigned short opt, const unsigned char *val,
                                  size_t val_len)
{
  ares_array_t **options;
  unsigned char *temp = NULL;
  ares_status_t  status;

  if (val != NULL) {
    if (val_len == SIZE_MAX) {
      return ARES_ENOMEM;
    }

    /* Allocate one extra zeroed byte so the value is always
     * NUL-terminated without an indexed terminator write */
    temp = ares_malloc_zero(val_len + 1);
    if (temp == NULL) {
      return ARES_ENOMEM;
    }
    if (val_len != 0) {
      memcpy(temp, val, val_len);
    }
  } else if (val_len != 0) {
    return ARES_EFORMERR;
  }

  status = ares_dns_rr_set_opt_own(dns_rr, key, opt, temp, val_len);
  if (status != ARES_SUCCESS) {
    ares_free(temp);
    return status;
  }

  /* A parsed message may repeat an EDNS option code (RFC 8914 section 3).
   * The first occurrence now holds the new value, so drop the others. */
  options = ares_dns_rr_data_ptr(dns_rr, key, NULL);
  if (options != NULL && *options != NULL) {
    ares_dns_opts_remove(*options, opt, ARES_TRUE);
  }

  return ARES_SUCCESS;
}

ares_status_t ares_dns_rr_del_opt_byid(ares_dns_rr_t    *dns_rr,
                                       ares_dns_rr_key_t key,
                                       unsigned short    opt)
{
  ares_array_t **options;

  if (ares_dns_rr_key_datatype(key) != ARES_DATATYPE_OPT) {
    return ARES_EFORMERR;
  }

  options = ares_dns_rr_data_ptr(dns_rr, key, NULL);
  if (options == NULL) {
    return ARES_EFORMERR;
  }

  /* No options */
  if (*options == NULL) {
    return ARES_ENOTFOUND;
  }

  /* Remove every occurrence, an EDNS option code may repeat (RFC 8914
   * section 3) */
  if (ares_dns_opts_remove(*options, opt, ARES_FALSE) == 0) {
    return ARES_ENOTFOUND;
  }

  return ARES_SUCCESS;
}

/* Append the low cnt hex digits of val, least significant first, each followed
 * by a dot. */
static ares_status_t ares_dns_ptr_append_nibbles(ares_buf_t   *buf,
                                                 unsigned long val, size_t cnt)
{
  for (; cnt > 0; cnt--) {
    unsigned char digit = (unsigned char)(val & 0xF);
    ares_status_t status;

    status = ares_buf_append_byte(
      buf, (unsigned char)(digit < 10 ? '0' + digit : 'a' + (digit - 10)));
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    status = ares_buf_append_byte(buf, '.');
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    val >>= 4;
  }

  return ARES_SUCCESS;
}

/* RFC 1035 3.5: the address octets in decimal, last octet first, under
 * in-addr.arpa. */
static ares_status_t ares_dns_ptr_append_ipv4(ares_buf_t           *buf,
                                              const struct in_addr *addr4)
{
  unsigned long val = ntohl(addr4->s_addr);
  size_t        i;

  for (i = 0; i < 4; i++) {
    ares_status_t status;

    status = ares_buf_append_num_dec(buf, (size_t)(val & 0xFF), 0);
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    status = ares_buf_append_byte(buf, '.');
    if (status != ARES_SUCCESS) {
      return status; /* LCOV_EXCL_LINE: OutOfMemory */
    }

    val >>= 8;
  }

  return ares_buf_append_str(buf, "in-addr.arpa");
}

/* An IPv6 address as four words, w0 being the most significant. */
typedef struct {
  unsigned int w0;
  unsigned int w1;
  unsigned int w2;
  unsigned int w3;
} ares_dns_ptr_words_t;

/* Fails to compile if the words don't overlay the 16 byte address exactly, such
 * as on a platform where int isn't 32 bits. */
typedef char ares_dns_ptr_words_size_check
  [sizeof(ares_dns_ptr_words_t) == sizeof(struct ares_in6_addr) ? 1 : -1];

/* RFC 3596 2.5: the address nibbles in hex, last nibble first, under
 * ip6.arpa. */
static ares_status_t ares_dns_ptr_append_ipv6(ares_buf_t                 *buf,
                                              const struct ares_in6_addr *addr6)
{
  ares_dns_ptr_words_t words;
  ares_status_t        status;

  memcpy(&words, addr6, sizeof(*addr6));

  status = ares_dns_ptr_append_nibbles(buf, ntohl(words.w3), 8);
  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ares_dns_ptr_append_nibbles(buf, ntohl(words.w2), 8);
  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ares_dns_ptr_append_nibbles(buf, ntohl(words.w1), 8);
  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ares_dns_ptr_append_nibbles(buf, ntohl(words.w0), 8);
  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  status = ares_buf_append_str(buf, "ip6.arpa");

done:
  return status;
}

char *ares_dns_addr_to_ptr(const struct ares_addr *addr)
{
  ares_buf_t   *buf = NULL;
  ares_status_t status;

  if (addr->family != AF_INET && addr->family != AF_INET6) {
    goto fail;
  }

  buf = ares_buf_create();
  if (buf == NULL) {
    goto fail;
  }

  if (addr->family == AF_INET) {
    status = ares_dns_ptr_append_ipv4(buf, &addr->addr.addr4);
  } else {
    status = ares_dns_ptr_append_ipv6(buf, &addr->addr.addr6);
  }
  if (status != ARES_SUCCESS) {
    goto fail;
  }

  return ares_buf_finish_str(buf, NULL);

fail:
  ares_buf_destroy(buf);
  return NULL;
}

ares_dns_rr_t *ares_dns_get_opt_rr(ares_dns_record_t *rec)
{
  size_t i;
  for (i = 0; i < ares_dns_record_rr_cnt(rec, ARES_SECTION_ADDITIONAL); i++) {
    ares_dns_rr_t *rr = ares_dns_record_rr_get(rec, ARES_SECTION_ADDITIONAL, i);

    if (ares_dns_rr_get_type(rr) == ARES_REC_TYPE_OPT) {
      return rr;
    }
  }
  return NULL;
}

const ares_dns_rr_t *ares_dns_get_opt_rr_const(const ares_dns_record_t *rec)
{
  size_t i;
  for (i = 0; i < ares_dns_record_rr_cnt(rec, ARES_SECTION_ADDITIONAL); i++) {
    const ares_dns_rr_t *rr =
      ares_dns_record_rr_get_const(rec, ARES_SECTION_ADDITIONAL, i);

    if (ares_dns_rr_get_type(rr) == ARES_REC_TYPE_OPT) {
      return rr;
    }
  }
  return NULL;
}

/* Construct a DNS record for a name with given class and type. Used internally
 * by ares_search() and ares_create_query().
 */
ares_status_t
  ares_dns_record_create_query(ares_dns_record_t **dnsrec, const char *name,
                               ares_dns_class_t    dnsclass,
                               ares_dns_rec_type_t type, unsigned short id,
                               ares_dns_flags_t flags, size_t max_udp_size)
{
  ares_status_t  status;
  ares_dns_rr_t *rr       = NULL;
  ares_bool_t    is_onion = ARES_FALSE;

  if (dnsrec == NULL) {
    return ARES_EFORMERR;
  }

  *dnsrec = NULL;

  /* Per RFC 7686, reject queries for ".onion" domain names with NXDOMAIN */
  status = ares_is_onion_domain(name, &is_onion);
  if (status != ARES_SUCCESS) {
    goto done; /* LCOV_EXCL_LINE: OutOfMemory */
  }
  if (is_onion) {
    status = ARES_ENOTFOUND;
    goto done;
  }

  status = ares_dns_record_create(dnsrec, id, (unsigned short)flags,
                                  ARES_OPCODE_QUERY, ARES_RCODE_NOERROR);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  status = ares_dns_record_query_add(*dnsrec, name, type, dnsclass);
  if (status != ARES_SUCCESS) {
    goto done;
  }

  /* max_udp_size > 0 indicates EDNS, so send OPT RR as an additional record */
  if (max_udp_size > 0) {
    /* max_udp_size must fit into a 16 bit unsigned integer field on the OPT
     * RR, so check here that it fits
     */
    if (max_udp_size > 65535) {
      status = ARES_EFORMERR;
      goto done;
    }

    status = ares_dns_record_rr_add(&rr, *dnsrec, ARES_SECTION_ADDITIONAL, "",
                                    ARES_REC_TYPE_OPT, ARES_CLASS_IN, 0);
    if (status != ARES_SUCCESS) {
      goto done;
    }

    status = ares_dns_rr_set_u16(rr, ARES_RR_OPT_UDP_SIZE,
                                 (unsigned short)max_udp_size);
    if (status != ARES_SUCCESS) {
      goto done;
    }

    status = ares_dns_rr_set_u8(rr, ARES_RR_OPT_VERSION, 0);
    if (status != ARES_SUCCESS) {
      goto done;
    }

    status = ares_dns_rr_set_u16(rr, ARES_RR_OPT_FLAGS, 0);
    if (status != ARES_SUCCESS) {
      goto done;
    }
  }

done:
  if (status != ARES_SUCCESS) {
    ares_dns_record_destroy(*dnsrec);
    *dnsrec = NULL;
  }
  return status;
}

ares_status_t ares_dns_record_duplicate_ex(ares_dns_record_t      **dest,
                                           const ares_dns_record_t *src)
{
  unsigned char *data     = NULL;
  size_t         data_len = 0;
  ares_status_t  status;

  if (dest == NULL || src == NULL) {
    return ARES_EFORMERR;
  }

  *dest = NULL;

  status = ares_dns_write(src, &data, &data_len);
  if (status != ARES_SUCCESS) {
    return status;
  }

  status = ares_dns_parse(data, data_len, 0, dest);
  ares_free(data);

  return status;
}

ares_dns_record_t *ares_dns_record_duplicate(const ares_dns_record_t *dnsrec)
{
  ares_dns_record_t *dest = NULL;

  ares_dns_record_duplicate_ex(&dest, dnsrec);
  return dest;
}
