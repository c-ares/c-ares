/* MIT License
 *
 * Copyright (c) The c-ares project and its contributors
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
#ifndef __ARES_DDR_H
#define __ARES_DDR_H

/*! \addtogroup ares_ddr Discovery of Designated Resolvers
 *
 * Finds out which plaintext servers also offer DNS over TLS at the same IP
 * address (RFC 9462 section 4).  The state of a server is private to
 * ares_ddr.c, which also describes it.  Nothing is discovered unless
 * ARES_FLAG_DNS_DDR is set and c-ares is built with TLS support.
 *
 * @{
 */

/*! Ask for discovery of a server, if there was none since the last reset.  The
 *  discovery is only noted here, ares_ddr_send_pending() sends it.
 *
 *  \param[in] server  Server a query has just been sent to
 */
void ares_ddr_query_start(ares_server_t *server);

/*! Send the discovery queries that were asked for, or that the answer to an
 *  earlier one calls for.  Runs application code, so any server may be gone on
 *  return.
 *
 *  \param[in] channel  Initialized ares channel
 */
void ares_ddr_send_pending(ares_channel_t *channel);

/*! Drop the discovery queries that are not sent yet.  One that was sent is
 *  cancelled like any other query.
 *
 *  \param[in] channel  Initialized ares channel
 */
void ares_ddr_cancel_pending(ares_channel_t *channel);

/*! Forget what was discovered about every server, for example because the
 *  network changed.  Discovery starts over with the next query.
 *
 *  \param[in] channel  Initialized ares channel
 */
void ares_ddr_reset_all(ares_channel_t *channel);

/*! Release the state of a server that is being freed.
 *
 *  \param[in] server  Server with no queries left
 */
void ares_ddr_server_destroy(ares_server_t *server);

/*! Whether a server was discovered to offer DNS over TLS.  Nothing but the
 *  tests uses this yet.
 *
 *  \param[in] server  Server to look at
 *  \return ARES_TRUE if so, the service itself has not been verified
 */
ares_bool_t ares_ddr_is_candidate(const ares_server_t *server);

/*! Select a same-address DNS over TLS designation (RFC 9462 section 4).
 *  \param[in] rec Parsed response to an SVCB query
 *  \param[in] addr Original resolver IP address
 *  \param[out] usable Whether the resolver offers a compatible service
 *  \param[out] ttl Minimum TTL of the AliasMode record or the usable services
 *                  and of the CNAMEs leading there, or zero if there is neither
 *  \param[out] alias AliasMode target borrowed from rec, or NULL
 *  \return ARES_SUCCESS, ARES_EBADRESP for an invalid response, ARES_EFORMERR
 *          if addr is neither IPv4 nor IPv6 or ARES_ENOMEM on allocation
 *          failure.
 */
ares_status_t ares_ddr_select(const ares_dns_record_t *rec,
                              const struct ares_addr *addr, ares_bool_t *usable,
                              unsigned int *ttl, const char **alias);

/*! @} */

#endif /* __ARES_DDR_H */
