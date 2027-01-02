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
 * address (RFC 9462 section 4) and uses that.  The state of a server is private
 * to ares_ddr.c, which also describes it.  Nothing is discovered unless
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

/*! Send the discovery queries that were asked for.  Runs application code, so
 *  any server may be gone on return.
 *
 *  \param[in] channel  Initialized ares channel
 */
void ares_ddr_send_pending(ares_channel_t *channel);

/*! Drop the discovery queries that were asked for and are not sent yet.  A
 *  discovery that was sent is cancelled like any other query.
 *
 *  \param[in] channel  Initialized ares channel
 */
void ares_ddr_cancel_pending(ares_channel_t *channel);

/*! Forget what was discovered about every server, for example because the
 *  network changed.  Discovery starts over with the next query.  Connections to
 *  a service are closed once the queries on them are done.
 *
 *  \param[in] channel  Initialized ares channel
 */
void ares_ddr_reset_all(ares_channel_t *channel);

/*! Release the state of a server that is being freed.
 *
 *  \param[in] server  Server with no queries left
 */
void ares_ddr_server_destroy(ares_server_t *server);

struct ares_query;

/*! Where to send a query.
 *
 *  \param[in] server  Server that was chosen for the query
 *  \param[in] query   Query about to be sent
 *  \return Port of the DNS over TLS service of the server that the query is to
 *          be sent to instead, or 0 to send it to the server as configured
 */
unsigned short ares_ddr_port(const ares_server_t     *server,
                             const struct ares_query *query);

/*! Connection to the DNS over TLS service of a server.
 *
 *  \param[in] server  Server that ares_ddr_port() returned a port for
 *  \return Connection that takes new queries, or NULL to open one
 */
ares_conn_t *ares_ddr_connection(const ares_server_t *server);

/*! A designated connection was opened.
 *
 *  \param[in] conn  Designated connection, already in the list of the server
 */
void ares_ddr_conn_opened(ares_conn_t *conn);

/*! A connection is being closed, which has to be known before its queries are
 *  sent again.
 *
 *  \param[in] conn  Any connection
 */
void ares_ddr_conn_closed(const ares_conn_t *conn);

/*! Whether a connection to a DNS over TLS service could not be opened.  The
 *  service is not used any more in that case.
 *
 *  \param[in] server  Server that is still in the channel
 *  \param[in] port    What ares_ddr_port() returned
 *  \param[in] status  What ares_open_connection() returned
 *  \return ARES_TRUE if so, then the query is sent again in plain text
 *          without counting this attempt or a failure of the server
 */
ares_bool_t ares_ddr_open_failed(ares_server_t *server, unsigned short port,
                                 ares_status_t status);

/*! Whether a query that timed out was waiting for a DNS over TLS service to
 *  complete the handshake, so that the connection failed rather than the query.
 *  The service is not used any more in that case.  A connection that is being
 *  closed already has queries only until they are sent again.
 *
 *  \param[in] conn  Connection the query was sent on
 *  \return ARES_TRUE if so
 */
ares_bool_t ares_ddr_handshake_timeout(const ares_conn_t *conn);

/*! Whether the attempt to send a query on a connection that was closed counts
 *  towards the number of tries.  For a connection to a DNS over TLS service it
 *  doesn't the first time, a server may close one that was idle just before the
 *  query got there.  The second time the service is not used any more.  That
 *  doesn't count either as the next attempt is in plain text, and happens no
 *  more than once for each time the service was confirmed.
 *
 *  \param[in]     conn   Any connection that was closed
 *  \param[in,out] query  Query that is sent again because of that
 *  \return ARES_TRUE if it counts
 */
ares_bool_t ares_ddr_retry_counts(const ares_conn_t *conn,
                                  struct ares_query *query);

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
