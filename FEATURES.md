# Features

- [Dynamic Server Timeout Calculation](#dynamic-server-timeout-calculation)
- [Failed Server Isolation](#failed-server-isolation)
- [Query Cache](#query-cache)
- [DNS 0x20 Query Name Case Randomization](#dns-0x20-query-name-case-randomization)
- [DNS Cookies](#dns-cookies)
- [DNS-over-TLS (DoT)](#dns-over-tls-dot)
- [TCP FastOpen (0-RTT)](#tcp-fastopen-0-rtt)
- [Event Thread](#event-thread)
- [System Configuration Change Monitoring](#system-configuration-change-monitoring)


## Dynamic Server Timeout Calculation

Metrics are stored for every server in time series buckets for both the current
time span and prior time span in 1 minute, 15 minute, 1 hour, and 1 day
intervals, plus a single since-inception bucket (of the server in the c-ares
channel).

These metrics are then used to calculate the average latency for queries on
each server, which automatically adjusts to network conditions.  This average
is then multiplied by 5 to come up with a timeout to use for the query before
re-queuing it.  If there is not sufficient data yet to calculate a timeout
(need at least 3 prior queries), then the default of 2000ms is used (or an 
administrator-set `ARES_OPT_TIMEOUTMS`).

The timeout is then adjusted to a minimum bound of 250ms which is the
approximate RTT of network traffic half-way around the world, to account for the
upstream server needing to recurse to a DNS server far away.  It is also
bounded on the upper end to 5000ms (or an administrator-set 
`ARES_OPT_MAXTIMEOUTMS`).

If a server does not reply within the given calculated timeout, the next time
the query is re-queued to the same server, the timeout will approximately
double thus leading to adjustments in timeouts automatically when a successful
reply is recorded.

In order to calculate the optimal timeout, it is highly recommended to ensure
`ARES_OPT_QUERY_CACHE` is enabled with a non-zero `qcache_max_ttl` (which it
is enabled by default with a 3600s default max ttl).  The goal is to record
the recursion time as part of query latency as the upstream server will also
cache results.

This feature requires the c-ares channel to persist for the lifetime of the
application.


## Failed Server Isolation

Each server is tracked for failures relating to consecutive connectivity issues
or unrecoverable response codes.  Servers are sorted in priority order based
on this metric.  Downed servers will be brought back online either when the
current highest priority server has failed, or has been determined to be online
when a query is randomly selected to probe a downed server.

By default a downed server won't be retried for 5 seconds, and queries will
have a 10% chance of being chosen after this timeframe to test a downed server.
When a downed server is selected to be probed, the query will be duplicated
and sent to the downed server independent of the original query itself.  This
means that probing a downed server will always use an intended legitimate
query, but not have a negative impact of a delayed response in case that server
is still down.

Administrators may customize these settings via `ARES_OPT_SERVER_FAILOVER`.

Additionally, when using `ARES_OPT_ROTATE` or a system configuration option of
`rotate`, c-ares will randomly select a server from the list of highest priority
servers based on failures.  Any servers in any lower priority bracket will be
omitted from the random selection.

This feature requires the c-ares channel to persist for the lifetime of the
application.


## Query Cache

Every successful query response, as well as `NXDOMAIN` responses containing
an `SOA` record are cached using the `TTL` returned or the SOA Minimum as
appropriate.  This timeout is bounded by the `ARES_OPT_QUERY_CACHE`
`qcache_max_ttl`, which defaults to 1hr.

The query is cached at the lowest possible layer, meaning a call into
`ares_search_dnsrec()` or `ares_getaddrinfo()` may spawn multiple queries
in order to complete its lookup, each individual backend query result will
be cached.

Any server list change will automatically invalidate the cache in order to
purge any possible stale data.  For example, if `NXDOMAIN` is cached but system
configuration has changed due to a VPN connection, the same query might now
result in a valid response.

This feature is not expected to cause any issues that wouldn't already be
present due to the upstream DNS server having substantially similar caching
already.  However if desired it can be disabled by setting `qcache_max_ttl` to
`0`.

This feature requires the c-ares channel to persist for the lifetime of the
application.


## DNS 0x20 Query Name Case Randomization

DNS 0x20 is the name of the feature which automatically randomizes the case
of the characters in a UDP query as defined in
[draft-vixie-dnsext-dns0x20-00](https://datatracker.ietf.org/doc/html/draft-vixie-dnsext-dns0x20-00).

For example, if name resolution is performed for `www.example.com`, the actual
query sent to the upstream name server may be `Www.eXaMPlE.cOM`.

The reason to randomize case characters is to provide additional entropy in the
query to be able to detect off-path cache poisoning attacks for UDP.  This is
not used for TCP connections which are not known to be vulnerable to such
attacks due to their stateful nature.

Much research has been performed by
[Google](https://groups.google.com/g/public-dns-discuss/c/KxIDPOydA5M)
on case randomization and in general have found it to be effective and widely
supported.

This feature is disabled by default and can be enabled via `ARES_FLAG_DNS0x20`.
There are some instances where servers do not properly facilitate this feature
and unlike in a recursive resolver where it may be possible to determine an
authoritative server is incapable, its much harder to come to any reliable
conclusion as a stub resolver as to where in the path the issue resides.  Due to
the recent wide deployment of DNS 0x20 in large public DNS servers, it is
expected compatibility will improve rapidly where this feature, in time, may be
able to be enabled by default.

Another feature which can be used to prevent off-path cache poisoning attacks
is [DNS Cookies](#dns-cookies).


## DNS Cookies

DNS Cookies are are a method of learned mutual authentication between a server
and a client as defined in
[RFC7873](https://datatracker.ietf.org/doc/html/rfc7873)
and [RFC9018](https://datatracker.ietf.org/doc/html/rfc9018).

This mutual authentication ensures clients are protected from off-path cache
poisoning attacks, and protects servers from being used as DNS amplification
attack sources.  Many servers will disable query throttling limits when DNS
Cookies are in use. It only applies to UDP connections.

Since DNS Cookies are optional and learned dynamically, this is an always-on
feature and will automatically adjust based on the upstream server state.  If a
server has once supported DNS Cookies then replies without one, such as a
forwarder that relays them from only some of its upstream servers, the reply is
discarded and the query is retried over TCP.  The same is done for a reply with
the wrong client cookie, such as from a forwarder that caches replies together
with their cookie.  If that attempt fails, the remaining tries stay on TCP.
If the server no longer returns cookies at all, UDP responses without cookies
are accepted again after a regression timeout of 2 minutes.

Interestingly, the large public recursive DNS servers such as provided by
[Google](https://developers.google.com/speed/public-dns/docs/using),
[CloudFlare](https://one.one.one.one/), and
[OpenDNS](https://opendns.com) do not have this feature enabled.  That said,
most DNS products like [BIND](https://www.isc.org/bind/) enable DNS Cookies
by default.

This feature requires the c-ares channel to persist for the lifetime of the
application.


## DNS-over-TLS (DoT)

DNS-over-TLS, defined in
[RFC7858](https://datatracker.ietf.org/doc/html/rfc7858), carries DNS over a
TLS-encrypted TCP connection on port 853, protecting queries and responses
from eavesdropping and tampering on the wire.

DoT is an optional build-time feature enabled with the `CARES_CRYPTO` CMake
option (or `--enable-cares-crypto` for autotools); it is off by default.

A server is configured for DoT with the `dns+tls://` scheme in the server
configuration string, for example via `ares_set_servers_csv()`:

```
dns+tls://1.1.1.1?hostname=one.one.one.one&verify=strict
```

The `hostname` query parameter supplies the authentication name used for SNI
and certificate name verification.  It must be a hostname of at least two
labels (letters, digits and hyphens, RFC 1123; no wildcards or IP literals); an
invalid name is rejected when the servers are configured.  The `verify`
parameter selects the verification mode:

- `strict` — verify the certificate chain and the authentication name given by
  `hostname` (per [RFC8310](https://datatracker.ietf.org/doc/html/rfc8310));
  or, when `hostname` is omitted, verify the chain and require the server's IP
  address in a certificate SAN `iPAddress` entry (per
  [RFC9525 section 6.4](https://datatracker.ietf.org/doc/html/rfc9525#section-6.4)).
  No SNI is sent then, so the server must present that certificate without one.
  Fail the connection otherwise.
- `opportunistic` — encrypt but perform no certificate verification.
- `default` (the default) — `strict` when an authentication name is
  configured, `opportunistic` otherwise.

Secure connections are established over TLS 1.2 or later, and session
resumption is used to avoid a full handshake on reconnect.  TLS 1.2 is only
used with forward secrecy and authenticated encryption (ECDHE with AES-GCM or
ChaCha20-Poly1305), following
[RFC9325](https://datatracker.ietf.org/doc/html/rfc9325) section 4, which says
not to use suites without forward secrecy.  Windows versions without TLS 1.3
support in Schannel (see below) also accept ECDHE with AES-CBC.

### No silent downgrade

The servers of a channel are divided into three tiers:

1. `dns+tls://` with verification (`strict`, or `default` with a `hostname`)
2. `dns+tls://` without verification (`opportunistic`, or `default` without a
   `hostname`)
3. plaintext (`dns://`)

Queries are only sent to the servers of the best tier in the list, whatever
their order is.  Otherwise an attacker who blocks port 853 could make a query
move on to a connection that they can intercept
([RFC8310 section 5.1](https://datatracker.ietf.org/doc/html/rfc8310#section-5.1)).
When none of these servers answers, a query fails with the status of the last
attempt, such as `ARES_ECONNREFUSED` or `ARES_ETIMEOUT`.

Applications that prefer an answer over privacy can set
`ARES_FLAG_DNS_ALLOW_DOWNGRADE`.  Queries are then sent to a server of a lower
tier while every server of the better ones is failing.  Failed servers are tried
again as described in [Failed Server Isolation](#failed-server-isolation).

### Padding

The size of an encrypted message is still visible, and can leak information
about the names being resolved.  Queries sent over DoT are therefore padded to a
multiple of 128 octets with the EDNS padding option
([RFC7830](https://datatracker.ietf.org/doc/html/rfc7830),
[RFC8467](https://datatracker.ietf.org/doc/html/rfc8467)).  Servers that support
the option then pad their responses too.

This needs EDNS (`ARES_FLAG_EDNS`, on by default).  A query given to
`ares_send()` that already has a padding option, or additional records besides
OPT (such as a TSIG signature), is sent as it is.

### Crypto backends

The TLS implementation is provided by a pluggable crypto backend selected at
configure time with `CARES_CRYPTO_BACKEND` (`auto`, `openssl`, or
`schannel`).  The default, `auto`, selects the native Windows **Schannel**
backend on Windows (so DoT works with no external dependency) and
**OpenSSL** (>= 3.0) everywhere else.

Certificates are verified against the system trust anchors: the system
certificate store on Windows and macOS.  Elsewhere the OpenSSL backend first
uses OpenSSL's own defaults (honoring the `SSL_CERT_FILE` and `SSL_CERT_DIR`
environment variables, unless the channel has `ARES_FLAG_NOENV`), then the
first well-known CA bundle file that holds certificates (e.g.
`/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`), and
only if there is none, the files of a certificate directory (`/etc/ssl/certs`,
or the Android system CA directories).  If the environment is honored and
`SSL_CERT_FILE` or `SSL_CERT_DIR` is set, only OpenSSL's own defaults are used
and the well-known locations are not searched.  OpenSSL keeps its built-in
default for the one that is not set, so set both to replace the system's CAs.

Verification never performs network I/O, with either backend.  In particular
the Windows Schannel backend does not fetch missing intermediate certificates
(AIA) or roots (automatic root update): the server must send its full
certificate chain, and the root must already be in the system store.

On iOS, tvOS, watchOS, visionOS and Mac Catalyst, the OpenSSL backend has no
access to the system trust anchors: those platforms don't let applications
enumerate them.  Only certificates found through OpenSSL's defaults (for
example a bundle the application ships and points `SSL_CERT_FILE` at) are
trusted, and c-ares has no API yet for supplying CA certificates, so without
such a bundle `strict` verification always fails and only `opportunistic`
DoT works there.  A channel with `ARES_FLAG_NOENV` ignores `SSL_CERT_FILE`, so
there `strict` verification always fails.

TLS 1.3 Early Data (0-RTT), which lets a resumed connection carry its first
query without an extra round trip, is available **only with the OpenSSL
backend**; Schannel does not expose a client-side early-data primitive.  A
Schannel connection performs an ordinary 1-RTT handshake instead.

Schannel offers TLS 1.3 only on Windows 10 version 1809, Windows Server 2019
and later.  On older Windows versions the Schannel backend falls back to TLS
1.2, still with full certificate verification.

0-RTT early data is subject to replay by an on-path attacker, so it is only
safe for idempotent requests.  A standard DNS QUERY is idempotent (the same as
the rationale for [TCP FastOpen](#tcp-fastopen-0-rtt) below), so replay cannot
change resolver state; a replayed query at worst yields a duplicate answer.
Only the QUERY opcode is sent as early data: a caller-built non-QUERY message
(e.g. an RFC 2136 UPDATE via `ares_send()`), which is not necessarily
idempotent, is held back and sent in the normal post-handshake flight, along
with everything queued behind it.

### Limitations

- **`verify=opportunistic` cannot be combined with a `hostname`.**  The
  combination is rejected at configuration time (`ARES_EBADSTR`): an
  authentication name that is never checked provides no security, so the intent
  must be explicit (RFC 8310 §6.5's soft-fail authentication attempt is not
  implemented).  Use `verify=strict` (or `default` with a `hostname`) to
  authenticate the server.
- **OpenSSL backend uses a private library context.**  c-ares' TLS is isolated
  from the host application's global OpenSSL configuration, so the host's
  `openssl.cnf` and system providers (including **FIPS**) do not apply — DoT is
  not FIPS-validated even in a FIPS deployment.  A future opt-in will allow
  using the process-default context for such deployments.  If you drive c-ares
  TLS on your own short-lived threads (instead of the built-in event thread),
  reuse one thread for the channel's lifetime to avoid a small per-thread
  OpenSSL leak.
- **Concurrent DoT channel limit with OpenSSL older than 3.6.**  Each channel
  using DNS over TLS takes three pthread keys (released when the channel is
  destroyed).  On systems with a small per-process key limit such as musl
  (128), about 40 such channels can exist at the same time, after which further
  channels fail their TLS setup and their DoT queries end with `ARES_ENOMEM`.
  OpenSSL 3.6 and later, and glibc (1024 keys, a far higher limit), are not
  affected in practice.


### Verified Discovery of Designated Resolvers

With TLS support, set `ARES_FLAG_DNS_DDR` to try upgrading plaintext servers
to DoT ([RFC 9462, Section
4](https://www.rfc-editor.org/rfc/rfc9462#section-4)). This is off by default.
On first use, c-ares asks the server for `_dns.resolver.arpa` over plaintext
UDP, retrying over TCP on truncation or a DNS 0x20 case mismatch. With
`ARES_FLAG_USEVC` it starts with TCP. Application queries wait for
discovery for at most two seconds or the server timeout, whichever is shorter.
They can then use plaintext while discovery continues.

Only endpoints advertising the configured IP address and ALPN `dot` on port
853 or a port above 1023 are considered. c-ares uses additional addresses or
hints and does no address lookups. It follows at most four SVCB aliases and
tries at most four endpoints per discovery. The TLS certificate must chain to
a trusted root and cover the configured IP address. A DNS reply over that
connection confirms the endpoint. This protects upgraded queries from passive
monitoring and rejects impostors. An attacker who drops or modifies packets
can force plaintext.

The server stays in its configured plaintext [tier](#no-silent-downgrade).
With a configured DoT server, discovery of plaintext servers requires
`ARES_FLAG_DNS_ALLOW_DOWNGRADE`. Plaintext discovery omits EDNS. The TLS
confirmation and subsequent queries use the same [padding](#padding) rules
as configured DoT servers. Discovered endpoints never use TLS early data,
even when resuming a session.

Discovery is refreshed on use after the SVCB TTL, bounded to 60–3600 seconds.
If a refresh times out or returns a server error, c-ares keeps the current
endpoint. An explicit withdrawal restores plaintext. After either of these, or
a first discovery without a usable result, c-ares waits an hour before trying
discovery again. If all candidates fail verification, c-ares falls back to
plaintext for the bounded TTL.

If an established connection closes before a reply, c-ares retries without
charging the query's normal retry budget. Each query gets as many extra
attempts as there are configured servers. A further close or a failed
handshake allows fallback. Server lists and status callbacks still identify
the configured server. Reinitializing a channel clears discovery state.
A duplicate starts fresh.

## TCP FastOpen (0-RTT)

TCP Fast Open is defined in [RFC7413](https://datatracker.ietf.org/doc/html/rfc7413)
and enables data to be sent with the TCP SYN packet when establishing the
connection, thus rivaling the performance of UDP.  A previous connection must
have already have been established in order to obtain the client cookie to
allow the server to trust the data sent in the first packet and know it was not
an off-path attack.

TCP FastOpen can only be used with idempotent requests since in timeout
conditions the SYN packet with data may be re-sent which may cause the server
to process the packet more than once.  Luckily DNS requests are idempotent by
nature.

TCP FastOpen is supported on Linux, MacOS, and FreeBSD. Most other systems do
not support this feature, or like on Windows require use of completion
notifications to use it whereas c-ares relies on readiness notifications.

Supported systems also need to be configured appropriately on both the client
and server systems.

### Linux TFO
In linux a single sysctl value is used with flags to set the desired fastopen
behavior.

It is recommended to make any changes permanent by creating a file in
`/etc/sysctl.d/` with the appropriate key and value.  Legacy Linux systems
might need to update `/etc/sysctl.conf` directly.  After modifying the
configuration, it can be loaded via `sysctl -p`.

`net.ipv4.tcp_fastopen`:
   - `1` = client only (typically default)
   - `2` = server only
   - `3` = client and server

### MacOS TFO
In MacOS, TCP FastOpen is enabled by default for clients and servers.  You can
verify via the `net.inet.tcp.fastopen` sysctl.

If any change is needed, you should make it persistent as per this guidance:
[Persistent Sysctl Settings](https://discussions.apple.com/thread/253840320?)

`net.inet.tcp.fastopen`
   - `1` = client only
   - `2` = server only
   - `3` = client and server (typically default)

### FreeBSD TFO
In FreeBSD, server mode TCP FastOpen is typically enabled by default but
client mode is disabled.  It is recommended to edit `/etc/sysctl.conf` and
place in the values you wish to persist to enable or disable TCP Fast Open.
Once the file is modified, it can be loaded via `sysctl -f /etc/sysctl.conf`.

- `net.inet.tcp.fastopen.server_enable` (boolean) - enable/disable server
- `net.inet.tcp.fastopen.client_enable` (boolean) - enable/disable client


## Event Thread

Historic c-ares integrations required integrators to have their own event loop
which would be required to notify c-ares of read and write events for each
socket.  It was also required to notify c-ares at the appropriate timeout if
no events had occurred.  This could be difficult to do correctly and could
lead to stalls or other issues.

The Event Thread is currently supported on all systems except DOS which does
not natively support threading (however it could in theory be possible to
enable with something like [FSUpthreads](https://arcb.csc.ncsu.edu/~mueller/pthreads/)).

c-ares is built by default with threading support enabled, however it may
disabled at compile time.  The event thread must also be specifically enabled
via `ARES_OPT_EVENT_THREAD`.

Using the Event Thread feature also facilitates some other features like
[System Configuration Change Monitoring](#system-configuration-change-monitoring),
and automatically enables the `ares_set_pending_write_cb()` feature to optimize
multi-query writing.


## System Configuration Change Monitoring

The system configuration is automatically monitored for changes to the network
and DNS settings.  When a change is detected a thread is spawned to read the
new configuration then apply it to the current c-ares configuration.

This feature requires the [Event Thread](#event-thread) to be enabled via
`ARES_OPT_EVENT_THREAD`.  Otherwise it is up to the integrator to do their own
configuration monitoring and call `ares_reinit()` to reload the system
configuration.

It is supported on Windows, MacOS, iOS and any system configuration that uses
`/etc/resolv.conf` and similar files such as Linux and FreeBSD.  Specifically
excluded are DOS and Android due to missing mechanisms to support such a
feature.  On linux file monitoring will result in immediate change detection,
however on other unix-like systems a polling mechanism is used that checks every
30s for changes.

This feature requires the c-ares channel to persist for the lifetime of the
application.
