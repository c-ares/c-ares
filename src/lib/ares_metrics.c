/* MIT License
 *
 * Copyright (c) 2024 Brad House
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


/* IMPLEMENTATION NOTES
 * ====================
 *
 * With very little effort we should be able to determine fairly proper timeouts
 * we can use based on prior query history.  We track in order to be able to
 * auto-scale when network conditions change (e.g. maybe there is a provider
 * failover and timings change due to that).  Apple appears to do this within
 * their system resolver in MacOS.  Obviously we should have a minimum, maximum,
 * and initial value to make sure the algorithm doesn't somehow go off the
 * rails.
 *
 * Values:
 * - Minimum Timeout: 250ms (approximate RTT half-way around the globe)
 * - Maximum Timeout: 5000ms (Recommended timeout in RFC 1123), can be reduced
 *   by ARES_OPT_MAXTIMEOUTMS, but otherwise the bound specified by the option
 *   caps the retry timeout.
 * - Initial Timeout: User-specified via configuration or ARES_OPT_TIMEOUTMS
 * - Average latency multiplier: 5x (a local DNS server returning a cached value
 *   will be quicker than if it needs to recurse so we need to account for this)
 * - Minimum Count for Average: 3.  This is the minimum number of queries we
 *   need to form an average for the bucket.
 *
 * Per-server buckets for tracking latency over time (these are ephemeral
 * meaning they don't persist once a channel is destroyed).  We record both the
 * current timespan for the bucket and the immediate preceding timespan in case
 * of roll-overs we can still maintain recent metrics for calculations:
 * - 1 minute
 * - 15 minutes
 * - 1 hr
 * - 1 day
 * - since inception
 *
 * Each bucket would contain:
 * - timestamp (divided by interval)
 * - minimum latency
 * - maximum latency
 * - total time
 * - count
 * NOTE: average latency is (total time / count), we will calculate this
 *       dynamically when needed
 *
 * Basic algorithm for calculating timeout to use would be:
 * - Scan from most recent bucket to least recent
 * - Check timestamp of bucket, if doesn't match current time, continue to next
 *   bucket
 * - Check count of bucket, if its not at least the "Minimum Count for Average",
 *   check the previous bucket, otherwise continue to next bucket
 * - If we reached the end with no bucket match, use "Initial Timeout"
 * - If bucket is selected, take ("total time" / count) as Average latency,
 *   multiply by "Average Latency Multiplier", bound by "Minimum Timeout" and
 *   "Maximum Timeout"
 * NOTE: The timeout calculated may not be the timeout used.  If we are retrying
 * the query on the same server another time, then it will use a larger value
 *
 * On each query reply where the response is legitimate (proper response or
 * NXDOMAIN) and not something like a server error:
 * - Cycle through each bucket in order
 * - Check timestamp of bucket against current timestamp, if out of date
 *   overwrite previous entry with values, clear current values
 * - Compare current minimum and maximum recorded latency against query time and
 *   adjust if necessary
 * - Increment "count" by 1 and "total time" by the query time
 *
 * Other Notes:
 * - This is always-on, the only user-configurable value is the initial
 *   timeout which will simply reuse the current option.
 * - Minimum and Maximum latencies for a bucket are currently unused but are
 *   there in case we find a need for them in the future.
 */

#include "ares_private.h"

#ifdef HAVE_LIMITS_H
#  include <limits.h>
#endif

/*! Minimum timeout value. Chosen due to it being approximately RTT half-way
 *  around the world */
#define MIN_TIMEOUT_MS 250

/*! Multiplier to apply to average latency to come up with an initial timeout */
#define AVG_TIMEOUT_MULTIPLIER 5

/*! Upper timeout bounds, only used if channel->maxtimeout not set */
#define MAX_TIMEOUT_MS 5000

/*! Minimum queries required to form an average */
#define MIN_COUNT_FOR_AVERAGE 3

/*! Time-window intervals in seconds for each latency bucket (0 = inception) */
#define METRIC_INTERVAL_1MINUTE   60
#define METRIC_INTERVAL_15MINUTES (15 * 60)
#define METRIC_INTERVAL_1HOUR     (60 * 60)
#define METRIC_INTERVAL_1DAY      (24 * 60 * 60)
#define METRIC_INTERVAL_INCEPTION 0

/*! Maximum representable value of ares_uint64_t (C89-portable) */
#define ARES_UINT64_MAX (~(ares_uint64_t)0)

static time_t ares_metric_timestamp(ares_int64_t          divisor,
                                    const ares_timeval_t *now,
                                    ares_bool_t           is_previous)
{
  if (divisor <= 0) {
    return is_previous ? 0 : 1;
  }

  if (is_previous) {
    if (divisor >= now->sec) {
      return 0;
    }
    return (time_t)((now->sec - divisor) / divisor);
  }

  return (time_t)(now->sec / divisor);
}

static unsigned int ares_metrics_elapsed_ms(const ares_timeval_t *start,
                                            const ares_timeval_t *stop)
{
  ares_timeval_t tvdiff;
  ares_uint64_t  diff_sec;
  unsigned int   sec_ms;
  unsigned int   usec_ms;

  /* Guard against non-increasing timestamps (e.g. backward clock jump on
   * non-monotonic gettimeofday) so elapsed time never wraps unsigned. */
  if (stop->sec < start->sec ||
      (stop->sec == start->sec && stop->usec <= start->usec)) {
    return 1;
  }

  /* Prevent signed subtraction overflow in ares_timeval_diff() and
   * multiplication overflow when converting seconds to milliseconds. */
  diff_sec = (ares_uint64_t)stop->sec - (ares_uint64_t)start->sec;
  if (diff_sec > (ares_uint64_t)(UINT_MAX / 1000U) + 1) {
    return UINT_MAX;
  }

  ares_timeval_diff(&tvdiff, start, stop);
  if ((ares_uint64_t)tvdiff.sec > (ares_uint64_t)(UINT_MAX / 1000U)) {
    return UINT_MAX;
  }

  sec_ms  = (unsigned int)tvdiff.sec * 1000U;
  usec_ms = tvdiff.usec / 1000U;
  if (usec_ms > UINT_MAX - sec_ms) {
    return UINT_MAX;
  }

  sec_ms += usec_ms;
  if (sec_ms == 0) {
    return 1;
  }

  return sec_ms;
}

static void ares_metrics_record_bucket(ares_server_metrics_t *bucket,
                                       ares_int64_t           divisor,
                                       const ares_timeval_t  *now,
                                       unsigned int           query_ms)
{
  time_t ts = ares_metric_timestamp(divisor, now, ARES_FALSE);

  /* Copy metrics to prev and clear */
  if (ts != bucket->ts) {
    bucket->prev_ts          = bucket->ts;
    bucket->prev_total_ms    = bucket->total_ms;
    bucket->prev_total_count = bucket->total_count;
    bucket->ts               = ts;
    bucket->latency_min_ms   = 0;
    bucket->latency_max_ms   = 0;
    bucket->total_ms         = 0;
    bucket->total_count      = 0;
  }

  if (bucket->latency_min_ms == 0 || bucket->latency_min_ms > query_ms) {
    bucket->latency_min_ms = query_ms;
  }

  if (query_ms > bucket->latency_max_ms) {
    bucket->latency_max_ms = query_ms;
  }

  /* Avoid wraparound on extremely long-lived buckets */
  if (bucket->total_count < ARES_UINT64_MAX &&
      bucket->total_ms <= ARES_UINT64_MAX - (ares_uint64_t)query_ms) {
    bucket->total_count++;
    bucket->total_ms += (ares_uint64_t)query_ms;
  }
}

void ares_metrics_record_at(const ares_query_t *query, ares_server_t *server,
                            ares_status_t            status,
                            const ares_dns_record_t *dnsrec,
                            const ares_timeval_t    *now)
{
  unsigned int     query_ms;
  ares_dns_rcode_t rcode;

  if (status != ARES_SUCCESS || query == NULL || server == NULL ||
      dnsrec == NULL || now == NULL) {
    return;
  }

  rcode = ares_dns_record_get_rcode(dnsrec);
  if (rcode != ARES_RCODE_NOERROR && rcode != ARES_RCODE_NXDOMAIN) {
    return;
  }

  query_ms = ares_metrics_elapsed_ms(&query->ts, now);

  /* Place in each bucket */
  ares_metrics_record_bucket(&server->metrics.one_minute,
                             METRIC_INTERVAL_1MINUTE, now, query_ms);
  ares_metrics_record_bucket(&server->metrics.fifteen_minutes,
                             METRIC_INTERVAL_15MINUTES, now, query_ms);
  ares_metrics_record_bucket(&server->metrics.one_hour, METRIC_INTERVAL_1HOUR,
                             now, query_ms);
  ares_metrics_record_bucket(&server->metrics.one_day, METRIC_INTERVAL_1DAY,
                             now, query_ms);
  ares_metrics_record_bucket(&server->metrics.inception,
                             METRIC_INTERVAL_INCEPTION, now, query_ms);
}

void ares_metrics_record(const ares_query_t *query, ares_server_t *server,
                         ares_status_t status, const ares_dns_record_t *dnsrec)
{
  ares_timeval_t now;

  if (status != ARES_SUCCESS || query == NULL || server == NULL ||
      dnsrec == NULL) {
    return;
  }

  ares_tvnow(&now);
  ares_metrics_record_at(query, server, status, dnsrec, &now);
}

static ares_bool_t
  ares_metrics_bucket_avg_ms(const ares_server_metrics_t *bucket,
                             ares_int64_t divisor, const ares_timeval_t *now,
                             ares_uint64_t *avg_ms)
{
  time_t ts = ares_metric_timestamp(divisor, now, ARES_FALSE);

  /* This ts has been invalidated, see if we should use the previous
   * time period */
  if (ts != bucket->ts || bucket->total_count < MIN_COUNT_FOR_AVERAGE) {
    time_t prev_ts = ares_metric_timestamp(divisor, now, ARES_TRUE);
    if (prev_ts != bucket->prev_ts ||
        bucket->prev_total_count < MIN_COUNT_FOR_AVERAGE) {
      return ARES_FALSE;
    }
    /* Calculate average time for previous bucket */
    *avg_ms = bucket->prev_total_ms / bucket->prev_total_count;
    return ARES_TRUE;
  }

  /* Calculate average time for current bucket */
  *avg_ms = bucket->total_ms / bucket->total_count;
  return ARES_TRUE;
}

size_t ares_metrics_server_timeout(const ares_server_t  *server,
                                   const ares_timeval_t *now)
{
  const ares_channel_t *channel;
  ares_uint64_t         avg_ms     = 0;
  size_t                timeout_ms = 0;
  size_t                max_timeout_ms;

  if (server == NULL || server->channel == NULL || now == NULL) {
    return 0;
  }

  channel = server->channel;

  if (ares_metrics_bucket_avg_ms(&server->metrics.one_minute,
                                 METRIC_INTERVAL_1MINUTE, now, &avg_ms) ||
      ares_metrics_bucket_avg_ms(&server->metrics.fifteen_minutes,
                                 METRIC_INTERVAL_15MINUTES, now, &avg_ms) ||
      ares_metrics_bucket_avg_ms(&server->metrics.one_hour,
                                 METRIC_INTERVAL_1HOUR, now, &avg_ms) ||
      ares_metrics_bucket_avg_ms(&server->metrics.one_day, METRIC_INTERVAL_1DAY,
                                 now, &avg_ms) ||
      ares_metrics_bucket_avg_ms(&server->metrics.inception,
                                 METRIC_INTERVAL_INCEPTION, now, &avg_ms)) {
    /* Multiply average by constant to get timeout value, saturating on
     * overflow before bounding to max_timeout_ms below. */
    if (avg_ms > (ares_uint64_t)(SIZE_MAX / AVG_TIMEOUT_MULTIPLIER)) {
      timeout_ms = SIZE_MAX;
    } else {
      timeout_ms = (size_t)avg_ms * AVG_TIMEOUT_MULTIPLIER;
    }
  }

  /* If we're here, that means its the first query for the server, so we just
   * use the initial default timeout */
  if (timeout_ms == 0) {
    timeout_ms = channel->timeout;
  }

  /* don't go below lower bounds */
  if (timeout_ms < MIN_TIMEOUT_MS) {
    timeout_ms = MIN_TIMEOUT_MS;
  }

  /* don't go above upper bounds */
  max_timeout_ms = channel->maxtimeout ? channel->maxtimeout : MAX_TIMEOUT_MS;
  if (timeout_ms > max_timeout_ms) {
    timeout_ms = max_timeout_ms;
  }

  return timeout_ms;
}
