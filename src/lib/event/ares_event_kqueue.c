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
#include "ares_private.h"
#include "ares_event.h"

#if defined(HAVE_KQUEUE) && defined(CARES_THREADS)

#  ifdef HAVE_SYS_TYPES_H
#    include <sys/types.h>
#  endif
#  ifdef HAVE_SYS_EVENT_H
#    include <sys/event.h>
#  endif
#  ifdef HAVE_SYS_TIME_H
#    include <sys/time.h>
#  endif
#  ifdef HAVE_FCNTL_H
#    include <fcntl.h>
#  endif

#  define ARES_KQUEUE_MIN_EVENTS 8

typedef struct {
  int           kqueue_fd;
  ares_array_t *changelist;
  /* Always at least max(ARES_KQUEUE_MIN_EVENTS, ares_array_len(changelist))
   * entries so kevent() has a slot to report every failing changelist entry. */
  ares_array_t *eventlist;
} ares_evsys_kqueue_t;

static void ares_evsys_kqueue_destroy(ares_event_thread_t *e)
{
  ares_evsys_kqueue_t *kq = NULL;

  if (e == NULL) {
    return;
  }

  kq = e->ev_sys_data;
  if (kq == NULL) {
    return;
  }

  if (kq->kqueue_fd != -1) {
    close(kq->kqueue_fd);
  }

  ares_array_destroy(kq->changelist);
  ares_array_destroy(kq->eventlist);
  ares_free(kq);
  e->ev_sys_data = NULL;
}

static ares_bool_t ares_evsys_kqueue_init(ares_event_thread_t *e)
{
  ares_evsys_kqueue_t *kq = NULL;
  size_t               i;

  kq = ares_malloc_zero(sizeof(*kq));
  if (kq == NULL) {
    return ARES_FALSE;
  }

  kq->kqueue_fd  = -1;
  e->ev_sys_data = kq;

  kq->changelist = ares_array_create(sizeof(struct kevent), NULL);
  if (kq->changelist == NULL ||
      ares_array_set_size(kq->changelist, ARES_KQUEUE_MIN_EVENTS) !=
        ARES_SUCCESS) {
    ares_evsys_kqueue_destroy(e);
    return ARES_FALSE;
  }

  kq->eventlist = ares_array_create(sizeof(struct kevent), NULL);
  if (kq->eventlist == NULL ||
      ares_array_set_size(kq->eventlist, ARES_KQUEUE_MIN_EVENTS) !=
        ARES_SUCCESS) {
    ares_evsys_kqueue_destroy(e);
    return ARES_FALSE;
  }

  for (i = 0; i < ARES_KQUEUE_MIN_EVENTS; i++) {
    if (ares_array_insert_last(NULL, kq->eventlist) != ARES_SUCCESS) {
      ares_evsys_kqueue_destroy(e);
      return ARES_FALSE;
    }
  }

  kq->kqueue_fd = kqueue();
  if (kq->kqueue_fd == -1) {
    ares_evsys_kqueue_destroy(e);
    return ARES_FALSE;
  }

#  ifdef FD_CLOEXEC
  fcntl(kq->kqueue_fd, F_SETFD, FD_CLOEXEC);
#  endif

  e->ev_signal = ares_pipeevent_create(e);
  if (e->ev_signal == NULL) {
    ares_evsys_kqueue_destroy(e);
    return ARES_FALSE;
  }

  return ARES_TRUE;
}

static void ares_evsys_kqueue_enqueue(ares_evsys_kqueue_t *kq, int fd,
                                      int16_t filter, uint16_t flags)
{
  void          *ptr = NULL;
  struct kevent *kev;

  if (kq == NULL || kq->changelist == NULL || kq->eventlist == NULL) {
    return;
  }

  /* kevent() reports a failing changelist entry in the eventlist only if
   * there is enough room, otherwise it fails the whole call.  Ensure
   * eventlist has a slot before appending to changelist so an allocation
   * failure leaves both arrays consistent. */
  if (ares_array_len(kq->changelist) >= ares_array_len(kq->eventlist)) {
    if (ares_array_insert_last(NULL, kq->eventlist) != ARES_SUCCESS) {
      return; /* LCOV_EXCL_LINE: OutOfMemory */
    }
  }

  if (ares_array_insert_last(&ptr, kq->changelist) != ARES_SUCCESS) {
    return; /* LCOV_EXCL_LINE: OutOfMemory */
  }

  kev = ptr;
  EV_SET(kev, fd, filter, flags, 0, 0, 0);
}

static void ares_evsys_kqueue_event_process(ares_event_t      *event,
                                            ares_event_flags_t old_flags,
                                            ares_event_flags_t new_flags)
{
  ares_event_thread_t *e = event->e;
  ares_evsys_kqueue_t *kq;

  if (e == NULL) {
    return;
  }

  kq = e->ev_sys_data;
  if (kq == NULL) {
    return;
  }

  if (new_flags & ARES_EVENT_FLAG_READ && !(old_flags & ARES_EVENT_FLAG_READ)) {
    ares_evsys_kqueue_enqueue(kq, event->fd, EVFILT_READ, EV_ADD | EV_ENABLE);
  }

  if (!(new_flags & ARES_EVENT_FLAG_READ) && old_flags & ARES_EVENT_FLAG_READ) {
    ares_evsys_kqueue_enqueue(kq, event->fd, EVFILT_READ, EV_DELETE);
  }

  if (new_flags & ARES_EVENT_FLAG_WRITE &&
      !(old_flags & ARES_EVENT_FLAG_WRITE)) {
    ares_evsys_kqueue_enqueue(kq, event->fd, EVFILT_WRITE, EV_ADD | EV_ENABLE);
  }

  if (!(new_flags & ARES_EVENT_FLAG_WRITE) &&
      old_flags & ARES_EVENT_FLAG_WRITE) {
    ares_evsys_kqueue_enqueue(kq, event->fd, EVFILT_WRITE, EV_DELETE);
  }
}

static ares_bool_t ares_evsys_kqueue_event_add(ares_event_t *event)
{
  ares_evsys_kqueue_event_process(event, 0, event->flags);
  return ARES_TRUE;
}

static void ares_evsys_kqueue_event_del(ares_event_t *event)
{
  ares_evsys_kqueue_event_process(event, event->flags, 0);
}

static void ares_evsys_kqueue_event_mod(ares_event_t      *event,
                                        ares_event_flags_t new_flags)
{
  ares_evsys_kqueue_event_process(event, event->flags, new_flags);
}

static size_t ares_evsys_kqueue_wait(ares_event_thread_t *e,
                                     unsigned long        timeout_ms)
{
  ares_evsys_kqueue_t *kq = e->ev_sys_data;
  struct kevent       *changelist;
  size_t               nchanges;
  struct kevent       *eventlist;
  size_t               nevents;
  int                  rv;
  size_t               i;
  struct timespec      ts;
  struct timespec     *timeout = NULL;
  size_t               cnt     = 0;

  if (kq == NULL || kq->changelist == NULL || kq->eventlist == NULL) {
    return 0;
  }

  if (timeout_ms != 0) {
    ts.tv_sec  = (time_t)timeout_ms / 1000;
    ts.tv_nsec = (timeout_ms % 1000) * 1000 * 1000;
    timeout    = &ts;
  }

  changelist = ares_array_first(kq->changelist);
  nchanges   = ares_array_len(kq->changelist);
  eventlist  = ares_array_first(kq->eventlist);
  nevents    = ares_array_len(kq->eventlist);
  if (eventlist == NULL || nevents == 0) {
    return 0; /* LCOV_EXCL_LINE: DefensiveCoding */
  }

  rv = kevent(kq->kqueue_fd, changelist, (int)nchanges, eventlist, (int)nevents,
              timeout);
  if (rv < 0) {
    return 0;
  }

  /* Changelist was consumed */
  ares_array_clear(kq->changelist);
  nevents = (size_t)rv;

  for (i = 0; i < nevents; i++) {
    const struct kevent *kev = ares_array_at_const(kq->eventlist, i);
    ares_event_t        *ev;
    ares_event_flags_t   flags = 0;

    if (kev == NULL) {
      break;
    }

    ev = ares_htable_asvp_get_direct(e->ev_sock_handles,
                                     (ares_socket_t)kev->ident);
    if (ev == NULL || ev->cb == NULL) {
      continue;
    }

    /* Deleting the filters of a descriptor that was already closed fails, as
     * close() removed them.  The number may now belong to a new socket, which
     * must not see this as an event.  The flags can't tell a failed delete
     * apart: some systems overwrite them with EV_ERROR. */
    if (kev->flags & EV_ERROR && (kev->data == ENOENT || kev->data == EBADF)) {
      continue;
    }

    cnt++;

    if (kev->filter == EVFILT_READ || kev->flags & (EV_EOF | EV_ERROR)) {
      flags |= ARES_EVENT_FLAG_READ;
    } else {
      flags |= ARES_EVENT_FLAG_WRITE;
    }

    ev->cb(e, ev->fd, ev->data, flags);
  }

  return cnt;
}

const ares_event_sys_t ares_evsys_kqueue = { "kqueue",
                                             ares_evsys_kqueue_init,
                                             ares_evsys_kqueue_destroy,
                                             ares_evsys_kqueue_event_add,
                                             ares_evsys_kqueue_event_del,
                                             ares_evsys_kqueue_event_mod,
                                             ares_evsys_kqueue_wait };
#endif
