/* MIT License
 *
 * Copyright (c) 2026 The c-ares project and its contributors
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

#ifdef CARES_USE_RESOLVED
/* Recent libdbus headers use inline even with the C89 dialect selected
 * by our Autotools build. Keep the compatibility spelling local. */
#  if defined(__GNUC__) && !defined(inline) && \
    (!defined(__STDC_VERSION__) || __STDC_VERSION__ < 199901L)
#    define inline __inline__
#    define ARES_DBUS_UNDEF_INLINE
#  endif
#  include <dbus/dbus.h>
#  ifdef ARES_DBUS_UNDEF_INLINE
#    undef inline
#    undef ARES_DBUS_UNDEF_INLINE
#  endif
#  include <stdio.h>

#  define RESOLVE_SERVICE "org.freedesktop.resolve1"
#  define RESOLVE_MANAGER RESOLVE_SERVICE ".Manager"
#  define RESOLVE_PATH    "/org/freedesktop/resolve1"

typedef struct {
  dbus_int32_t  ifindex;
  ares_llist_t *servers;
  ares_bool_t   use_default;
} resolved_link_t;

typedef struct {
  DBusConnection *conn;
  const char     *owner;
  ares_timeval_t  deadline;
} resolved_bus_t;

static void resolved_free_link(void *ptr)
{
  resolved_link_t *link = ptr;
  ares_llist_destroy(link->servers);
}

/* Pin follow-up calls to the same service incarnation. Bound the combined
 * wait for the manager and its links, not just each individual method. */
static ares_status_t resolved_call(const resolved_bus_t *bus, const char *path,
                                   const char *iface, const char *method,
                                   int type, const void *arg, DBusMessage **out)
{
  DBusMessage   *req;
  DBusError      error = DBUS_ERROR_INIT;
  ares_timeval_t now, remaining;
  ares_status_t  status = ARES_SUCCESS;
  int            ms;

  *out = NULL;
  ares_tvnow(&now);
  if (ares_timedout(&now, &bus->deadline)) {
    return ARES_ETIMEOUT;
  }
  ares_timeval_remaining(&remaining, &now, &bus->deadline);
  ms  = (int)(remaining.sec * 1000) + (int)(remaining.usec / 1000) + 1;
  req = dbus_message_new_method_call(bus->owner, path, iface, method);
  if (!req) {
    return ARES_ENOMEM;
  }
  dbus_message_set_auto_start(req, FALSE);
  if (!dbus_message_append_args(req, type, arg, DBUS_TYPE_INVALID)) {
    status = ARES_ENOMEM;
    goto done;
  }
  *out = dbus_connection_send_with_reply_and_block(bus->conn, req, ms, &error);
  if (!*out) {
    if (dbus_error_has_name(&error, DBUS_ERROR_NO_MEMORY)) {
      status = ARES_ENOMEM;
    } else if (dbus_error_has_name(&error, DBUS_ERROR_NO_REPLY)) {
      status = ARES_ETIMEOUT;
    } else {
      status = ARES_ESERVFAIL;
    }
  }
done:
  dbus_error_free(&error);
  dbus_message_unref(req);
  return status;
}

/* GetAll returns a{sv}. Check the variant signature before extracting any
 * value, including empty arrays, so malformed input is never a default. */
static ares_status_t resolved_get(DBusMessage *reply, const char *key,
                                  const char *signature, DBusMessageIter *val)
{
  DBusMessageIter root, dict;
  if (!dbus_message_has_signature(reply, "a{sv}") ||
      !dbus_message_iter_init(reply, &root)) {
    return ARES_EBADRESP;
  }
  dbus_message_iter_recurse(&root, &dict);
  while (dbus_message_iter_get_arg_type(&dict) != DBUS_TYPE_INVALID) {
    DBusMessageIter entry;
    const char     *name;
    dbus_message_iter_recurse(&dict, &entry);
    dbus_message_iter_get_basic(&entry, &name);
    if (ares_streq(key, name)) {
      char       *sig;
      ares_bool_t valid;
      dbus_message_iter_next(&entry);
      dbus_message_iter_recurse(&entry, val);
      sig = dbus_message_iter_get_signature(val);
      if (!sig) {
        return ARES_ENOMEM;
      }
      valid = ares_streq(sig, signature);
      dbus_free(sig);
      return valid ? ARES_SUCCESS : ARES_EBADRESP;
    }
    dbus_message_iter_next(&dict);
  }
  return ARES_ENOTFOUND;
}

/* Do not replace a validating or encrypted system resolver with plain DNS. */
static ares_status_t resolved_transport(DBusMessage *reply)
{
  const char *keys[] = { "DNSOverTLS", "DNSSEC" };
  size_t      i;
  for (i = 0; i < sizeof(keys) / sizeof(*keys); i++) {
    DBusMessageIter value;
    const char     *mode;
    ares_status_t   status = resolved_get(reply, keys[i], "s", &value);
    if (status == ARES_ENOTFOUND) {
      continue;
    }
    if (status != ARES_SUCCESS) {
      return status;
    }
    dbus_message_iter_get_basic(&value, &mode);
    if (ares_strlen(mode) && !ares_streq(mode, "no")) {
      return ARES_ENOTIMP;
    }
  }
  return ARES_SUCCESS;
}

static ares_status_t resolved_default(const resolved_bus_t *bus,
                                      resolved_link_t      *link)
{
  const char     *iface      = RESOLVE_SERVICE ".Link";
  DBusMessage    *path_reply = NULL, *props = NULL;
  const char     *path;
  DBusMessageIter value;
  ares_status_t   status;
  dbus_bool_t     enabled;
  if (link->ifindex == 0) {
    link->use_default = ARES_TRUE;
    return ARES_SUCCESS;
  }
  status = resolved_call(bus, RESOLVE_PATH, RESOLVE_MANAGER, "GetLink",
                         DBUS_TYPE_INT32, &link->ifindex, &path_reply);
  if (status != ARES_SUCCESS) {
    goto done;
  }
  if (!dbus_message_has_signature(path_reply, "o") ||
      !dbus_message_get_args(path_reply, NULL, DBUS_TYPE_OBJECT_PATH, &path,
                             DBUS_TYPE_INVALID)) {
    status = ARES_EBADRESP;
    goto done;
  }
  status = resolved_call(bus, path, DBUS_INTERFACE_PROPERTIES, "GetAll",
                         DBUS_TYPE_STRING, &iface, &props);
  if (status != ARES_SUCCESS) {
    goto done;
  }
  status = resolved_transport(props);
  if (status != ARES_SUCCESS) {
    goto done;
  }
  status = resolved_get(props, "DefaultRoute", "b", &value);
  if (status == ARES_SUCCESS) {
    dbus_message_iter_get_basic(&value, &enabled);
    link->use_default = enabled ? ARES_TRUE : ARES_FALSE;
  }
done:
  if (props) {
    dbus_message_unref(props);
  }
  if (path_reply) {
    dbus_message_unref(path_reply);
  }
  return status;
}

static resolved_link_t *resolved_find(ares_array_t *links, dbus_int32_t idx)
{
  size_t i;
  for (i = 0; i < ares_array_len(links); i++) {
    resolved_link_t *link = ares_array_at(links, i);
    if (link->ifindex == idx) {
      return link;
    }
  }
  return NULL;
}

/* org.freedesktop.resolve1.Manager.DNSEx is a(iiayqs). Older releases
 * supply DNS, a(iiay), without the port and authentication name. */
static ares_status_t resolved_server(const ares_channel_t *channel,
                                     ares_array_t *links, DBusMessageIter *row,
                                     ares_bool_t extended)
{
  dbus_int32_t         idx, family;
  dbus_uint16_t        port = 0;
  DBusMessageIter      array;
  const unsigned char *bytes = NULL;
  int                  len;
  struct ares_addr     addr;
  resolved_link_t     *link;
  ares_status_t        status;
  char                 scope[16];
  size_t               before;

  dbus_message_iter_get_basic(row, &idx);
  dbus_message_iter_next(row);
  dbus_message_iter_get_basic(row, &family);
  dbus_message_iter_next(row);
  dbus_message_iter_recurse(row, &array);
  dbus_message_iter_get_fixed_array(&array, &bytes, &len);
  if (idx < 0 || !bytes) {
    return ARES_EBADRESP;
  }
  addr.family = family;
  if (family == AF_INET && len == 4) {
    memcpy(&addr.addr.addr4, bytes, 4);
  } else if (family == AF_INET6 && len == 16) {
    memcpy(&addr.addr.addr6, bytes, 16);
  } else {
    return ARES_EBADRESP;
  }
  if (extended) {
    const char *name;
    dbus_message_iter_next(row);
    dbus_message_iter_get_basic(row, &port);
    dbus_message_iter_next(row);
    dbus_message_iter_get_basic(row, &name);
    if (ares_strlen(name) || port == 853) {
      return ARES_ENOTIMP;
    }
  }

  link = resolved_find(links, idx);
  if (!link) {
    status = ares_array_insert_last((void **)&link, links);
    if (status != ARES_SUCCESS) {
      return status;
    }
    link->ifindex = idx;
  }
  snprintf(scope, sizeof(scope), "%u", (unsigned int)idx);
  before = ares_llist_len(link->servers);
  status = ares_sconfig_append(channel, &link->servers, &addr, port, port,
                               idx ? scope : NULL, NULL);
  if (status == ARES_SUCCESS && ares_llist_len(link->servers) == before) {
    return ARES_EBADRESP;
  }
  return status;
}

static ares_status_t resolved_servers(const ares_channel_t *channel,
                                      DBusMessage *reply, ares_array_t *links)
{
  DBusMessageIter value, rows;
  ares_bool_t     extended = ARES_TRUE;
  ares_status_t   status   = resolved_get(reply, "DNSEx", "a(iiayqs)", &value);
  if (status == ARES_ENOTFOUND) {
    extended = ARES_FALSE;
    status   = resolved_get(reply, "DNS", "a(iiay)", &value);
  }
  if (status != ARES_SUCCESS) {
    return status;
  }
  dbus_message_iter_recurse(&value, &rows);
  while (dbus_message_iter_get_arg_type(&rows) != DBUS_TYPE_INVALID) {
    DBusMessageIter row;
    dbus_message_iter_recurse(&rows, &row);
    status = resolved_server(channel, links, &row, extended);
    if (status != ARES_SUCCESS) {
      return status;
    }
    dbus_message_iter_next(&rows);
  }
  return ARES_SUCCESS;
}

/* Both search domains and route-only domains select the corresponding
 * link. Only the former may be appended to a short lookup. */
static ares_status_t resolved_domains(DBusMessage *reply, ares_array_t *links,
                                      ares_llist_t **routes, ares_bool_t *root,
                                      ares_buf_t *search)
{
  DBusMessageIter value, rows;
  ares_status_t   status = resolved_get(reply, "Domains", "a(isb)", &value);
  if (status != ARES_SUCCESS) {
    return status;
  }
  dbus_message_iter_recurse(&value, &rows);
  while (dbus_message_iter_get_arg_type(&rows) != DBUS_TYPE_INVALID) {
    DBusMessageIter  row;
    dbus_int32_t     idx;
    const char      *name;
    dbus_bool_t      only;
    resolved_link_t *link;
    dbus_message_iter_recurse(&rows, &row);
    dbus_message_iter_get_basic(&row, &idx);
    dbus_message_iter_next(&row);
    dbus_message_iter_get_basic(&row, &name);
    dbus_message_iter_next(&row);
    dbus_message_iter_get_basic(&row, &only);
    link = resolved_find(links, idx);
    if (!link) {
      return ARES_ENOSERVER;
    }
    if (ares_streq(name, ".")) {
      *root = ARES_TRUE;
      name  = NULL;
    }
    status = ares_sconfig_copy_route(routes, link->servers, name, ARES_FALSE);
    if (status != ARES_SUCCESS) {
      return status;
    }
    if (!only && name) {
      status = ares_buf_append_str(search, name);
      if (status == ARES_SUCCESS) {
        status = ares_buf_append_byte(search, ',');
      }
      if (status != ARES_SUCCESS) {
        return status;
      }
    }
    dbus_message_iter_next(&rows);
  }
  return ARES_SUCCESS;
}

static ares_status_t resolved_import(const ares_channel_t *channel,
                                     ares_sysconfig_t     *config,
                                     resolved_bus_t *bus, DBusMessage *reply)
{
  ares_array_t *links =
    ares_array_create(sizeof(resolved_link_t), resolved_free_link);
  ares_llist_t *routes = NULL;
  ares_buf_t   *search = ares_buf_create();
  ares_bool_t   root   = ARES_FALSE;
  size_t        i;
  ares_status_t status = ARES_ENOMEM;

  if (!links || !search) {
    goto done;
  }
  status = resolved_transport(reply);
  if (status == ARES_SUCCESS) {
    status = resolved_servers(channel, reply, links);
  }
  if (status == ARES_SUCCESS) {
    status = resolved_domains(reply, links, &routes, &root, search);
  }
  if (status != ARES_SUCCESS) {
    goto done;
  }

  for (i = 0; i < ares_array_len(links); i++) {
    resolved_link_t *link = ares_array_at(links, i);
    status                = resolved_default(bus, link);
    if (status != ARES_SUCCESS) {
      goto done;
    }
    if (!root && link->use_default) {
      status =
        ares_sconfig_copy_route(&routes, link->servers, NULL, ARES_FALSE);
      if (status != ARES_SUCCESS) {
        goto done;
      }
    }
  }
  if (!routes) {
    status = ARES_ENOSERVER;
    goto done;
  }
  if (ares_buf_len(search)) {
    char **domains = NULL;
    size_t count   = 0;
    char  *str     = ares_buf_finish_str(search, NULL);
    search         = NULL;
    if (!str) {
      status = ARES_ENOMEM;
      goto done;
    }
    status = ares_strsplit_status(str, ",", &domains, &count);
    ares_free(str);
    if (status != ARES_SUCCESS) {
      goto done;
    }
    ares_strsplit_free(config->domains, config->ndomains);
    config->domains  = domains;
    config->ndomains = count;
  }
  ares_llist_destroy(config->sconfig);
  config->sconfig = routes;
  routes          = NULL;
  status          = ARES_SUCCESS;

done:
  ares_llist_destroy(routes);
  ares_array_destroy(links);
  ares_buf_destroy(search);
  return status;
}

ares_status_t ares_sysconfig_resolved_at(const ares_channel_t *channel,
                                         ares_sysconfig_t     *config,
                                         const char           *address)
{
  const char    *iface = RESOLVE_MANAGER;
  resolved_bus_t bus;
  DBusMessage   *reply  = NULL;
  ares_status_t  status = ARES_ESERVFAIL;

  if (!dbus_threads_init_default()) {
    return ARES_ENOMEM;
  }
  bus.conn = dbus_connection_open_private(address, NULL);
  if (!bus.conn) {
    return ARES_ESERVFAIL;
  }
  dbus_connection_set_exit_on_disconnect(bus.conn, FALSE);
  if (!dbus_bus_register(bus.conn, NULL)) {
    goto done;
  }
  bus.owner = RESOLVE_SERVICE;
  ares_tvnow(&bus.deadline);
  ares_timeval_add(&bus.deadline, 3000);
  status = resolved_call(&bus, RESOLVE_PATH, DBUS_INTERFACE_PROPERTIES,
                         "GetAll", DBUS_TYPE_STRING, &iface, &reply);
  if (status == ARES_SUCCESS) {
    bus.owner = dbus_message_get_sender(reply);
    if (!bus.owner || bus.owner[0] != ':') {
      status = ARES_EBADRESP;
      goto done;
    }
    status = resolved_import(channel, config, &bus, reply);
  }
done:
  if (reply) {
    dbus_message_unref(reply);
  }
  dbus_connection_close(bus.conn);
  dbus_connection_unref(bus.conn);
  return status;
}

ares_status_t ares_sysconfig_resolved(const ares_channel_t *channel,
                                      ares_sysconfig_t     *config)
{
  /* Do not consult DBUS_* environment variables for system policy. */
  return ares_sysconfig_resolved_at(channel, config,
                                    "unix:path=/run/dbus/system_bus_socket");
}
#endif
