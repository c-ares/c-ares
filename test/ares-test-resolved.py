# Copyright (C) The c-ares project and its contributors
# SPDX-License-Identifier: MIT
"""Run with python3 test/ares-test-resolved.py build/bin/arestest.

Requires dbus-run-session, python3-dbus, python3-gi and the resolved provider.
Each case sends a typed reply over a private bus to the production reader.
An empty expected list means the reader must reject the update atomically.
"""

from dbus.mainloop.glib import DBusGMainLoop
import dbus, dbus.service, os, sys, subprocess, threading, ipaddress
from gi.repository import GLib

# A dedicated bus keeps these fixtures separate from the user's session.
if len(sys.argv) == 2:
    sys.exit(
        subprocess.call(
            [
                "dbus-run-session",
                "--",
                sys.executable,
                __file__,
                sys.argv[1],
                "--private",
            ]
        )
    )
if len(sys.argv) != 3 or sys.argv[2] != "--private":
    sys.exit("usage: ares-test-resolved.py path/to/arestest")
DBusGMainLoop(set_as_default=True)
bus = dbus.SessionBus()
owner = dbus.service.BusName("org.freedesktop.resolve1", bus)
prefix = "/org/freedesktop/resolve1"
state = {}


class Manager(dbus.service.Object):
    @dbus.service.method(
        "org.freedesktop.DBus.Properties", in_signature="s", out_signature="a{sv}"
    )
    def GetAll(self, iface):
        assert iface == "org.freedesktop.resolve1.Manager"
        return state["manager"]

    @dbus.service.method(
        "org.freedesktop.resolve1.Manager", in_signature="i", out_signature="o"
    )
    def GetLink(self, idx):
        return prefix + "/link/" + str(idx)


class Link(dbus.service.Object):
    def __init__(self, idx):
        super().__init__(bus, prefix + "/link/" + str(idx))
        self.idx = idx

    @dbus.service.method(
        "org.freedesktop.DBus.Properties", in_signature="s", out_signature="a{sv}"
    )
    def GetAll(self, iface):
        assert iface == "org.freedesktop.resolve1.Link"
        return state["links"][self.idx]


manager = Manager(bus, prefix)
links = [Link(i) for i in range(1, 5)]
loop = GLib.MainLoop()
thread = threading.Thread(target=loop.run, daemon=True)
thread.start()


def addr(idx, ip, port=0, auth=""):
    ip = ipaddress.ip_address(ip)
    return (
        idx,
        2 if ip.version == 4 else 10,
        dbus.ByteArray(ip.packed),
        dbus.UInt16(port),
        auth,
    )


def servers(rows):
    return dbus.Array(rows, signature="(iiayqs)")


def rules(rows):
    return dbus.Array(rows, signature="(isb)")


default = addr(1, "192.0.2.1")
vpn = addr(2, "192.0.2.2")
v6 = addr(2, "2001:db8::2", 5353)
restricted = addr(3, "192.0.2.3")


def case(
    label,
    expected,
    ips=None,
    domains=None,
    legacy=False,
    props=None,
    overrides=None,
    search="",
):
    ips = [default, vpn] if ips is None else ips
    domains = [(2, "vpn.test", True)] if domains is None else domains
    state["manager"] = {
        "DNSEx": servers(ips),
        "Domains": rules(domains),
        "DNSOverTLS": "no",
        "DNSSEC": "no",
    }
    if legacy:
        del state["manager"]["DNSEx"]
        state["manager"]["DNS"] = dbus.Array([ip[:3] for ip in ips], signature="(iiay)")
    if props:
        state["manager"].update(props)
    state["links"] = {
        i: {"DefaultRoute": dbus.Boolean(i == 1), "DNSOverTLS": "no", "DNSSEC": "no"}
        for i in range(1, 5)
    }
    if overrides:
        state["links"].update(overrides)
    env = dict(
        os.environ,
        CARES_TEST_RESOLVED_BUS=os.environ["DBUS_SESSION_BUS_ADDRESS"],
        CARES_TEST_RESOLVED_CSV=",".join(expected),
        CARES_TEST_RESOLVED_SEARCH=search,
    )
    r = subprocess.run(
        [
            sys.argv[1],
            "--gtest_also_run_disabled_tests",
            "--gtest_filter=DefaultChannelTest.DISABLED_DomainServersResolvedBus",
        ],
        text=True,
        capture_output=True,
        timeout=12,
        env=env,
    )
    if r.returncode or "[  PASSED  ] 1 test." not in r.stdout:
        raise RuntimeError(f"{label} failed\n{r.stdout}\n{r.stderr}")
    print(f"{label} passed", flush=True)


d = "192.0.2.1:53"
v = "dns://192.0.2.2:53?domain=vpn.test"
case("split", [v, d])
case("legacy-DNS", [v, d], legacy=True)
case("search", [v, d], domains=[(2, "vpn.test", False)], search="vpn.test")
case(
    "two-servers",
    [v, "dns://[2001:db8::2]:5353?domain=vpn.test", d],
    [default, vpn, v6],
)
case(
    "multiple-domains",
    [v, "dns://192.0.2.2:53?domain=lab.test", d],
    domains=[(2, "vpn.test", True), (2, "lab.test", True)],
)
case("root-route", ["192.0.2.2:53"], domains=[(2, ".", True)])
case(
    "root-plus-child",
    ["192.0.2.2:53", "dns://192.0.2.3:53?domain=db.vpn.test"],
    [default, vpn, restricted],
    [(2, ".", True), (3, "db.vpn.test", True)],
)
case(
    "two-links-one-domain",
    [v, "dns://192.0.2.3:53?domain=vpn.test", d],
    [default, vpn, restricted],
    [(2, "vpn.test", True), (3, "vpn.test", True)],
)
case("global-default", [v, d], [addr(0, "192.0.2.1"), vpn])
case("only-special", [v], [vpn])
case("no-default-for-dedicated", [v, d], [default, vpn, restricted])
case(
    "explicit-default",
    [v, d, "192.0.2.2:53"],
    overrides={2: {"DefaultRoute": dbus.Boolean(True)}},
)
case(
    "prefer-DNSEx",
    [v, d],
    props={"DNS": dbus.Array([restricted[:3]], signature="(iiay)")},
)
case(
    "unicode",
    ["dns://192.0.2.2:53?domain=xn--bcher-kva.test", d],
    domains=[(2, "b\u00fccher.test", True)],
)
case("tls-global", [], props={"DNSOverTLS": "yes"})
case(
    "tls-link",
    [],
    overrides={2: {"DefaultRoute": False, "DNSOverTLS": "opportunistic"}},
)
case("dnssec", [], props={"DNSSEC": "yes"})
case("auth-name", [], ips=[default, addr(2, "192.0.2.2", 53, "dns.test")])
case("dot-port", [], ips=[default, addr(2, "192.0.2.2", 853)])
case(
    "malformed-family",
    [],
    ips=[default, (2, 2, dbus.ByteArray(b"abc"), dbus.UInt16(0), "")],
)
case("malformed-DNSEx", [], props={"DNSEx": "wrong type"})
case("malformed-domains", [], props={"Domains": "wrong type"})
case("missing-default-route", [], overrides={2: {"DNSSEC": "no"}})
case("missing-server", [], domains=[(4, "unserved.example", True)])
case("empty", [], ips=[], domains=[])
case("bad-domain", [], domains=[(2, "a..b", True)])
case(
    "duplicate",
    [v, d],
    [default, vpn, vpn],
    [(2, "vpn.test", True), (2, "vpn.test", True)],
)
case(
    "ipv6-link-local",
    ["dns://[fe80::1%lo]:53?domain=vpn.test"],
    [addr(1, "fe80::1")],
    [(1, "vpn.test", True)],
    overrides={1: {"DefaultRoute": False}},
)
case("negative-index", [], ips=[addr(-1, "192.0.2.1")], domains=[])
case("bad-default-type", [], overrides={2: {"DefaultRoute": "yes"}})
case(
    "nonempty-dnssec",
    [],
    overrides={2: {"DefaultRoute": False, "DNSSEC": "allow-downgrade"}},
)
loop.quit()
thread.join(2)
