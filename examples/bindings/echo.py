# Copyright (C) 2026 Benjamin Rosseaux. Distributed under the zlib license in RNL.pas.
"""An IPv4 loopback and an optional two-account Steam echo using the same RNL events."""
import argparse
import ctypes as c
from pathlib import Path
import struct
import time

U32, U64, PTR = c.c_uint32, c.c_uint64, c.c_void_p
CONNECTED, RECEIVED, DISCONNECTED, DENIED = 1, 2, 3, 4
UDP, STEAM = 0, 1


class Event(c.Structure):
    _fields_ = [(name, U32) for name in ("kind", "peer", "channel", "size")]


class HostStats(c.Structure):
    _fields_ = [(name, U64) for name in ("received_bytes", "packets", "failures", "dropped")]
    _fields_ += [(name, U32) for name in ("peers", "port", "incoming", "outgoing")]


def bind(filename):
    lib = c.CDLL(str(Path(filename).resolve()))

    def declare(name, result, *args):
        fn = getattr(lib, "rnl_" + name)
        fn.restype, fn.argtypes = result, args

    declare("abi_version", U32)
    if lib.rnl_abi_version() != 1:
        raise RuntimeError("Unsupported ABI")
    declare("host_create_ex", PTR, U32, U32, c.c_char_p, U32)
    declare("host_destroy", c.c_int32, PTR)
    declare("host_start", c.c_int32, PTR, U32, U32)
    declare("host_modes", c.c_int32, PTR, U32, U32, U32, U32)
    declare("host_stats", c.c_int32, PTR, c.POINTER(HostStats), U32)
    declare("steam_callbacks", c.c_int32, PTR)
    declare("steam_id", U64, PTR)
    declare("steam_allow", c.c_int32, PTR, U64, U32)
    declare("connect", c.c_int32, PTR, c.c_char_p, U32)
    declare("connect_steam", c.c_int32, PTR, U64, U32)
    declare("poll", c.c_int32, PTR, U32, c.POINTER(Event))
    declare("event_data", PTR, PTR)
    declare("send", c.c_int32, PTR, U32, U32, PTR, U32)
    declare("disconnect", c.c_int32, PTR, U32, U32)
    return lib


def check(status):
    if status < 0:
        raise RuntimeError("RNL operation failed")
    return status


def run(args):
    lib = bind(args.library)
    steam = args.steam is not None
    roles = [args.role] if args.role else ["server", "client"]
    hosts = {}
    try:
        for role in roles:
            path = str(Path(args.steam).resolve()).encode() if steam else None
            host = lib.rnl_host_create_ex(1, STEAM if steam else UDP, path, int(steam and not hosts))
            if not host:
                raise RuntimeError("Cannot create host or initialize the Steam client")
            hosts[role] = host
            if args.mock and role == "server":
                check(lib.rnl_steam_callbacks(host))
            check(lib.rnl_host_modes(host, 2, 2, 0, int(args.congestion)))
            check(lib.rnl_host_start(host, args.port if role == "server" else 0, 0 if steam else 4))

        # In a local mock run the two identities come from the same test library.
        remote = {}
        if steam:
            for role, host in hosts.items():
                other = "server" if role == "client" else "client"
                remote[role] = args.peer or lib.rnl_steam_id(hosts[other])
                check(lib.rnl_steam_allow(host, remote[role], 1))
                if args.role:
                    print("Local SteamID", lib.rnl_steam_id(host), flush=True)

        def connect():
            if "client" in hosts:
                if steam:
                    check(lib.rnl_connect_steam(hosts["client"], remote["client"], args.port))
                else:
                    check(lib.rnl_connect(hosts["client"], b"127.0.0.1", args.port))

        def send(handle, peer, data):
            if lib.rnl_send(handle, peer, 0, data, len(data)) != 0:
                raise RuntimeError("Payload rejected")

        connect()
        completed = {role: 0 for role in hosts}
        samples = []
        requests = 0
        sent_at = next_send = 0
        client_peer = None
        deadline = time.monotonic() + 60
        while min(completed.values()) < args.rounds:
            if time.monotonic() > deadline:
                raise TimeoutError("Timed out waiting for a peer or echo")
            for role, host in hosts.items():
                if steam and not args.mock:
                    check(lib.rnl_steam_callbacks(host))
                event = Event()
                if not check(lib.rnl_poll(host, 1, c.byref(event))):
                    continue
                if event.kind == CONNECTED:
                    if role == "client":
                        client_peer = event.peer
                elif event.kind == RECEIVED:
                    # This copy survives the next poll.
                    data = c.string_at(lib.rnl_event_data(host), event.size)
                    if role == "server":
                        if len(data) != 16 or struct.unpack_from("<Q", data)[0] != requests:
                            raise RuntimeError("Unexpected echo request")
                        requests += 1
                        send(host, event.peer, data)
                    else:
                        if data != struct.pack("<QQ", len(samples), sent_at):
                            raise RuntimeError("Misdirected reply")
                        samples.append((time.monotonic_ns() - sent_at) / 1e6)
                        sent_at = 0
                        if len(samples) % args.samples == 0:
                            check(lib.rnl_disconnect(host, event.peer, 1))
                            client_peer = None
                elif event.kind == DISCONNECTED:
                    completed[role] += 1
                    count = requests if role == "server" else len(samples)
                    if count != completed[role] * args.samples:
                        raise RuntimeError("Unexpected disconnect")
                    if role == "client" and completed[role] < args.rounds:
                        connect()
                elif event.kind == DENIED:
                    raise RuntimeError("Connection denied")
                else:
                    continue
                deadline = time.monotonic() + 60

            if client_peer is not None and not sent_at and time.monotonic_ns() >= next_send:
                sent_at = time.monotonic_ns()
                next_send = sent_at + 16666667
                send(hosts["client"], client_peer, struct.pack("<QQ", len(samples), sent_at))

        if "client" in hosts:
            if len(samples) != args.samples * args.rounds:
                raise RuntimeError("Unexpected disconnect")
            samples.sort()
            print("Echo count", len(samples), "P99 (ms)", samples[(len(samples)*99+99)//100-1])
        for role, host in hosts.items():
            stats = HostStats()
            check(lib.rnl_host_stats(host, c.byref(stats), c.sizeof(stats)))
            print(role, "received packets", stats.packets)
    finally:
        for host in reversed(list(hosts.values())):
            lib.rnl_host_destroy(host)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library")
    parser.add_argument("--steam", help="Path to the Steamworks client library")
    parser.add_argument("--mock", action="store_true", help="Use two identities from steam_mock.c")
    parser.add_argument("--role", choices=["server", "client"])
    parser.add_argument("--peer", type=int)
    parser.add_argument("--port", type=int, default=19064)
    parser.add_argument("--samples", type=int, default=10)
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--congestion", action="store_true")
    args = parser.parse_args()
    if args.mock:
        if not args.steam or args.role or args.peer:
            parser.error("--mock needs only the test library supplied with --steam")
    elif args.steam or args.role or args.peer:
        if not (args.steam and args.role and args.peer and 0 < args.peer < 2**64):
            parser.error("Provide --steam, --role and the other user's --peer SteamID")
    if min(args.samples, args.rounds) < 1 or not 1 <= args.port <= 65535:
        parser.error("Invalid sample count, round count or port")
    run(args)
