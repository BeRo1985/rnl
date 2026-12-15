# RNL echo examples

[Echo.cs](Echo.cs), [echo.rs](echo.rs) and [echo.py](echo.py) call the [C ABI](../../src/capi/README.md)
directly. The defaults run both ends of a binary echo over IPv4 loopback. Each example polls
both hosts, checks the payload and frees the handles. The receive buffer belongs to RNL until
the next poll on the same host. C# and Python make a copy. Rust finishes the borrow before polling.

From the repository root on Linux with Free Pascal, a C compiler, Mono with mcs, Rust 2021
and Python 3.8 or later, run

```sh
bash src/tests/bindings.sh
```

This builds the shared library and runs all three examples, followed by two sessions between
simulated Steam identities. It uses ports 19064 through 19066. The Steam test loads only
the mock built from [steam_mock.c](../../src/tests/steam_mock.c).

## Two-account Steam test

Each machine needs its own logged-in Steam user, the same authorized application context,
a matching Steamworks client library and the current RNLC shared library. Both participants
must agree to the test. Use trusted absolute library paths and the other user's SteamID64.
Set `RNLC` and `STEAM_API` to the library paths on each machine. Start the server first.

```sh
python3 examples/bindings/echo.py "$RNLC" --steam "$STEAM_API" --role server \
    --peer "$CLIENT_STEAM_ID" --rounds 2 --samples 600
```

Start the other participant within 60 seconds.

```sh
python3 examples/bindings/echo.py "$RNLC" --steam "$STEAM_API" --role client \
    --peer "$SERVER_STEAM_ID" --rounds 2 --samples 600
```

Each side admits only the specified ID and services Steam callbacks. Both require transcript
binding and datagram feedback. The client sends numbered 16-byte payloads with one echo in
flight, at most 60 per second. It disconnects after each round and reconnects for the next.
Check for 1,200 verified replies, a client P99 in milliseconds and counters on both ends.
An early disconnect, bad payload or 60 seconds without progress fails the run.

Repeat with `--congestion` on both sides to measure the effect of enabling RNL congestion
control. Record the route separately with Steam's diagnostics when comparing a direct path
to a relayed one. The example exercises RNL reconnects over Steam. Steam chooses its route
and may reuse the underlying session. The local mock exercises the API without contacting Steam
and provides no evidence about Internet connectivity or relay latency.
