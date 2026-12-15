# RNL C ABI v1

[RNLC.dpr](RNLC.dpr) builds a shared library. [rnl.h](rnl.h) is the complete C99 header.
It also declares C linkage for C++ clients. The original 13 entry points retain their ABI v1
signatures. The eight transport and statistics functions are additive. Applications supporting
older v1 libraries should check for the new symbols at load time before calling them.

## Build and test

On Linux with Free Pascal, GNU ld and a C compiler, run these commands from the repository root.

```sh
bash src/capi/build.sh
bash src/tests/capi.sh
```

The build produces `src/capi/build/libRNLC.so`. The linker script puts the Pascal tables that
need address relocation in the GNU RELRO segment. The second command builds and runs an
[independent C loopback client and server](../tests/capi.c) on ports 18931 and 18932, then
repeats the exchange with a composite server and a simulated Steam client.
With a full Git checkout, `bash src/tests/capi.sh 0f5c4f2` also builds the original C caller
with its matching header and runs it against the current shared library.
[C#, Rust and Python examples](../../examples/bindings/README.md) use the same library.

For Delphi 12, run the following in a RAD Studio command prompt from `src\capi`.

```bat
mkdir build\win32
mkdir build\win64
dcc32 -B -NSSystem;Winapi;System.Win -U.. -N0build\win32 -Ebuild\win32 RNLC.dpr
dcc64 -B -NSSystem;Winapi;System.Win -U.. -N0build\win64 -Ebuild\win64 RNLC.dpr
```

Link against the matching architecture's DLL using its named exports. All calls use the C
calling convention. Public arguments are opaque pointers, fixed-width integers and byte buffers.
The layout of `rnl_event` is four consecutive 32-bit unsigned integers. An incompatible change
requires a new ABI version. Check `rnl_abi_version() == RNL_ABI_VERSION` when loading a library.

## Transports

| Constructor | Selection | Address family at start |
| --- | --- | --- |
| `rnl_host_create(channels)` | UDP | 4, 6 or 0 for both |
| `rnl_host_create_ex(channels, transport, library, initialize_steam)` | `RNL_UDP`, `RNL_STEAM` or `RNL_COMPOSITE` | Steam needs 0 for automatic selection or 6 for IPv6 |
| `rnl_host_create_turn(channels, transport, server, port, user, password, pin, pin_size)` | `RNL_TURN_UDP`, `RNL_TURN_TCP`, `RNL_TURN_DTLS` or `RNL_TURN_TLS` | 0 selects the resolved relay family, 4 or 6 must match |

Use a trusted absolute UTF-8 Steam library path or pass NULL for the library beside the executable.
Pass 0 to use the application's existing Steam client. Pass 1 for a standalone client and call
`rnl_steam_callbacks` from its main loop. Destroy dependent hosts before the initializing host.
`rnl_steam_id` returns the local SteamID64 or zero if unavailable. Call
`rnl_steam_allow(host, remote_id, 1)` on each side before calling
`rnl_connect_steam(host, remote_id, port)` on the client. A successful connect returns a local
peer ID. Use 0 as the last argument to `rnl_steam_allow` to revoke access on leave.

TURN copies credentials and resolves the server at construction. For DTLS or TLS pass the
32 raw bytes of the SHA-256 digest of the expected DER leaf certificate, with `pin_size = 32`.
Pass NULL and zero for UDP or TCP. The relay allocation takes place during `rnl_host_start`.
Failure returns `RNL_ERROR`. All C relay modes require a successful allocation.

## Statistics

```c
rnl_host_snapshot traffic;
rnl_peer_snapshot path;
if (rnl_host_stats(host, &traffic, sizeof traffic) == RNL_OK &&
    rnl_peer_stats(host, peer, &path, sizeof path) == RNL_OK) {
    /* The caller can retain both copies across polls. */
}
```

The host must be started and the peer ID must still be valid. A short buffer returns
`RNL_ERROR`. The current layouts occupy 48 and 56 bytes respectively on both 32- and 64-bit
targets. Fields ending in `_bps` are bits per second. Delivery rate is in bytes per second,
RTT and queuing delay in milliseconds. Use `extensions` to interpret datagram counters.
`steam_id` is zero for IP peers. The port is the host's configured port.

## Host lifetime

1. Create a host with `rnl_host_create` and 1 to 32 channels. A null result means failure.
   Serialize calls on each host. Create and destroy hosts on one thread.
2. Set the same channel layout on both endpoints with `rnl_host_channel`. Optional
   `rnl_host_modes` arguments select transcript binding, datagram feedback, reliable sequencing
   and congestion control. The first three take `RNL_OFF`, `RNL_ALLOWED` or `RNL_REQUIRED`.
   Congestion control takes zero or one. All four default to zero.
3. Start the host with a UDP port and family 4, 6 or 0 for dual stack. Servers start listening
   immediately. Clients call `rnl_connect` with a null-terminated hostname or IP address and port.
   A nonnegative return is the local peer ID. Zero is valid. Wait for `RNL_CONNECTED` on both hosts.
4. Poll regularly even if there is nothing to send. `rnl_poll` returns 1 for an event, 0 for no
   event, and -1 for an error. For `RNL_RECEIVED`, consume or copy `event.size` bytes from
   `rnl_event_data` before the next poll on that host. Never free the returned pointer.
5. For a connected peer, `rnl_peer_extensions` returns the negotiated bitmask. Configure local
   limits with `rnl_channel_configure` if needed. The weight must be positive. Zero limits are
   unlimited. See the [transport options](../../README.md#transport-options) for details.
6. `rnl_send` copies the data on success. A full queue or oversize message returns
   `RNL_REJECTED`. Invalid arguments return `RNL_ERROR`. Pascal exceptions are contained by
   the library. All pointers and buffer lengths must be valid.
7. For a graceful close call `rnl_disconnect` with the delayed flag set and keep polling.
   Discard the peer ID on `RNL_DISCONNECTED` or `RNL_DENIED`. IDs may be reused. Release
   each host exactly once with `rnl_host_destroy`.
