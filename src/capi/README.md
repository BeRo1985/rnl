# RNL C ABI v1

[RNLC.dpr](RNLC.dpr) builds a shared library. [rnl.h](rnl.h) is the complete C99 header.
It also declares C linkage for C++ clients. The 40 entry points include all 21 previous ABI v1
signatures. Applications supporting older v1 libraries should check for the additional symbols
at load time before calling them.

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

## Local packages

On Linux x86-64, run `bash src/capi/package.sh` from the repository root. The script builds
the shared library, checks the exports, builds local packages, tests consumers in temporary
directories and writes the artifacts and `SHA256SUMS` to `src/capi/build/dist/`. It does not
publish packages. In addition to the native build tools, install zip, unzip, binutils, the
.NET 10 SDK with .NET Standard 2.1 reference assemblies, Rust with Cargo, bindgen CLI, libclang,
Python 3 with build, setuptools, wheel and pip. All package resolution is local.

To include the Delphi DLLs, set absolute paths before running the script. It checks each
architecture and export list with LLVM and generates import libraries with llvm-dlltool.

```sh
RNL_WIN32_DLL="$PWD/src/capi/build/win32/RNLC.dll" \
RNL_WIN64_DLL="$PWD/src/capi/build/win64/RNLC.dll" bash src/capi/package.sh
cd src/capi/build/dist
sha256sum -c SHA256SUMS
```

| Artifact | Use |
| --- | --- |
| `rnl-native-0.1.0-*.zip` | Header, license and shared library. Windows archives include `RNLC.lib` and `RNLC.def`. |
| `Rosseaux.RNL.0.1.0.nupkg` | Add the output directory as a local NuGet source. `Rosseaux.RNL.Native` exposes the C API and includes the packaged runtimes. |
| `rnl-sys-0.1.0.crate` | Extract the archive and use a Cargo path dependency. Set `RNL_LIB_DIR` to the extracted native library directory and make that library available to the OS loader. |
| `rosseaux_rnl-0.1.0-py3-none-linux_x86_64.whl` | Install the local wheel with pip. It bundles the Linux library. Import `lib` and the ctypes structures from `rosseaux_rnl`. |

These are low-level bindings. Keep the owner and any callback objects alive for as long as
the library can call them. The optional Steam runtime is supplied by the application.

## Transports

| Constructor | Selection | Address family at start |
| --- | --- | --- |
| `rnl_host_create(channels)` | UDP | 4, 6 or 0 for both |
| `rnl_host_create_ex(channels, transport, library, initialize_steam)` | `RNL_UDP`, `RNL_STEAM` or `RNL_COMPOSITE` | Composite supports 0, 4 and 6. Steam alone uses virtual addresses with 0 or 6. |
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

## Configuration and errors

After a failed constructor, `RNL_ERROR` or `RNL_REJECTED`, copy `rnl_last_error()` on the calling
thread. It returns a borrowed UTF-8 string of up to 511 bytes. A later error on that thread can
overwrite it. Successful calls preserve the last diagnostic.

Read the current configuration before changing it. The library validates the whole record
before applying edits. The following example changes a two-channel host before binding it.

```c
int setup(rnl_host *host) {
    rnl_host_config cfg;
    if (rnl_host_get_config(host, &cfg, sizeof cfg) != RNL_OK) return RNL_ERROR;
    cfg.channels = 2;
    cfg.kinds[0] = RNL_RELIABLE_ORDERED;
    cfg.kinds[1] = RNL_UNRELIABLE_ORDERED;
    cfg.datagram_acks = RNL_ALLOWED;
    cfg.max_peers = 32;
    cfg.unreliable_age_ms = 80;
    cfg.outgoing_bps = 2000000;
    return rnl_host_configure(host, &cfg, sizeof cfg);
}
```

`rnl_host_config` occupies 336 bytes. The fixed table holds all 32 channel kinds. The first
`channels` entries are active. The getter works before and after start. The setter accepts
the exact size before start. Both endpoints must agree on protocol ID, channel layout and
compression. Boolean fields take 0 or 1. Durations ending in `_ms` use milliseconds, bandwidth
uses bits per second and sizes use bytes. The getter reports the effective window sizes after
RNL rounds up to powers of two. Use `rnl_host_bandwidth` for live rate changes.

* `rnl_host_add_address` restricts the bind set to named interfaces. Port zero inherits the
  host port. `rnl_host_add_relay` adds a host to the relay rate limiter.
* `rnl_host_identity` imports a 32-byte Ed25519 seed and derives the public key.
  `rnl_host_public_key` copies that key. `rnl_host_certificate` accepts RNL's native 104-byte
  certificate. `rnl_host_add_authority` takes its issuer's 32-byte public key. Configure transcript
  binding when using certificates. Use `rnl_host_time` with trusted Unix seconds and refresh
  it during service. `current_time_minutes` counts minutes since 2026-01-01 UTC. Zero denotes
  an unavailable clock, which causes verification of time-limited certificates to fail.
* `rnl_host_validator` installs a synchronous callback per token kind before start. Return
  exactly 1 to accept a 128-byte token. A null callback disables that check. `rnl_connect_ex`
  copies optional connection and authentication tokens, a pinned responder public key and an
  expected certificate subject. All four buffers have the fixed sizes in the header.
* `rnl_dispatch` calls a handler for a single event and returns the same status as `rnl_poll`.
  Callback arguments are borrowed. Avoid nested service, destruction or throwing across the C
  boundary. `rnl_host_flush` runs one nonblocking service iteration. For interruptible hosts
  another thread may call `rnl_host_interrupt` while the owner guarantees the host stays alive.
* `rnl_peer_weight` sets a weight from 1 to 65535. `rnl_channel_configure` controls scheduling,
  queue limits, replacement and message age. `rnl_channel_stats` fills a 72-byte snapshot with
  effective settings, queue counters and the unfragmented payload limit.
* `rnl_sendv` copies 1 to 65535 buffer slices into one message. The total must be nonzero.
  The queue accepts or rejects the complete message. The caller retains all input buffers.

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
