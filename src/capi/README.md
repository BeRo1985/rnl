# RNL C ABI v1

[RNLC.dpr](RNLC.dpr) builds a shared library. [rnl.h](rnl.h) is the complete C99 header.
It also declares C linkage for C++ clients. This interface covers the UDP host, channel and event
operations. The native Pascal API remains available independently.

## Build and test

On Linux with Free Pascal, GNU ld and a C compiler, run these commands from the repository root.

```sh
bash src/capi/build.sh
bash src/tests/capi.sh
```

The build produces `src/capi/build/libRNLC.so`. The linker script puts the Pascal tables that
need address relocation in the GNU RELRO segment. The second command builds and runs an
[independent C loopback client and server](../tests/capi.c) on ports 18931 and 18932.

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
