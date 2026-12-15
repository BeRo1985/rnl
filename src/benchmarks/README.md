# Reliable echo on IPv4 loopback

From the repository root on Linux x86-64, run

```sh
bash src/benchmarks/compare.sh 10000 3 > results.csv
```

The arguments are measured round trips per process and repetitions per library. Dependencies
include Bash, curl, tar, GNU coreutils, Free Pascal, GNU ld, a C/C++17 toolchain, CMake,
OpenSSL development files, Protobuf with protoc, Abseil and the .NET 10 SDK. The script builds
the current RNL shared library in `src/capi/build`. Other sources and build products stay
in a temporary directory. Progress goes to standard error. Each successful run produces
one CSV row on standard output. A failed echo, build error or 90-second process timeout
stops the script. Reduce the sample count on slow systems.

[compare.sh](compare.sh) pins full Git revisions and SHA-256 digests of the four upstream
source archives. To reuse downloaded archives, set `RNL_BENCH_ARCHIVES` to an absolute
directory containing `enet.tar.gz`, `litenet.tar.gz`, `gns.tar.gz` and `yojimbo.tar.gz`.
The same checks apply. The .NET SDK may also require access to its package sources.

## Workload

Each process owns a client and a server. They connect via 127.0.0.1 on UDP port 19063.
Run on an isolated test machine with this port free. Some adapters bind a wildcard socket.
After the handshake, each sample times a reliable ordered 64-byte request through its
matching reply. There is one outstanding request. Both endpoints check all 64 bytes,
including a sequence number. The first 200 round trips warm up the process and are discarded.

* [RNL](../capi/README.md) uses ABI v1 defaults and nonblocking polls.
* [ENet](https://github.com/lsalzman/enet/tree/5a9c537fd464b3c6d3c55e1d3bd47588faf71b42) flushes after every send.
* [LiteNetLib](https://github.com/RevenantX/LiteNetLib/tree/ba757dd805a7b223b5c928c45a21d53ed50923c7) uses manual updates and polling in [.NET Release mode](LiteEcho.cs).
* [GameNetworkingSockets](https://github.com/ValveSoftware/GameNetworkingSockets/tree/27706bd740db333167f4c6b7f7bf7723479f8aaa) uses IP connections and reliable sends with Nagle disabled. ICE is disabled in this build.
* [Yojimbo](https://github.com/mas-bandwidth/yojimbo/tree/5cbbe9497a99e3795dd676e1f64f15a080b1967e) sends packets on each update. Its loopback-only test uses `InsecureConnect` with a zero test key.

[echo.cpp](echo.cpp) contains the four native adapters. All five clients poll continuously.
Encryption, threading, packet pacing, polling APIs and serialization costs vary by library.
This experiment measures the entire local round trip with those settings. It cannot predict
WAN latency, bandwidth, multi-client capacity or behavior under packet loss.

## Local results on 2026-12-15

Linux x86-64, AMD Ryzen 9 5950X, FPC 3.3.1, GCC 16.2.1, .NET SDK 10.0.114.
RNL used the working tree based on `0f5c4f2`. Each column is the median of three independent
nearest-rank quantiles from 10,000 timed echoes each. All entries are **microseconds**.

| Library | P50 | P95 | P99 | P99.9 |
| --- | ---: | ---: | ---: | ---: |
| RNL | 49.724 | 64.172 | 94.238 | 176.655 |
| ENet | 19.036 | 27.121 | 37.160 | 79.601 |
| LiteNetLib | 33.513 | 46.217 | 64.012 | 109.206 |
| GameNetworkingSockets | 64.983 | 2189.759 | 3253.105 | 4978.003 |
| Yojimbo | 57.740 | 70.093 | 93.928 | 166.014 |

Only ten samples exceed the P99.9 rank per run. RNL's three P99.9 values were
176.655, 131.490 and 451.536 µs. Background activity and scheduling can move these tails.
For 60 Hz updates under concurrent file traffic, see the [snapshot profile](../tests/README.md#snapshot-profile).

<details>
<summary>Per-process CSV from the three passes</summary>

```csv
library,samples,median_us,p95_us,p99_us,p999_us
rnl,10000,49.724,68.630,94.238,176.655
enet,10000,19.016,27.121,37.160,79.601
litenet,10000,32.863,46.217,69.151,232.711
gns,10000,66.346,2190.741,3262.692,4978.003
yojimbo,10000,57.850,64.763,85.001,127.111
rnl,10000,49.665,58.140,78.499,131.490
enet,10000,19.036,27.743,34.946,56.938
litenet,10000,33.513,40.647,55.155,87.215
gns,10000,64.983,2189.759,3253.105,5331.322
yojimbo,10000,57.740,79.280,115.138,459.831
rnl,10000,49.845,64.172,100.951,451.536
enet,10000,19.066,26.871,38.914,100.691
litenet,10000,33.944,52.470,64.012,109.206
gns,10000,61.817,2186.563,3252.242,4336.408
yojimbo,10000,57.690,70.093,93.928,166.014
```
</details>
