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
  The `gns` run calls `FlushMessagesOnConnection` after every request and every reply and checks
  the result. The same executable runs a second time as `gns-no-flush` with that call omitted.
* [Yojimbo](https://github.com/mas-bandwidth/yojimbo/tree/5cbbe9497a99e3795dd676e1f64f15a080b1967e) sends packets on each update. Its loopback-only test uses `InsecureConnect` with a zero test key.

[echo.cpp](echo.cpp) contains the four native adapters. All five clients poll continuously.
Encryption, threading, packet pacing, polling APIs and serialization costs vary by library.
This experiment measures the entire local round trip with those settings. It cannot predict
WAN latency, bandwidth, multi-client capacity or behavior under packet loss.

## Local results on 2026-12-15

Linux x86-64, AMD Ryzen 9 5950X, FPC 3.3.1, GCC 16.2.1, .NET SDK 10.0.114.
RNL used the working tree based on `7fe4127`. Each column is the median of three independent
nearest-rank quantiles from 10,000 timed echoes each. All entries are **microseconds**.

| Library | P50 | P95 | P99 | P99.9 |
| --- | ---: | ---: | ---: | ---: |
| RNL | 49.744 | 58.602 | 77.106 | 163.209 |
| ENet | 19.237 | 27.953 | 35.337 | 59.633 |
| LiteNetLib | 33.574 | 41.038 | 51.818 | 119.256 |
| GameNetworkingSockets, flush | 67.528 | 2192.985 | 3257.933 | 5365.918 |
| GameNetworkingSockets, no flush | 78.068 | 2208.655 | 3296.998 | 5413.518 |
| Yojimbo | 58.391 | 80.833 | 109.107 | 204.618 |

GNS P95 remained near 2.2 ms in both runs. These results do not isolate the cause. The adapters
run sequentially in a fixed order and share the machine with other processes. Only ten samples
exceed the P99.9 rank per run. RNL's P99.9 values were 163.209, 111.131 and 180.872 µs.
For 60 Hz updates under concurrent file traffic, see the [snapshot profile](../tests/README.md#snapshot-profile).

<details>
<summary>Per-process CSV from the three passes</summary>

```csv
library,samples,median_us,p95_us,p99_us,p999_us
rnl,10000,49.724,58.602,77.106,163.209
enet,10000,18.966,23.795,29.506,51.177
litenet,10000,33.063,40.958,49.393,119.256
gns,10000,66.516,2192.985,3257.933,5365.918
gns-no-flush,10000,70.634,2192.885,3264.706,5367.671
yojimbo,10000,58.391,80.833,109.107,162.919
rnl,10000,49.744,58.131,72.928,111.131
enet,10000,19.237,27.953,42.230,66.536
litenet,10000,33.574,41.038,51.818,98.116
gns,10000,67.528,2190.030,3254.517,4338.621
gns-no-flush,10000,78.068,2208.655,3296.998,5420.511
yojimbo,10000,57.769,77.347,93.347,204.618
rnl,10000,50.305,73.419,87.566,180.872
enet,10000,19.888,29.286,35.337,59.633
litenet,10000,37.711,61.216,86.134,264.552
gns,10000,102.554,2267.327,3809.198,5615.060
gns-no-flush,10000,90.983,2229.215,3324.710,5413.518
yojimbo,10000,58.661,87.826,151.407,1172.582
```
</details>
