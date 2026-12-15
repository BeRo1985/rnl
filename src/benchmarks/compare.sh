#!/usr/bin/env bash
# Builds fixed source snapshots in an isolated directory and prints one CSV row per run.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
samples=${1:-10000}
runs=${2:-3}
[[ $samples =~ ^[1-9][0-9]{0,6}$ && $runs =~ ^[1-9][0-9]{0,2}$ ]] && ((samples<=1000000)) || exit 2
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"

fetch_snapshot() {
    local name=$1 repo=$2 rev=$3 hash=$4
    if [[ -n ${RNL_BENCH_ARCHIVES:-} ]]; then
        cp "$RNL_BENCH_ARCHIVES/$name.tar.gz" .
    else
        curl -fsSL --retry 2 "https://codeload.github.com/$repo/tar.gz/$rev" -o "$name.tar.gz"
    fi
    echo "$hash  $name.tar.gz" | sha256sum --check >&2
    mkdir "$name"
    tar -xzf "$name.tar.gz" --strip-components=1 -C "$name"
}
fetch_snapshot enet lsalzman/enet 5a9c537fd464b3c6d3c55e1d3bd47588faf71b42 \
    537d42f31b0c0d27f5a9635f6c224f2451c1c1484bfde50e94c884e96181c290
fetch_snapshot litenet RevenantX/LiteNetLib ba757dd805a7b223b5c928c45a21d53ed50923c7 \
    934dccb4783e81235c09ed56214e8ece9ea08c7121ffd28ca57cb0d28b42e5f0
fetch_snapshot gns ValveSoftware/GameNetworkingSockets 27706bd740db333167f4c6b7f7bf7723479f8aaa \
    5067eab29ae83b15d4c4af332955cef5fbc91d4e72b09dbe7329ce8553aea247
fetch_snapshot yojimbo mas-bandwidth/yojimbo 5cbbe9497a99e3795dd676e1f64f15a080b1967e \
    4da997876d0516891771d8dc8527495122ff4ea8f2423d09c0760950948cae6e

{
    bash "$here/../capi/build.sh" -v0
    cmake -S enet -B enet-build -DCMAKE_BUILD_TYPE=Release -DCMAKE_POLICY_VERSION_MINIMUM=3.5
    cmake -S gns -B gns-build -DCMAKE_BUILD_TYPE=Release -DBUILD_STATIC_LIB=OFF -DBUILD_SHARED_LIB=ON -DENABLE_ICE=OFF
    cmake -S yojimbo -B yojimbo-build -DCMAKE_BUILD_TYPE=Release -DYOJIMBO_BUILD_TESTS=OFF -DYOJIMBO_INSTALL=OFF
    cmake --build enet-build --parallel 4 --target enet
    cmake --build gns-build --parallel 4 --target GameNetworkingSockets
    cmake --build yojimbo-build --parallel 4 --target yojimbo
    cxx=(c++ -std=c++17 -O3 -DNDEBUG "$here/echo.cpp")
    "${cxx[@]}" -DBENCH_RNL -L"$here/../capi/build" -Wl,-rpath,"$here/../capi/build" -lRNLC -o rnl-echo
    "${cxx[@]}" -DBENCH_ENET -Ienet/include enet-build/libenet.a -o enet-echo
    "${cxx[@]}" -DBENCH_GNS -Igns/include -Lgns-build/bin -Wl,-rpath,"$PWD/gns-build/bin" -lGameNetworkingSockets -o gns-echo
    "${cxx[@]}" -DBENCH_YOJIMBO -Iyojimbo/{include,sodium,tlsf,netcode,reliable,serialize} yojimbo-build/libyojimbo.a -o yojimbo-echo
    export DOTNET_CLI_HOME="$PWD/dotnet-home" DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
    dotnet build "$here/LiteEcho.csproj" --artifacts-path "$PWD/dotnet-out" -p:LiteNetRoot="$PWD/litenet" -c Release -o "$PWD/lite-build" -p:NuGetAudit=false
} >&2

echo 'library,samples,median_us,p95_us,p99_us,p999_us'
for ((pass=1;pass<=runs;pass++)); do
    for target in rnl enet litenet gns gns-no-flush yojimbo; do
        if [[ $target == litenet ]]; then
            timeout 90 dotnet lite-build/LiteEcho.dll "$samples"
        else
            timeout 90 "./${target%-no-flush}-echo" "$target" "$samples"
        fi
    done
done
