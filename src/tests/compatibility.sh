#!/usr/bin/env bash
# Builds one endpoint from an archived revision and the other from the working tree.
set -euo pipefail
cd "$(dirname "$0")/../.."
revision=${1:-b161e57}
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/legacy" "$work/current"
git archive "$revision" src/RNL.pas | tar -xf - -C "$work/legacy"
fpc -B -Mdelphi -O2 -v0 -dRNL_LEGACY -Fu"$work/legacy/src" -FU"$work/legacy" \
    -o"$work/legacy/probe" src/tests/RNLCompatibility.dpr
fpc -B -Mdelphi -O2 -v0 -Fu./src -FU"$work/current" -o"$work/current/probe" src/tests/RNLCompatibility.dpr

probe_pair() {
    "$work/$1/probe" server "$3" &
    local server_pid=$!
    local result=0
    "$work/$2/probe" client "$3" || result=1
    wait "$server_pid" || result=1
    if (( result )); then
        echo "Failed with $1 server, $2 client, $3" >&2
        return 1
    fi
    echo "Passed with $1 server, $2 client, $3"
}
for mode in original binding; do
    probe_pair legacy current "$mode"
    probe_pair current legacy "$mode"
done
