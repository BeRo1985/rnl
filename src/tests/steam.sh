#!/usr/bin/env bash
# The mock has an explicit path and never replaces an installed Steam library.
set -euo pipefail
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cc -std=c11 -O2 -Wall -Wextra -Werror -fPIC -shared steam_mock.c -o "$work/mock.so"
fpc -B -Mdelphi -O1 -g -gl -Ci -Co -CR -Sa -v0 -Fu.. -FU"$work" -o"$work/probe" RNLSteamTests.dpr
"$work/probe" "$work/mock.so"
