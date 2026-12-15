#!/usr/bin/env bash
# Each example owns both endpoints. Steam calls go only to the local test library.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
bash src/capi/build.sh -v0
export LD_LIBRARY_PATH="$PWD/src/capi/build${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
cc -std=c11 -Wall -Wextra -Werror -fPIC -shared src/tests/steam_mock.c -o "$work/mock.so"
mcs -warnaserror -out:"$work/Echo.exe" examples/bindings/Echo.cs
mono "$work/Echo.exe"
rustc --edition=2021 -D warnings -L native=src/capi/build examples/bindings/echo.rs -o "$work/echo"
"$work/echo"
python3 examples/bindings/echo.py src/capi/build/libRNLC.so
python3 examples/bindings/echo.py src/capi/build/libRNLC.so --steam "$work/mock.so" --mock --congestion
