#!/usr/bin/env bash
# A C99 consumer linked against the same public header and shared object as an application.
set -euo pipefail
cd "$(dirname "$0")/../capi"
bash build.sh
cc -std=c99 -pedantic -Wall -Wextra -Werror ../tests/capi.c -Lbuild \
   -Wl,-rpath,"$PWD/build" -lRNLC -o build/capi
build/capi
