#!/usr/bin/env bash
# A C99 consumer linked against the same public header and shared object as an application.
set -euo pipefail
cd "$(dirname "$0")/../capi"
bash build.sh
cc -std=c99 -pedantic -Wall -Wextra -Werror ../tests/capi.c -Lbuild \
   -Wl,-rpath,"$PWD/build" -lRNLC -o build/capi
build/capi
cc -std=c11 -Wall -Wextra -Werror -fPIC -shared ../tests/steam_mock.c -o build/mock.so
build/capi "$PWD/build/mock.so"
RNL_TEST_IPV4_ONLY=1 build/capi "$PWD/build/mock.so"

# Optional check with an unmodified caller and header from the original ABI v1.
if [[ -n ${1:-} ]]; then
    work=$(mktemp -d)
    trap 'rm -rf -- "$work"' EXIT
    git -C ../.. archive "$1" src/tests/capi.c src/capi/rnl.h | tar -xf - -C "$work"
    cc -std=c99 -pedantic -Wall -Wextra -Werror "$work/src/tests/capi.c" -Lbuild \
       -Wl,-rpath,"$PWD/build" -lRNLC -o "$work/legacy"
    "$work/legacy"
fi
