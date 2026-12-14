#!/usr/bin/env bash
# Builds an isolated PIC copy of the transport unit for the shared library.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build/units
options=(-B -Mdelphi -Cg -O2 -Fu.. -FUbuild/units -FEbuild)
if [[ $(uname -s) == Linux ]]; then
    options+=("-Fl$(dirname "$(cc -print-file-name=crtbeginS.o)")"
              -k-Tlinux-relro.ld -k-z -krelro -k-z -know -k-z -ktext)
fi
fpc "${options[@]}" "$@" RNLC.dpr
