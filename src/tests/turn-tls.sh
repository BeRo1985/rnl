#!/usr/bin/env bash
# A private, temporary loopback relay with independent TLS and TURN implementations.
set -euo pipefail
cd "$(dirname "$0")"
work=$(mktemp -d)
port=${RNL_TURN_TEST_PORT:-34891}
cleanup() {
    if [[ -n ${relay:-} ]]; then
        kill "$relay" 2>/dev/null || true
        wait "$relay" || true
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
fpc -B -Mdelphi -O2 -v0 -Fu.. -FU"$work" -o"$work/probe" RNLTurnTLS.dpr
bash ../capi/build.sh -v0
cc -std=c99 -pedantic -Wall -Wextra -Werror capi.c -L../capi/build \
    -Wl,-rpath,"$PWD/../capi/build" -lRNLC -o "$work/capi"
cd "$work"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout key.pem -out cert.pem
openssl x509 -in cert.pem -outform DER -out cert.der
openssl dgst -sha256 -binary -out pin.bin cert.der
options=()
help=$(turnserver -h 2>&1 || true)
if grep -q -- '--no-dtls' <<< "$help"; then options+=(--no-dtls); fi
if grep -q -- '--no-cli' <<< "$help"; then options+=(--no-cli); fi
turnserver -n -L 127.0.0.1 -E 127.0.0.1 -m 1 --allow-loopback-peers --no-multicast-peers \
    --no-udp --no-tcp "${options[@]}" --no-tcp-relay --tls-listening-port="$port" \
    --cert="$work/cert.pem" --pkey="$work/key.pem" --pidfile="$work/relay.pid" \
    --userdb="$work/db" --log-file=stdout -a -u rnl:test-only -r localhost >relay.log 2>&1 &
relay=$!
for _ in {1..50}; do
    kill -0 "$relay" 2>/dev/null || { head -10 relay.log; exit 1; }
    if openssl s_client -connect "127.0.0.1:$port" -tls1_3 -CAfile cert.pem \
        -verify_return_error </dev/null >/dev/null 2>&1; then break; fi
    sleep 0.1
done
if ! timeout 20 ./probe "$port" cert.der || ! timeout 30 ./capi "$port" pin.bin; then
    tail -14 relay.log
    exit 1
fi
