#!/usr/bin/env bash
# OpenSSL verifies the server identity and exchanges application data over IPv4 loopback.
set -euo pipefail

cd "$(dirname "$0")/../../examples/dtlsserver"
work=$(mktemp -d)
server=
cleanup() {
    if [[ -n "$server" ]]; then
        kill "$server" 2>/dev/null || true
        wait "$server" 2>/dev/null || true
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT

fpc -Mdelphi -O2 -Fu../../src -FU"$work" -FE"$work" dtlsserver.dpr >"$work/build.log" || {
    cat "$work/build.log"
    exit 1
}
cd "$work"
umask 077
openssl s_client -help >options 2>&1

# Every request needs a verified cookie retry, an authenticated echo and a clean shutdown.
exchange() {
    echo "Testing $curve with $*"
    printf 'echo over DTLS\n' |
        timeout 10 openssl s_client -quiet -ign_eof -connect "127.0.0.1:$port" -servername localhost \
            -CAfile cert.pem -verify_hostname localhost -verify_return_error -msg -msgfile handshake \
            "$@" >response || {
        cat handshake
        exit 1
    }
    grep -qx 'echo over DTLS' response
    [[ $(grep -c 'ClientHello' handshake) == 2 ]]
}

for curve in prime256v1 secp384r1; do
    # The larger certificate forces fragmentation of the Certificate handshake message.
    names=DNS:localhost
    if [[ $curve == secp384r1 ]]; then
        names+=$(printf ',DNS:host-%03d.example.test' {1..64})
    fi
    openssl req -x509 -newkey ec -pkeyopt "ec_paramgen_curve:$curve" -nodes -days 1 \
        -subj /CN=localhost -addext "subjectAltName=$names" -keyout key.pem -out cert.pem
    if [[ $curve == secp384r1 ]]; then
        [[ $(openssl x509 -in cert.pem -outform DER | wc -c) -gt 1200 ]]
    fi
    count=1
    if grep -q -- '-dtls1_3' options; then
        count=3
    fi

    # Port zero keeps concurrent test runs independent.
    : >address
    ./dtlsserver cert.pem key.pem 0 "$count" >address &
    server=$!
    for _ in {1..100}; do
        if grep -q '^dtls://localhost:[0-9]*/$' address; then
            break
        fi
        sleep 0.05
    done
    url=$(cat address)
    port=${url#dtls://localhost:}
    port=${port%/}
    [[ $port =~ ^[0-9]+$ ]]

    exchange -dtls1_2 -cipher ECDHE-ECDSA-CHACHA20-POLY1305
    if [[ $count == 3 ]]; then
        exchange -dtls1_3 -groups X25519 -ciphersuites TLS_CHACHA20_POLY1305_SHA256
        exchange -dtls1_3 -groups P-256 -ciphersuites TLS_CHACHA20_POLY1305_SHA256
    else
        echo 'Skipping DTLS 1.3, this OpenSSL client lacks -dtls1_3'
    fi
    wait "$server"
    server=
done
echo 'DTLS interoperability checks passed'
