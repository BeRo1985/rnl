#!/usr/bin/env bash
# A loopback-only interoperability check for the HTTPS example. The certificates and keys
# are generated for this run, and the clients verify the name and chain on every request.
set -euo pipefail

cd "$(dirname "$0")/../../examples/httpsserver"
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

fpc -Mdelphi -O2 -Fu../../src -FU"$work" -FE"$work" httpsserver.dpr >"$work/build.log" || {
    cat "$work/build.log"
    exit 1
}
cd "$work"
umask 077

# The two generated keys exercise the unencrypted PKCS #8 and SEC 1 readers.
for curve in prime256v1 secp384r1; do
    openssl req -x509 -newkey ec -pkeyopt "ec_paramgen_curve:$curve" -nodes -days 1 \
        -subj /CN=localhost -addext subjectAltName=DNS:localhost \
        -keyout "$curve.key" -out "$curve.pem"
done
openssl ec -in secp384r1.key -out sec1.key

# The client trusts only the root. The server must include the intermediate after the leaf.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj '/CN=Test root' -addext basicConstraints=critical,CA:TRUE -keyout root.key -out root.pem
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -subj '/CN=Test intermediate' -keyout issuer.key -out issuer.csr
printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n' >issuer.ext
openssl x509 -req -in issuer.csr -CA root.pem -CAkey root.key -set_serial 2 -days 1 \
    -extfile issuer.ext -out issuer.pem
openssl req -new -key prime256v1.key -subj /CN=localhost -out leaf.csr
printf 'subjectAltName=DNS:localhost\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n' >leaf.ext
openssl x509 -req -in leaf.csr -CA issuer.pem -CAkey issuer.key -set_serial 3 -days 1 \
    -extfile leaf.ext -out leaf.pem
cat leaf.pem issuer.pem >fullchain.pem

# Invalid credentials must stop startup before the listener opens.
if timeout 5 ./httpsserver prime256v1.pem sec1.key 0 1 >mismatch.log 2>&1; then
    exit 1
fi
grep -q 'Invalid TLS private key length' mismatch.log

# Port zero avoids collisions with other test runs.
start_listener() {
    cert=$1
    shift
    : >address
    ./httpsserver "$@" >address &
    server=$!
    for _ in {1..100}; do
        if grep -q '^https://localhost:[0-9]*/$' address 2>/dev/null; then
            break
        fi
        sleep 0.05
    done
    url=$(grep '^https://localhost:[0-9]*/$' address)
    port=${url#https://localhost:}
    port=${port%/}
    [[ $port =~ ^[0-9]+$ ]]
}

# Each request needs the HTTP response and a clean TLS shutdown.
request() {
    printf 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' |
        timeout 15 openssl s_client -connect "127.0.0.1:$port" -tls1_3 -quiet -ign_eof \
            -CAfile "$cert" -verify_hostname localhost -verify_return_error "$@" >response
    grep -q '^HTTP/1.1 200 OK' response
    grep -qx '{"status":"ok"}' response
}

# A failed handshake must leave the listener usable for the next client.
reject() {
    if timeout 15 openssl s_client -connect "127.0.0.1:$port" -brief "$@" </dev/null >rejected 2>&1; then
        exit 1
    fi
    grep -qi 'alert' rejected
}

start_listener root.pem fullchain.pem prime256v1.key 0 6
reject -tls1_2
reject -tls1_3 -alpn h2
reject -tls1_3 -sigalgs rsa_pss_rsae_sha256
request -servername localhost -alpn h2,http/1.1 -groups X25519 -ciphersuites TLS_AES_128_GCM_SHA256
request -noservername -no_middlebox -groups P-256 -ciphersuites TLS_CHACHA20_POLY1305_SHA256
curl -4 --noproxy '*' --max-time 15 --fail --silent --show-error --cacert "$cert" "$url" |
    grep -qx '{"status":"ok"}'
wait "$server"
server=

# P-384 is supported for signatures. A P-384-only initial share requires a retry for X25519.
start_listener secp384r1.pem secp384r1.pem sec1.key 0 2
request -servername localhost -groups P-384:X25519 -ciphersuites TLS_AES_256_GCM_SHA384 -msg -msgfile handshake
[[ $(grep -c 'ClientHello' handshake) == 2 ]]
request -servername localhost -groups X25519 -ciphersuites TLS_AES_128_GCM_SHA256
wait "$server"
server=

# RNL creates this identity. OpenSSL checks the signature, names and digest independently.
start_listener generated.pem --self-signed 0 2
sed -n '/^-----BEGIN CERTIFICATE-----$/,/^-----END CERTIFICATE-----$/p' address >"$cert"
if grep -q 'PRIVATE KEY' address; then exit 1; fi
digest=$(openssl x509 -in "$cert" -noout -sha256 -fingerprint | cut -d= -f2)
grep -Fxq "SHA-256 $digest" address
openssl verify -check_ss_sig -purpose sslserver -CAfile "$cert" -verify_hostname localhost "$cert"
openssl verify -check_ss_sig -purpose sslserver -CAfile "$cert" -verify_ip ::1 "$cert"
if openssl verify -CAfile "$cert" -verify_ip 127.0.0.2 "$cert" >rejected 2>&1; then exit 1; fi
request -servername localhost
curl -4 --noproxy '*' --max-time 15 --fail --silent --show-error --cacert "$cert" "https://127.0.0.1:$port/" |
    grep -qx '{"status":"ok"}'
wait "$server"
server=
echo 'HTTPS interoperability checks passed'
