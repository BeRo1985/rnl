/* Copyright (C) 2026 Benjamin Rosseaux. Distributed under the zlib license in RNLC.dpr. */
/* Binary loopback test built as an independent C consumer. */
#include "../capi/rnl.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* turn-tls.sh supplies the relay port and the SHA-256 digest of its generated certificate. */
static int test_relay(uint32_t port, const char *path) {
    unsigned char pin[32];
    FILE *file = fopen(path, "rb");
    assert(file && fread(pin, 1, sizeof pin, file) == sizeof pin);
    fclose(file);
    for (int bad = 0; bad <= 1; ++bad) {
        rnl_host *host = rnl_host_create_turn(1, RNL_TURN_TLS, "127.0.0.1", port,
                                               "rnl", "test-only", pin, sizeof pin);
        assert(host);
        assert(rnl_host_start(host, 0, 6) == RNL_ERROR);
        assert(rnl_host_start(host, 0, 0) == (bad ? RNL_ERROR : RNL_OK));
        assert(rnl_host_destroy(host) == RNL_OK);
        pin[0] ^= 1;
    }
    puts("RNL C ABI TURN/TLS passed");
    return 0;
}

int main(int argc, char **argv) {
    const unsigned char message[] = {0, 0x80, 0xff, 42};
    rnl_event event;
    rnl_host_snapshot hs;
    rnl_peer_snapshot ps;
    int steam = argc == 2;
    rnl_host *hosts[2];
    int32_t peer = -1;
    int connected[2] = {0, 0};
    int received = 0;
    assert(rnl_abi_version() == RNL_ABI_VERSION);
    if (argc == 3) return test_relay((uint32_t)strtoul(argv[1], NULL, 10), argv[2]);
    assert(!rnl_host_create(0));
    assert(!rnl_host_create_ex(1, 123, NULL, 0));
    assert(!rnl_host_create_turn(1, RNL_TURN_TLS, "127.0.0.1", 443, "user", "pwd", NULL, 0));
    assert(sizeof hs == 48 && sizeof ps == 56);
    for (unsigned i = 0; i < 2; ++i) {
        hosts[i] = steam ? rnl_host_create_ex(1, i ? RNL_STEAM : RNL_COMPOSITE, argv[1], !i)
                         : (i ? rnl_host_create(1) : rnl_host_create_ex(1, RNL_UDP, NULL, 0));
        assert(hosts[i]);
        assert(rnl_host_channel(hosts[i], 0, RNL_RELIABLE_SEQUENCED) == RNL_OK);
        assert(rnl_host_modes(hosts[i], RNL_REQUIRED, RNL_REQUIRED, RNL_REQUIRED, 1) == RNL_OK);
        assert(rnl_host_stats(hosts[i], &hs, sizeof hs) == RNL_ERROR);
        assert(rnl_host_start(hosts[i], 18931 + i, steam ? 0 : 4) == RNL_OK);
        assert(rnl_host_stats(hosts[i], &hs, sizeof hs - 1) == RNL_ERROR);
        assert(rnl_host_stats(hosts[i], &hs, sizeof hs) == RNL_OK && hs.port == 18931 + i);
        assert(rnl_peer_stats(hosts[i], UINT32_MAX, &ps, sizeof ps) == RNL_ERROR);
    }
    if (steam) {
        for (unsigned i = 0; i < 2; ++i) {
            assert(rnl_steam_callbacks(hosts[i]) == RNL_OK);
            assert(rnl_steam_allow(hosts[i], rnl_steam_id(hosts[1-i]), 1) == RNL_OK);
        }
        peer = rnl_connect_steam(hosts[1], rnl_steam_id(hosts[0]), 18931);
    } else {
        assert(rnl_steam_id(hosts[0]) == 0 && rnl_steam_callbacks(hosts[0]) == RNL_ERROR);
        peer = rnl_connect(hosts[1], "127.0.0.1", 18931);
    }
    assert(peer >= 0);
    for (int step = 0; step < 3000 && !received; ++step) {
        for (unsigned i = 0; i < 2; ++i) {
            assert(rnl_poll(hosts[i], 1, &event) >= 0);
            if (event.kind == RNL_CONNECTED) {
                connected[i] = 1;
                assert(rnl_peer_stats(hosts[i], event.peer, &ps, sizeof ps - 1) == RNL_ERROR);
                assert(rnl_peer_stats(hosts[i], event.peer, &ps, sizeof ps) == RNL_OK);
                assert(ps.steam_id == rnl_steam_id(hosts[1-i]) && ps.mtu && ps.extensions == 3);
                assert(rnl_peer_extensions(hosts[i], event.peer) == (RNL_DATAGRAM_ACKS | RNL_SEQUENCED));
                if (i == 1) {
                    assert(event.peer == (uint32_t)peer);
                    assert(rnl_channel_configure(hosts[i], peer, 0, 0, 1, 1, 4, RNL_INHERIT_AGE, 0) == RNL_OK);
                    assert(rnl_send(hosts[i], peer, 1, message, 4) == RNL_ERROR);
                    assert(rnl_send(hosts[i], peer, 0, "oversize", 8) == RNL_REJECTED);
                    assert(rnl_send(hosts[i], peer, 0, message, sizeof message) == RNL_OK);
                }
            } else if (event.kind == RNL_RECEIVED) {
                assert(i == 0 && event.size == sizeof message && event.channel == 0);
                assert(!memcmp(rnl_event_data(hosts[i]), message, sizeof message));
                received = 1;
            }
        }
    }
    assert(connected[0] && connected[1] && received);
    assert(rnl_host_stats(hosts[0], &hs, sizeof hs) == RNL_OK);
    assert(hs.received_bytes && hs.received_packets && hs.peers == 1);
    assert(rnl_disconnect(hosts[1], peer, 1) == RNL_OK);
    for (unsigned i = 0; i < 2; ++i) {
        assert(rnl_host_destroy(hosts[1-i]) == RNL_OK);
    }
    puts(steam ? "RNL Steam C ABI loopback passed" : "RNL C ABI loopback passed");
    return 0;
}
