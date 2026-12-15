/* Copyright (C) 2026 Benjamin Rosseaux. Distributed under the zlib license in RNLC.dpr. */
/* Binary loopback test built as an independent C consumer. */
#include "../capi/rnl.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int32_t RNL_CALL validate(void *context, uint32_t kind, const uint8_t *token) {
    unsigned *checks = (unsigned *)context;
    assert(kind < 2 && token[0] == 45 + kind && token[RNL_TOKEN_BYTES - 1] == 0);
    *checks |= 1u << kind;
    return 1;
}

static void RNL_CALL record_event(void *context, const rnl_event *event, const void *data) {
    assert((data != NULL) == (event->kind == RNL_RECEIVED));
    memcpy(context, event, sizeof *event);
}

static void configure(rnl_host *host, unsigned index) {
    rnl_host_config config, snapshot;
    assert(sizeof config == 336);
    assert(rnl_host_get_config(host, &config, sizeof config - 1) == RNL_ERROR);
    assert(rnl_host_get_config(host, &config, sizeof config) == RNL_OK);
    assert(config.channels == 1 && config.mtu == 900 && config.kinds[0] == RNL_RELIABLE_SEQUENCED);
    config.protocol_id = UINT64_C(0xfedcba9876543210);
    config.kinds[0] = 1234;
    assert(rnl_host_configure(host, &config, sizeof config) == RNL_ERROR);
    assert(strstr(rnl_last_error(), "channel"));
    assert(rnl_host_get_config(host, &snapshot, sizeof snapshot) == RNL_OK && snapshot.protocol_id == 0);
    config.kinds[0] = RNL_RELIABLE_SEQUENCED;
    config.max_peers = 8;
    config.allow_incoming = !index;
    config.unreliable_age_ms = 87;
    config.mtu = 1200;
    config.interruptible = 1;
    config.outgoing_bps = 5000000;
    for (unsigned codec = 0; codec <= RNL_BRRC; ++codec) {
        config.compression = codec;
        assert(rnl_host_configure(host, &config, sizeof config) == RNL_OK);
        assert(rnl_host_get_config(host, &snapshot, sizeof snapshot) == RNL_OK);
        assert(!memcmp(&config, &snapshot, sizeof config));
    }
}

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
    unsigned checks = 0;
    uint8_t key[RNL_KEY_BYTES], seed[RNL_KEY_BYTES] = {23};
    uint8_t connection[RNL_TOKEN_BYTES] = {45}, authentication[RNL_TOKEN_BYTES] = {46};
    rnl_channel_snapshot queue;
    rnl_host_config config;
    const rnl_buffer slices[] = {{message, 1}, {NULL, 0}, {message + 1, 3}};
    assert(rnl_abi_version() == RNL_ABI_VERSION);
    if (argc == 3) return test_relay((uint32_t)strtoul(argv[1], NULL, 10), argv[2]);
    assert(!rnl_host_create(0));
    assert(strstr(rnl_last_error(), "channels"));
    assert(!rnl_host_create_ex(1, 123, NULL, 0));
    assert(!rnl_host_create_turn(1, RNL_TURN_TLS, "127.0.0.1", 443, "user", "pwd", NULL, 0));
    assert(strstr(rnl_last_error(), "fingerprint"));
    assert(sizeof queue == 72);
    assert(sizeof hs == 48 && sizeof ps == 56);
    for (unsigned i = 0; i < 2; ++i) {
        hosts[i] = steam ? rnl_host_create_ex(1, i ? RNL_STEAM : RNL_COMPOSITE, argv[1], !i)
                         : (i ? rnl_host_create(1) : rnl_host_create_ex(1, RNL_UDP, NULL, 0));
        assert(hosts[i]);
        assert(rnl_host_channel(hosts[i], 0, RNL_RELIABLE_SEQUENCED) == RNL_OK);
        assert(rnl_host_modes(hosts[i], RNL_REQUIRED, RNL_REQUIRED, RNL_REQUIRED, 1) == RNL_OK);
        configure(hosts[i], i);
        if (!steam && !i) {
            assert(rnl_host_identity(hosts[i], seed, sizeof seed) == RNL_OK);
            assert(rnl_host_public_key(hosts[i], key, sizeof key) == RNL_OK);
            assert(rnl_host_add_authority(hosts[i], key, sizeof key) == RNL_OK);
            assert(rnl_host_certificate(hosts[i], key, sizeof key) == RNL_ERROR);
            assert(rnl_host_validator(hosts[i], RNL_CONNECTION_TOKEN, validate, &checks) == RNL_OK);
            assert(rnl_host_validator(hosts[i], RNL_AUTHENTICATION_TOKEN, validate, &checks) == RNL_OK);
            assert(rnl_host_add_address(hosts[i], "127.0.0.1", 0, 4) == RNL_OK);
            assert(rnl_host_add_relay(hosts[i], "127.0.0.2") == RNL_OK);
        }
        assert(rnl_host_stats(hosts[i], &hs, sizeof hs) == RNL_ERROR);
        uint32_t family = steam && (i || !getenv("RNL_TEST_IPV4_ONLY")) ? 0 : 4;
        assert(rnl_host_start(hosts[i], 18931 + i, family) == RNL_OK);
        assert(rnl_host_configure(hosts[i], &config, sizeof config) == RNL_ERROR);
        assert(rnl_host_bandwidth(hosts[i], 0, 0) == RNL_OK);
        assert(rnl_host_time(hosts[i], UINT64_MAX) == RNL_ERROR);
        assert(rnl_host_time(hosts[i], 1767225720) == RNL_OK);
        assert(rnl_host_get_config(hosts[i], &config, sizeof config) == RNL_OK && config.current_time_minutes == 2);
        assert(rnl_host_interrupt(hosts[i]) == RNL_OK);
        assert(rnl_host_flush(hosts[i]) == RNL_OK);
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
        peer = rnl_connect_ex(hosts[1], "127.0.0.1", 18931, 42, connection, authentication, key, NULL);
    }
    assert(peer >= 0);
    for (int step = 0; step < 3000 && !received; ++step) {
        for (unsigned i = 0; i < 2; ++i) {
            memset(&event, 0, sizeof event);
            if (i) assert(rnl_poll(hosts[i], 1, &event) >= 0);
            else assert(rnl_dispatch(hosts[i], 1, record_event, &event) >= 0);
            if (event.kind == RNL_CONNECTED) {
                connected[i] = 1;
                assert(rnl_peer_stats(hosts[i], event.peer, &ps, sizeof ps - 1) == RNL_ERROR);
                assert(rnl_peer_stats(hosts[i], event.peer, &ps, sizeof ps) == RNL_OK);
                assert(ps.steam_id == rnl_steam_id(hosts[1-i]) && ps.mtu && ps.extensions == 3);
                assert(rnl_peer_extensions(hosts[i], event.peer) == (RNL_DATAGRAM_ACKS | RNL_SEQUENCED));
                if (i == 1) {
                    assert(event.peer == (uint32_t)peer);
                    assert(rnl_peer_weight(hosts[i], peer, 0) == RNL_ERROR);
                    assert(rnl_peer_weight(hosts[i], peer, 8) == RNL_OK);
                    assert(rnl_channel_stats(hosts[i], peer, 0, &queue, sizeof queue - 1) == RNL_ERROR);
                    assert(rnl_channel_configure(hosts[i], peer, 0, 0, 1, 1, 4, RNL_INHERIT_AGE, 0) == RNL_OK);
                    assert(rnl_send(hosts[i], peer, 1, message, 4) == RNL_ERROR);
                    assert(rnl_send(hosts[i], peer, 0, "oversize", 8) == RNL_REJECTED);
                    assert(strstr(rnl_last_error(), "limit"));
                    assert(rnl_sendv(hosts[i], peer, 0, slices, 0) == RNL_ERROR);
                    assert(rnl_sendv(hosts[i], peer, 0, slices, 3) == RNL_OK);
                    assert(rnl_channel_stats(hosts[i], peer, 0, &queue, sizeof queue) == RNL_OK);
                    assert(queue.peer_weight == 8 && queue.max_bytes == 4 && queue.max_messages == 1);
                    assert(queue.kind == RNL_RELIABLE_SEQUENCED && queue.effective_age_ms == 87);
                    assert(queue.max_unfragmented && queue.rejected && queue.pending_bytes == sizeof message);
                }
            } else if (event.kind == RNL_RECEIVED) {
                assert(i == 0 && event.size == sizeof message && event.channel == 0);
                assert(!memcmp(rnl_event_data(hosts[i]), message, sizeof message));
                received = 1;
            }
        }
    }
    assert(connected[0] && connected[1] && received);
    assert(steam || checks == 3);
    assert(rnl_host_stats(hosts[0], &hs, sizeof hs) == RNL_OK);
    assert(hs.received_bytes && hs.received_packets && hs.peers == 1);
    assert(rnl_disconnect(hosts[1], peer, 1) == RNL_OK);
    for (unsigned i = 0; i < 2; ++i) {
        assert(rnl_host_destroy(hosts[1-i]) == RNL_OK);
    }
    puts(steam ? "RNL Steam C ABI loopback passed" : "RNL C ABI loopback passed");
    return 0;
}
