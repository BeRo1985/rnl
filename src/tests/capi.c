/* Copyright (C) 2026 Benjamin Rosseaux. Distributed under the zlib license in RNLC.dpr. */
/* Binary loopback test built as an independent C consumer. */
#include "../capi/rnl.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    const unsigned char message[] = {0, 0x80, 0xff, 42};
    rnl_event event;
    rnl_host *hosts[2];
    int32_t peer = -1;
    int connected[2] = {0, 0};
    int received = 0;
    assert(rnl_abi_version() == RNL_ABI_VERSION);
    assert(!rnl_host_create(0));
    for (unsigned i = 0; i < 2; ++i) {
        hosts[i] = rnl_host_create(1);
        assert(hosts[i]);
        assert(rnl_host_channel(hosts[i], 0, RNL_RELIABLE_SEQUENCED) == RNL_OK);
        assert(rnl_host_modes(hosts[i], RNL_REQUIRED, RNL_REQUIRED, RNL_REQUIRED, 1) == RNL_OK);
        assert(rnl_host_start(hosts[i], 18931 + i, 4) == RNL_OK);
    }
    peer = rnl_connect(hosts[1], "127.0.0.1", 18931);
    assert(peer >= 0);
    for (int step = 0; step < 3000 && !received; ++step) {
        for (unsigned i = 0; i < 2; ++i) {
            assert(rnl_poll(hosts[i], 1, &event) >= 0);
            if (event.kind == RNL_CONNECTED) {
                connected[i] = 1;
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
    assert(rnl_disconnect(hosts[1], peer, 1) == RNL_OK);
    for (unsigned i = 0; i < 2; ++i) {
        assert(rnl_host_destroy(hosts[i]) == RNL_OK);
    }
    puts("RNL C ABI loopback passed");
    return 0;
}
