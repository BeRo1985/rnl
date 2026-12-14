/* Copyright (C) 2026 Benjamin Rosseaux. Distributed under the zlib license in RNLC.dpr. */
#ifndef RNL_C_H
#define RNL_C_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifdef _WIN32
#define RNL_CALL __cdecl
#else
#define RNL_CALL
#endif

#define RNL_ABI_VERSION 1u
#define RNL_INHERIT_AGE UINT32_MAX

typedef struct rnl_host rnl_host;

typedef struct rnl_event {
    uint32_t kind, peer, channel, size;
} rnl_event;

enum rnl_result { RNL_ERROR = -1, RNL_OK = 0, RNL_REJECTED = 1 };
enum rnl_mode { RNL_OFF, RNL_ALLOWED, RNL_REQUIRED };
enum rnl_extension { RNL_DATAGRAM_ACKS = 1, RNL_SEQUENCED = 2 };
enum rnl_kind {
    RNL_RELIABLE_ORDERED, RNL_RELIABLE_UNORDERED, RNL_UNRELIABLE_ORDERED,
    RNL_UNRELIABLE_UNORDERED, RNL_RELIABLE_SEQUENCED
};
enum rnl_event_kind {
    RNL_NONE, RNL_CONNECTED, RNL_RECEIVED, RNL_DISCONNECTED, RNL_DENIED, RNL_UPDATED
};

/* One thread services each host. All calls use RNL_OK or RNL_ERROR unless documented below. */
uint32_t RNL_CALL rnl_abi_version(void);
rnl_host *RNL_CALL rnl_host_create(uint32_t channels);
int32_t RNL_CALL rnl_host_destroy(rnl_host *host);
int32_t RNL_CALL rnl_host_channel(rnl_host *host, uint32_t channel, uint32_t kind);
int32_t RNL_CALL rnl_host_modes(rnl_host *host, uint32_t binding, uint32_t datagrams,
                                uint32_t sequenced, uint32_t congestion);
int32_t RNL_CALL rnl_host_start(rnl_host *host, uint32_t port, uint32_t family);

/* Returns the host-local peer ID or RNL_ERROR. IDs may be reused after disconnect. */
int32_t RNL_CALL rnl_connect(rnl_host *host, const char *name, uint32_t port);
/* Returns 1 for an event, 0 on timeout or interrupt, and RNL_ERROR on failure. */
int32_t RNL_CALL rnl_poll(rnl_host *host, uint32_t timeout_ms, rnl_event *event);
/* Borrowed receive payload, valid until the next poll or destruction of this host. */
const void *RNL_CALL rnl_event_data(rnl_host *host);
/* Returns a bitmask of negotiated extensions or RNL_ERROR. */
int32_t RNL_CALL rnl_peer_extensions(rnl_host *host, uint32_t peer);
int32_t RNL_CALL rnl_channel_configure(rnl_host *host, uint32_t peer, uint32_t channel,
                                       uint32_t priority, uint32_t weight, uint32_t max_messages,
                                       uint64_t max_bytes, uint32_t max_age_ms, uint32_t replace);
/* RNL_OK copies the payload. RNL_REJECTED indicates a queue or message-size limit. */
int32_t RNL_CALL rnl_send(rnl_host *host, uint32_t peer, uint32_t channel, const void *data, uint32_t size);
int32_t RNL_CALL rnl_disconnect(rnl_host *host, uint32_t peer, uint32_t delayed);

#ifdef __cplusplus
}
#endif
#endif
