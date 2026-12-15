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
enum rnl_transport {
    RNL_UDP, RNL_STEAM, RNL_COMPOSITE, RNL_TURN_UDP, RNL_TURN_TCP, RNL_TURN_DTLS, RNL_TURN_TLS
};
typedef struct rnl_host_snapshot {
    uint64_t received_bytes, received_packets, soft_send_failures, dropped_messages;
    uint32_t peers, port, incoming_bps, outgoing_bps;
} rnl_host_snapshot;
typedef struct rnl_peer_snapshot {
    uint64_t acknowledged_datagrams, lost_datagrams, steam_id;
    uint32_t mtu, minimum_rtt_ms, queueing_delay_ms, delivery_bytes_per_second;
    uint32_t incoming_bps, outgoing_bps, congestion_bps, extensions;
} rnl_peer_snapshot;
enum rnl_mode { RNL_OFF, RNL_ALLOWED, RNL_REQUIRED };
enum rnl_extension { RNL_DATAGRAM_ACKS = 1, RNL_SEQUENCED = 2 };
enum rnl_kind {
    RNL_RELIABLE_ORDERED, RNL_RELIABLE_UNORDERED, RNL_UNRELIABLE_ORDERED,
    RNL_UNRELIABLE_UNORDERED, RNL_RELIABLE_SEQUENCED
};
enum rnl_event_kind {
    RNL_NONE, RNL_CONNECTED, RNL_RECEIVED, RNL_DISCONNECTED, RNL_DENIED, RNL_UPDATED
};
enum rnl_compression { RNL_UNCOMPRESSED, RNL_DEFLATE, RNL_LZBRRC, RNL_BRRC };
enum rnl_token_kind { RNL_CONNECTION_TOKEN, RNL_AUTHENTICATION_TOKEN };
#define RNL_CHANNELS 32u
#define RNL_TOKEN_BYTES 128u
#define RNL_KEY_BYTES 32u
#define RNL_CERTIFICATE_BYTES 104u

/* Read the defaults before editing. Fields are grouped by width for identical 32/64-bit layouts. */
typedef struct rnl_host_config {
    uint64_t protocol_id;
    uint32_t max_peers, channels, allow_incoming, interruptible;
    uint32_t incoming_bps, outgoing_bps, receive_buffer, send_buffer;
    uint32_t mtu, allow_fragmentation, max_message_size, compression;
    uint32_t reliable_window, sequence_window, keepalive_window, reliable_attempts;
    uint32_t unreliable_age_ms, unreliable_dispatch_limit, congestion_control, binding;
    uint32_t datagram_acks, reliable_sequenced, require_certificate, current_time_minutes;
    uint32_t timeout_ms, ping_ms, ping_resend_ms, default_rtt_ms;
    uint32_t connect_ms, connect_send_ms, salt_ms, short_term_key_ms;
    uint32_t challenge_ms, nonce_ms, disconnect_ms, disconnect_send_ms;
    uint32_t bandwidth_send_ms, fallback_ms, min_rto_ms, max_rto_ms;
    uint32_t min_rto_limit, max_rto_limit, candidates_per_round, stun_attempts;
    uint32_t stun_timeout_ms, host_burst, host_period_ms, relay_per_port;
    uint32_t relay_burst, relay_period_ms;
    uint32_t kinds[RNL_CHANNELS];
} rnl_host_config;

typedef struct rnl_channel_snapshot {
    uint64_t max_bytes, pending_bytes, rejected, replaced;
    uint32_t kind, priority, weight, max_messages, pending_messages, effective_age_ms;
    uint32_t replace, max_unfragmented, peer_weight, pending_outgoing;
} rnl_channel_snapshot;

typedef struct rnl_buffer {
    const void *data;
    uint32_t size;
} rnl_buffer;

typedef void (RNL_CALL *rnl_event_handler)(void *context, const rnl_event *event, const void *data);
/* Return 1 to accept a 128-byte token. A null validator disables the corresponding check. */
typedef int32_t (RNL_CALL *rnl_token_validator)(void *context, uint32_t kind, const uint8_t *token);

/* One thread services each host. All calls use RNL_OK or RNL_ERROR unless documented below. */
uint32_t RNL_CALL rnl_abi_version(void);
/* Thread-local diagnostic after RNL_ERROR, RNL_REJECTED or failed construction. Do not free. */
const char *RNL_CALL rnl_last_error(void);
rnl_host *RNL_CALL rnl_host_create(uint32_t channels);
/* UDP, Steam or composite. A null library path selects the runtime beside the executable. */
rnl_host *RNL_CALL rnl_host_create_ex(uint32_t channels, uint32_t transport, const char *library,
                                      uint32_t initialize_steam);
/* TURN modes require an allocation. TLS and DTLS require a 32-byte certificate fingerprint. */
rnl_host *RNL_CALL rnl_host_create_turn(uint32_t channels, uint32_t transport, const char *server,
                                        uint32_t port, const char *user, const char *password,
                                        const void *pin, uint32_t pin_size);
int32_t RNL_CALL rnl_host_stats(rnl_host *host, rnl_host_snapshot *stats, uint32_t capacity);
int32_t RNL_CALL rnl_peer_stats(rnl_host *host, uint32_t peer, rnl_peer_snapshot *stats, uint32_t capacity);
int32_t RNL_CALL rnl_steam_callbacks(rnl_host *host);
uint64_t RNL_CALL rnl_steam_id(rnl_host *host);
int32_t RNL_CALL rnl_steam_allow(rnl_host *host, uint64_t steam_id, uint32_t allow);
int32_t RNL_CALL rnl_connect_steam(rnl_host *host, uint64_t steam_id, uint32_t port);
int32_t RNL_CALL rnl_host_destroy(rnl_host *host);
int32_t RNL_CALL rnl_host_channel(rnl_host *host, uint32_t channel, uint32_t kind);
int32_t RNL_CALL rnl_host_modes(rnl_host *host, uint32_t binding, uint32_t datagrams,
                                uint32_t sequenced, uint32_t congestion);
int32_t RNL_CALL rnl_host_start(rnl_host *host, uint32_t port, uint32_t family);
int32_t RNL_CALL rnl_host_get_config(rnl_host *host, rnl_host_config *config, uint32_t capacity);
int32_t RNL_CALL rnl_host_configure(rnl_host *host, const rnl_host_config *config, uint32_t size);
int32_t RNL_CALL rnl_host_add_address(rnl_host *host, const char *name, uint32_t port, uint32_t family);
int32_t RNL_CALL rnl_host_add_relay(rnl_host *host, const char *name);
int32_t RNL_CALL rnl_host_bandwidth(rnl_host *host, uint32_t incoming_bps, uint32_t outgoing_bps);
int32_t RNL_CALL rnl_host_flush(rnl_host *host);
int32_t RNL_CALL rnl_host_interrupt(rnl_host *host);
/* These binary credentials belong to the native RNL handshake. */
int32_t RNL_CALL rnl_host_identity(rnl_host *host, const void *seed, uint32_t size);
int32_t RNL_CALL rnl_host_public_key(rnl_host *host, void *key, uint32_t capacity);
int32_t RNL_CALL rnl_host_certificate(rnl_host *host, const void *certificate, uint32_t size);
int32_t RNL_CALL rnl_host_add_authority(rnl_host *host, const void *key, uint32_t size);
/* Refresh the native certificate clock before or after start. Zero disables the clock. */
int32_t RNL_CALL rnl_host_time(rnl_host *host, uint64_t unix_seconds);
int32_t RNL_CALL rnl_host_validator(rnl_host *host, uint32_t kind, rnl_token_validator validator, void *context);

/* Returns the host-local peer ID or RNL_ERROR. IDs may be reused after disconnect. */
int32_t RNL_CALL rnl_connect(rnl_host *host, const char *name, uint32_t port);
/* Optional buffers are NULL or exactly 128, 128, 32 and 32 bytes respectively. */
int32_t RNL_CALL rnl_connect_ex(rnl_host *host, const char *name, uint32_t port, uint64_t data,
                                const void *connection, const void *authentication,
                                const void *public_key, const void *subject);
/* Returns 1 for an event, 0 on timeout or interrupt, and RNL_ERROR on failure. */
int32_t RNL_CALL rnl_poll(rnl_host *host, uint32_t timeout_ms, rnl_event *event);
/* Same return values as poll. The callback consumes one event synchronously. */
int32_t RNL_CALL rnl_dispatch(rnl_host *host, uint32_t timeout_ms, rnl_event_handler handler, void *context);
/* Borrowed receive payload, valid until the next poll or destruction of this host. */
const void *RNL_CALL rnl_event_data(rnl_host *host);
/* Returns a bitmask of negotiated extensions or RNL_ERROR. */
int32_t RNL_CALL rnl_peer_extensions(rnl_host *host, uint32_t peer);
int32_t RNL_CALL rnl_peer_weight(rnl_host *host, uint32_t peer, uint32_t weight);
int32_t RNL_CALL rnl_channel_stats(rnl_host *host, uint32_t peer, uint32_t channel,
                                   rnl_channel_snapshot *stats, uint32_t capacity);
int32_t RNL_CALL rnl_channel_configure(rnl_host *host, uint32_t peer, uint32_t channel,
                                       uint32_t priority, uint32_t weight, uint32_t max_messages,
                                       uint64_t max_bytes, uint32_t max_age_ms, uint32_t replace);
/* RNL_OK copies the payload. RNL_REJECTED indicates a queue or message-size limit. */
int32_t RNL_CALL rnl_send(rnl_host *host, uint32_t peer, uint32_t channel, const void *data, uint32_t size);
/* Concatenate the slices into one message. No buffer is retained. */
int32_t RNL_CALL rnl_sendv(rnl_host *host, uint32_t peer, uint32_t channel, const rnl_buffer *buffers, uint32_t count);
int32_t RNL_CALL rnl_disconnect(rnl_host *host, uint32_t peer, uint32_t delayed);

#ifdef __cplusplus
}
#endif
#endif
