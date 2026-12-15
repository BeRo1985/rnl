# Copyright (C) 2026 Benjamin Rosseaux. Distributed under the zlib license.
"""ctypes declarations for RNL ABI v1. The lifetime rules are described in rnl.h."""
import ctypes as c
from pathlib import Path

U32, U64, I32, P, S = c.c_uint32, c.c_uint64, c.c_int32, c.c_void_p, c.c_char_p
ERROR, OK, REJECTED = -1, 0, 1
UDP, STEAM, COMPOSITE, TURN_UDP, TURN_TCP, TURN_DTLS, TURN_TLS = range(7)
OFF, ALLOWED, REQUIRED = range(3)
RELIABLE_ORDERED, RELIABLE_UNORDERED, UNRELIABLE_ORDERED, UNRELIABLE_UNORDERED, RELIABLE_SEQUENCED = range(5)
NONE, CONNECTED, RECEIVED, DISCONNECTED, DENIED, UPDATED = range(6)
INHERIT_AGE = 0xffffffff


def _fields(field_type, names):
    return [(name, field_type) for name in names.split()]


class Event(c.Structure):
    _fields_ = _fields(U32, "kind peer channel size")


class Buffer(c.Structure):
    _fields_ = [("data", P), ("size", U32)]


class HostConfig(c.Structure):
    _fields_ = [("protocol_id", U64)] + _fields(U32, """
        max_peers channels allow_incoming interruptible
        incoming_bps outgoing_bps receive_buffer send_buffer
        mtu allow_fragmentation max_message_size compression
        reliable_window sequence_window keepalive_window reliable_attempts
        unreliable_age_ms unreliable_dispatch_limit congestion_control binding
        datagram_acks reliable_sequenced require_certificate current_time_minutes
        timeout_ms ping_ms ping_resend_ms default_rtt_ms
        connect_ms connect_send_ms salt_ms short_term_key_ms
        challenge_ms nonce_ms disconnect_ms disconnect_send_ms
        bandwidth_send_ms fallback_ms min_rto_ms max_rto_ms
        min_rto_limit max_rto_limit candidates_per_round stun_attempts
        stun_timeout_ms host_burst host_period_ms relay_per_port relay_burst relay_period_ms
    """) + [("kinds", U32 * 32)]


class HostSnapshot(c.Structure):
    _fields_ = _fields(U64, "received_bytes received_packets soft_send_failures dropped_messages")
    _fields_ += _fields(U32, "peers port incoming_bps outgoing_bps")


class PeerSnapshot(c.Structure):
    _fields_ = _fields(U64, "acknowledged_datagrams lost_datagrams steam_id")
    _fields_ += _fields(U32, "mtu minimum_rtt_ms queueing_delay_ms delivery_bytes_per_second "
                            "incoming_bps outgoing_bps congestion_bps extensions")


class ChannelSnapshot(c.Structure):
    _fields_ = _fields(U64, "max_bytes pending_bytes rejected replaced")
    _fields_ += _fields(U32, "kind priority weight max_messages pending_messages effective_age_ms "
                            "replace max_unfragmented peer_weight pending_outgoing")


Handler = c.CFUNCTYPE(None, P, c.POINTER(Event), P)
Validator = c.CFUNCTYPE(I32, P, U32, P)
lib = c.CDLL(str(Path(__file__).with_name("libRNLC.so")))


def _declare(name, result, *args):
    function = getattr(lib, "rnl_" + name)
    function.restype, function.argtypes = result, args


_declare("abi_version", U32)
if lib.rnl_abi_version() != 1:
    raise ImportError("RNL ABI v1 required")
_declare("last_error", S)
_declare("host_create", P, U32)
_declare("host_create_ex", P, U32, U32, S, U32)
_declare("host_create_turn", P, U32, U32, S, U32, S, S, P, U32)
_declare("host_destroy", I32, P)
_declare("host_get_config", I32, P, c.POINTER(HostConfig), U32)
_declare("host_configure", I32, P, c.POINTER(HostConfig), U32)
_declare("host_channel", I32, P, U32, U32)
_declare("host_modes", I32, P, U32, U32, U32, U32)
_declare("host_start", I32, P, U32, U32)
_declare("host_add_address", I32, P, S, U32, U32)
_declare("host_add_relay", I32, P, S)
_declare("host_bandwidth", I32, P, U32, U32)
_declare("host_flush", I32, P)
_declare("host_interrupt", I32, P)
_declare("host_identity", I32, P, P, U32)
_declare("host_public_key", I32, P, P, U32)
_declare("host_certificate", I32, P, P, U32)
_declare("host_add_authority", I32, P, P, U32)
_declare("host_time", I32, P, U64)
_declare("host_validator", I32, P, U32, Validator, P)
_declare("connect", I32, P, S, U32)
_declare("connect_ex", I32, P, S, U32, U64, P, P, P, P)
_declare("steam_callbacks", I32, P)
_declare("steam_id", U64, P)
_declare("steam_allow", I32, P, U64, U32)
_declare("connect_steam", I32, P, U64, U32)
_declare("poll", I32, P, U32, c.POINTER(Event))
_declare("dispatch", I32, P, U32, Handler, P)
_declare("event_data", P, P)
_declare("peer_extensions", I32, P, U32)
_declare("peer_weight", I32, P, U32, U32)
_declare("host_stats", I32, P, c.POINTER(HostSnapshot), U32)
_declare("peer_stats", I32, P, U32, c.POINTER(PeerSnapshot), U32)
_declare("channel_stats", I32, P, U32, U32, c.POINTER(ChannelSnapshot), U32)
_declare("channel_configure", I32, P, U32, U32, U32, U32, U32, U64, U32, U32)
_declare("send", I32, P, U32, U32, P, U32)
_declare("sendv", I32, P, U32, U32, c.POINTER(Buffer), U32)
_declare("disconnect", I32, P, U32, U32)
