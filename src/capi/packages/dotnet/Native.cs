// Copyright (C) 2026 Benjamin Rosseaux. Distributed under the zlib license.
using System;
using System.Runtime.InteropServices;

namespace Rosseaux.RNL {
    // All pointers and callback lifetimes follow rnl.h. Keep delegates rooted while registered.
    public static unsafe class Native {
        const string Library = "RNLC";
        const CallingConvention Call = CallingConvention.Cdecl;
        public const uint Abi = 1, InheritAge = uint.MaxValue;
        public const int Error = -1, Ok = 0, Rejected = 1;
        public const uint UDP = 0, Steam = 1, Composite = 2, TurnUDP = 3, TurnTCP = 4, TurnDTLS = 5, TurnTLS = 6;
        public const uint Off = 0, Allowed = 1, Required = 2;
        public const uint ReliableOrdered = 0, ReliableUnordered = 1, UnreliableOrdered = 2,
                          UnreliableUnordered = 3, ReliableSequenced = 4;
        public const uint None = 0, Connected = 1, Received = 2, Disconnected = 3, Denied = 4, Updated = 5;

        [StructLayout(LayoutKind.Sequential)]
        public struct Event {
            public uint Kind, Peer, Channel, Size;
        }
        [StructLayout(LayoutKind.Sequential)]
        public struct Buffer {
            public IntPtr Data;
            public uint Size;
        }
        [StructLayout(LayoutKind.Sequential)]
        public struct HostConfig {
            public ulong ProtocolID;
            public uint MaxPeers, Channels, AllowIncoming, Interruptible;
            public uint IncomingBps, OutgoingBps, ReceiveBuffer, SendBuffer;
            public uint MTU, AllowFragmentation, MaxMessageSize, Compression;
            public uint ReliableWindow, SequenceWindow, KeepAliveWindow, ReliableAttempts;
            public uint UnreliableAgeMs, UnreliableDispatchLimit, CongestionControl, Binding;
            public uint DatagramAcks, ReliableSequenced, RequireCertificate, CurrentTimeMinutes;
            public uint TimeoutMs, PingMs, PingResendMs, DefaultRttMs;
            public uint ConnectMs, ConnectSendMs, SaltMs, ShortTermKeyMs;
            public uint ChallengeMs, NonceMs, DisconnectMs, DisconnectSendMs;
            public uint BandwidthSendMs, FallbackMs, MinRtoMs, MaxRtoMs;
            public uint MinRtoLimit, MaxRtoLimit, CandidatesPerRound, StunAttempts;
            public uint StunTimeoutMs, HostBurst, HostPeriodMs, RelayPerPort;
            public uint RelayBurst, RelayPeriodMs;
            public fixed uint Kinds[32];
        }
        [StructLayout(LayoutKind.Sequential)]
        public struct HostSnapshot {
            public ulong ReceivedBytes, ReceivedPackets, SoftSendFailures, DroppedMessages;
            public uint Peers, Port, IncomingBps, OutgoingBps;
        }
        [StructLayout(LayoutKind.Sequential)]
        public struct PeerSnapshot {
            public ulong AcknowledgedDatagrams, LostDatagrams, SteamID;
            public uint MTU, MinimumRttMs, QueueingDelayMs, DeliveryBytesPerSecond;
            public uint IncomingBps, OutgoingBps, CongestionBps, Extensions;
        }
        [StructLayout(LayoutKind.Sequential)]
        public struct ChannelSnapshot {
            public ulong MaxBytes, PendingBytes, Rejected, Replaced;
            public uint Kind, Priority, Weight, MaxMessages, PendingMessages, EffectiveAgeMs;
            public uint Replace, MaxUnfragmented, PeerWeight, PendingOutgoing;
        }

        [UnmanagedFunctionPointer(Call)]
        public delegate void Handler(IntPtr context, ref Event ev, IntPtr data);
        [UnmanagedFunctionPointer(Call)]
        public delegate int Validator(IntPtr context, uint kind, IntPtr token);

        public static string LastError => Marshal.PtrToStringUTF8(rnl_last_error());

        [DllImport(Library, CallingConvention = Call)]
        public static extern uint rnl_abi_version();
        [DllImport(Library, CallingConvention = Call)]
        public static extern IntPtr rnl_last_error();
        [DllImport(Library, CallingConvention = Call)]
        public static extern IntPtr rnl_host_create(uint channels);
        [DllImport(Library, CallingConvention = Call)]
        public static extern IntPtr rnl_host_create_ex(uint channels, uint transport,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string library, uint initialize);
        [DllImport(Library, CallingConvention = Call)]
        public static extern IntPtr rnl_host_create_turn(uint channels, uint transport,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string server, uint port,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string user, [MarshalAs(UnmanagedType.LPUTF8Str)] string password,
            IntPtr pin, uint pinSize);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_host_destroy(IntPtr host);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_host_get_config(IntPtr host, out HostConfig config, uint size);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_host_configure(IntPtr host, ref HostConfig config, uint size);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_host_channel(IntPtr host, uint channel, uint kind);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_host_modes(IntPtr host, uint binding, uint datagrams, uint sequenced, uint congestion);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_host_start(IntPtr host, uint port, uint family);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_host_add_address(IntPtr host, [MarshalAs(UnmanagedType.LPUTF8Str)] string name,
                                                      uint port, uint family);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_host_add_relay(IntPtr host, [MarshalAs(UnmanagedType.LPUTF8Str)] string name);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_host_bandwidth(IntPtr host, uint incoming, uint outgoing);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_host_flush(IntPtr host);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_host_interrupt(IntPtr host);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_host_identity(IntPtr host, IntPtr seed, uint size);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_host_public_key(IntPtr host, IntPtr key, uint size);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_host_certificate(IntPtr host, IntPtr certificate, uint size);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_host_add_authority(IntPtr host, IntPtr key, uint size);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_host_time(IntPtr host, ulong unixSeconds);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_host_validator(IntPtr host, uint kind, Validator validator, IntPtr context);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_connect(IntPtr host, [MarshalAs(UnmanagedType.LPUTF8Str)] string name, uint port);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_connect_ex(IntPtr host, [MarshalAs(UnmanagedType.LPUTF8Str)] string name, uint port,
            ulong data, IntPtr connection, IntPtr authentication, IntPtr key, IntPtr subject);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_steam_callbacks(IntPtr host);
        [DllImport(Library, CallingConvention = Call)]
        public static extern ulong rnl_steam_id(IntPtr host);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_steam_allow(IntPtr host, ulong id, uint allow);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_connect_steam(IntPtr host, ulong id, uint port);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_poll(IntPtr host, uint timeout, out Event ev);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_dispatch(IntPtr host, uint timeout, Handler handler, IntPtr context);
        [DllImport(Library, CallingConvention = Call)]
        public static extern IntPtr rnl_event_data(IntPtr host);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_peer_extensions(IntPtr host, uint peer);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_peer_weight(IntPtr host, uint peer, uint weight);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_host_stats(IntPtr host, out HostSnapshot stats, uint size);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_peer_stats(IntPtr host, uint peer, out PeerSnapshot stats, uint size);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_channel_stats(IntPtr host, uint peer, uint channel, out ChannelSnapshot stats,
                                                   uint size);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_channel_configure(IntPtr host, uint peer, uint channel, uint priority, uint weight,
                                                       uint maxMessages, ulong maxBytes, uint age, uint replace);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_send(IntPtr host, uint peer, uint channel, IntPtr data, uint size);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_sendv(IntPtr host, uint peer, uint channel, IntPtr buffers, uint count);
        [DllImport(Library, CallingConvention = Call)]
        public static extern int rnl_disconnect(IntPtr host, uint peer, uint delayed);
    }
}
