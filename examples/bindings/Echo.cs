// Copyright (C) 2026 Benjamin Rosseaux. Distributed under the zlib license in RNL.pas.
using System;
using System.Diagnostics;
using System.Runtime.InteropServices;

// A binary request and reply between two IPv4 hosts on the same thread.
static class Echo {
    const CallingConvention Call = CallingConvention.Cdecl;
    const uint Connected = 1, Received = 2, ServerPort = 19065;

    [StructLayout(LayoutKind.Sequential)]
    struct Event {
        public uint Kind, Peer, Channel, Size;
    }

    [DllImport("RNLC", CallingConvention = Call)]
    static extern uint rnl_abi_version();
    [DllImport("RNLC", CallingConvention = Call)]
    static extern IntPtr rnl_host_create(uint channels);
    [DllImport("RNLC", CallingConvention = Call)]
    static extern int rnl_host_start(IntPtr host, uint port, uint family);
    [DllImport("RNLC", CallingConvention = Call)]
    static extern int rnl_connect(IntPtr host, string address, uint port);
    [DllImport("RNLC", CallingConvention = Call)]
    static extern int rnl_poll(IntPtr host, uint timeout, out Event ev);
    [DllImport("RNLC", CallingConvention = Call)]
    static extern IntPtr rnl_event_data(IntPtr host);
    [DllImport("RNLC", CallingConvention = Call)]
    static extern int rnl_send(IntPtr host, uint peer, uint channel, byte[] bytes, uint size);
    [DllImport("RNLC", CallingConvention = Call)]
    static extern int rnl_host_destroy(IntPtr host);

    static void Check(bool success) {
        if (!success) throw new InvalidOperationException("RNL echo failed");
    }

    static void Main() {
        Check(rnl_abi_version() == 1);
        var hosts = new IntPtr[2];
        byte[] request = { 0, 42, 255 };
        try {
            for (int i = 0; i < hosts.Length; i++) {
                hosts[i] = rnl_host_create(1);
                Check(hosts[i] != IntPtr.Zero);
                Check(rnl_host_start(hosts[i], i == 0 ? ServerPort : 0, 4) == 0);
            }
            Check(rnl_connect(hosts[1], "127.0.0.1", ServerPort) >= 0);
            var timer = Stopwatch.StartNew();
            while (timer.ElapsedMilliseconds < 10000) {
                foreach (var host in hosts) {
                    Event ev;
                    int status = rnl_poll(host, 1, out ev);
                    Check(status >= 0);
                    if (status == 0) continue;
                    if (ev.Kind == Connected && host == hosts[1]) {
                        Check(rnl_send(host, ev.Peer, 0, request, (uint)request.Length) == 0);
                    } else if (ev.Kind == Received) {
                        Check(ev.Channel == 0 && ev.Size == request.Length);
                        // Only the managed copy survives the next poll.
                        byte[] copy = new byte[ev.Size];
                        Marshal.Copy(rnl_event_data(host), copy, 0, copy.Length);
                        for (int j = 0; j < copy.Length; j++) Check(copy[j] == request[j]);
                        if (host == hosts[1]) {
                            Console.WriteLine("C# echo passed");
                            return;
                        }
                        Check(rnl_send(host, ev.Peer, 0, copy, ev.Size) == 0);
                    }
                }
            }
            throw new TimeoutException();
        } finally {
            foreach (var host in hosts)
                if (host != IntPtr.Zero) rnl_host_destroy(host);
        }
    }
}
