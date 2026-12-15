// Copyright (C) 2026 Benjamin Rosseaux. Distributed under the zlib license in RNL.pas.
// The same one-message round trip as echo.cpp, using manual polling on both endpoints.
using System;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using LiteNetLib;

CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;
int count = int.Parse(args[0]);
if (count < 1 || count > 1000000) throw new ArgumentOutOfRangeException();
long[] samples = new long[count];
var listeners = new[] { new EventBasedNetListener(), new EventBasedNetListener() };
var hosts = new NetManager[2];
var peers = new NetPeer[2];
byte[] data = new byte[64];
bool received = false;
for (int i = 0; i < 2; ++i) {
    int side = i;
    var listener = listeners[i];
    listener.ConnectionRequestEvent += request => request.AcceptIfKey("rnl-echo");
    listener.PeerConnectedEvent += peer => peers[side] = peer;
    listener.NetworkReceiveEvent += (peer, reader, channel, mode) => {
        var input = reader.GetRemainingBytesSpan();
        if (!input.SequenceEqual(data)) throw new InvalidOperationException("Bad echo");
        if (side == 0) peer.Send(input, 0, DeliveryMethod.ReliableOrdered);
        else received = true;
    };
    hosts[i] = new NetManager(listener) { IPv6Enabled = false, AutoRecycle = true };
    if (!hosts[i].StartInManualMode(IPAddress.Loopback, IPAddress.IPv6Loopback, i == 0 ? 19063 : 0))
        throw new InvalidOperationException("Bind failed");
}

long last = Stopwatch.GetTimestamp();
void Pump() {
    long now = Stopwatch.GetTimestamp();
    float delta = (now - last) * 1000f / Stopwatch.Frequency;
    last = now;
    for (int i = 1; i >= 0; --i) {
        hosts[i].PollEvents();
        hosts[i].ManualUpdate(delta);
    }
}
hosts[1].Connect("127.0.0.1", 19063, "rnl-echo");
while (peers[0] == null || peers[1] == null) Pump();
for (int i = 0; i < count + 200; ++i) {
    BitConverter.TryWriteBytes(data, i);
    received = false;
    long start = Stopwatch.GetTimestamp();
    peers[1].Send(data, 0, DeliveryMethod.ReliableOrdered);
    while (!received) Pump();
    long elapsed = Stopwatch.GetTimestamp() - start;
    if (i >= 200) samples[i - 200] = elapsed;
}
foreach (var host in hosts) host.Stop();
Array.Sort(samples);
Console.Write($"litenet,{count}");
foreach (int rank in new[] { 500, 950, 990, 999 }) {
    long ticks = samples[(rank * count + 999) / 1000 - 1];
    Console.Write($",{ticks * 1000000.0 / Stopwatch.Frequency:F3}");
}
Console.WriteLine();
