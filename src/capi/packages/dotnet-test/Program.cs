// Copyright (C) 2026 Benjamin Rosseaux. Distributed under the zlib license.
using System;
using System.Runtime.InteropServices;
using static Rosseaux.RNL.Native;

static void Check(bool success) {
    if (!success) throw new InvalidOperationException(LastError);
}

Check(rnl_abi_version() == Abi);
Check(rnl_host_create(0) == IntPtr.Zero && LastError.Contains("channels"));
var host = rnl_host_create(2);
Check(host != IntPtr.Zero);
try {
    uint size = (uint)Marshal.SizeOf<HostConfig>();
    Check(size == 336 && Marshal.SizeOf<ChannelSnapshot>() == 72);
    Check(rnl_host_get_config(host, out var config, size) == Ok);
    Check(config.Channels == 2 && config.MTU == 900);
    config.ProtocolID = 0xabcdef0123456789;
    Check(rnl_host_configure(host, ref config, size) == Ok);
    Check(rnl_host_get_config(host, out var copy, size) == Ok && config.ProtocolID == copy.ProtocolID);
} finally {
    Check(rnl_host_destroy(host) == Ok);
}
Console.WriteLine("NuGet consumer passed");
