// Copyright (C) 2026 Benjamin Rosseaux. Distributed under the zlib license in RNL.pas.
// Two endpoints, one outstanding reliable ordered message and one full echo per sample.
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

using Clock = std::chrono::steady_clock;
using Payload = std::array<uint8_t, 64>;
static constexpr uint16_t port = 19063;
static void check(bool valid) {
    if (!valid) {
        std::fputs("Transport or payload validation failed\n", stderr);
        std::exit(1);
    }
}

#if defined(BENCH_RNL)
#include "../capi/rnl.h"
struct Link {
    rnl_host *hosts[2]{};
    int peers[2]{-1, -1};
    Link() {
        for (int i = 0; i < 2; ++i) {
            hosts[i] = rnl_host_create(1);
            check(hosts[i] && rnl_host_start(hosts[i], i ? 0 : port, 4) == RNL_OK);
        }
        check(rnl_connect(hosts[1], "127.0.0.1", port) >= 0);
    }
    ~Link() { for (auto *host : hosts) rnl_host_destroy(host); }
    bool ready() { return peers[0] >= 0 && peers[1] >= 0; }
    void send(int side, const Payload &data) {
        check(rnl_send(hosts[side], peers[side], 0, data.data(), data.size()) == RNL_OK);
    }
    bool pump(int side, Payload &data) {
        rnl_event e{};
        check(rnl_poll(hosts[side], 0, &e) >= 0);
        if (e.kind == RNL_CONNECTED) peers[side] = e.peer;
        if (e.kind != RNL_RECEIVED) return false;
        check(e.size == data.size());
        std::memcpy(data.data(), rnl_event_data(hosts[side]), data.size());
        return true;
    }
};
#elif defined(BENCH_ENET)
#include <enet/enet.h>
struct Link {
    ENetHost *hosts[2]{};
    ENetPeer *peers[2]{};
    Link() {
        check(enet_initialize() == 0);
        ENetAddress server{};
        server.port = port;
        check(enet_address_set_host_ip(&server, "127.0.0.1") == 0);
        hosts[0] = enet_host_create(&server, 1, 1, 0, 0);
        hosts[1] = enet_host_create(nullptr, 1, 1, 0, 0);
        check(hosts[0] && hosts[1] && enet_host_connect(hosts[1], &server, 1, 0));
    }
    ~Link() {
        for (auto *host : hosts) enet_host_destroy(host);
        enet_deinitialize();
    }
    bool ready() { return peers[0] && peers[1]; }
    void send(int side, const Payload &data) {
        auto *packet = enet_packet_create(data.data(), data.size(), ENET_PACKET_FLAG_RELIABLE);
        check(packet && enet_peer_send(peers[side], 0, packet) == 0);
        enet_host_flush(hosts[side]);
    }
    bool pump(int side, Payload &data) {
        ENetEvent e{};
        check(enet_host_service(hosts[side], &e, 0) >= 0);
        if (e.type == ENET_EVENT_TYPE_CONNECT) peers[side] = e.peer;
        if (e.type != ENET_EVENT_TYPE_RECEIVE) return false;
        check(e.packet->dataLength == data.size());
        std::memcpy(data.data(), e.packet->data, data.size());
        enet_packet_destroy(e.packet);
        return true;
    }
};
#elif defined(BENCH_GNS)
#include <steam/steamnetworkingsockets.h>
#include <steam/isteamnetworkingsockets.h>
static HSteamNetConnection links[2]{};
static bool connected[2]{};
static void changed(SteamNetConnectionStatusChangedCallback_t *event) {
    int side = event->m_info.m_hListenSocket ? 0 : 1;
    auto handle = event->m_hConn;
    if (!side && event->m_info.m_eState == k_ESteamNetworkingConnectionState_Connecting) {
        check(SteamNetworkingSockets()->AcceptConnection(handle) == k_EResultOK);
    }
    if (event->m_info.m_eState == k_ESteamNetworkingConnectionState_Connected) {
        links[side] = handle;
        connected[side] = true;
    }
}
struct Link {
    ISteamNetworkingSockets *api;
    bool flush = true;
    HSteamListenSocket listener;
    Link() {
        SteamDatagramErrMsg error;
        check(GameNetworkingSockets_Init(nullptr, error));
        api = SteamNetworkingSockets();
        SteamNetworkingIPAddr addr;
        addr.SetIPv4(0x7f000001, port);
        SteamNetworkingConfigValue_t opt;
        opt.SetPtr(k_ESteamNetworkingConfig_Callback_ConnectionStatusChanged, (void *)changed);
        listener = api->CreateListenSocketIP(addr, 1, &opt);
        check(listener && api->ConnectByIPAddress(addr, 1, &opt));
    }
    ~Link() {
        for (auto handle : links) api->CloseConnection(handle, 0, nullptr, false);
        api->CloseListenSocket(listener);
        GameNetworkingSockets_Kill();
    }
    bool ready() { return connected[0] && connected[1]; }
    void send(int side, const Payload &data) {
        check(api->SendMessageToConnection(links[side], data.data(), data.size(),
                                           k_nSteamNetworkingSend_ReliableNoNagle, nullptr) == k_EResultOK);
        if (flush) check(api->FlushMessagesOnConnection(links[side]) == k_EResultOK);
    }
    bool pump(int side, Payload &data) {
        if (!ready()) api->RunCallbacks();
        if (!connected[side]) return false;
        SteamNetworkingMessage_t *message = nullptr;
        int n = api->ReceiveMessagesOnConnection(links[side], &message, 1);
        check(n >= 0);
        if (!n) return false;
        check(message->m_cbSize == int(data.size()));
        std::memcpy(data.data(), message->m_pData, data.size());
        message->Release();
        return true;
    }
};
#elif defined(BENCH_YOJIMBO)
#include <yojimbo.h>
using namespace yojimbo;
struct Echo : Message {
    Payload bytes{};
    template <class Stream> bool Serialize(Stream &stream) {
        serialize_bytes(stream, bytes.data(), 64);
        return true;
    }
    YOJIMBO_VIRTUAL_SERIALIZE_FUNCTIONS()
};
YOJIMBO_MESSAGE_FACTORY_START(EchoFactory, 1);
YOJIMBO_DECLARE_MESSAGE_TYPE(0, Echo);
YOJIMBO_MESSAGE_FACTORY_FINISH();
struct Factory : Adapter {
    MessageFactory *CreateMessageFactory(Allocator &allocator) override {
        return YOJIMBO_NEW(allocator, EchoFactory, allocator);
    }
};
struct Runtime {
    Runtime() { check(InitializeYojimbo()); }
    ~Runtime() { ShutdownYojimbo(); }
};
struct Link {
    Runtime runtime;
    ClientServerConfig config;
    Factory factory;
    uint8_t key[KeyBytes]{};
    Address addr{"127.0.0.1", port};
    Server server{GetDefaultAllocator(), key, addr, config, factory, 100.0};
    Client client{GetDefaultAllocator(), Address("127.0.0.1", 0), config, factory, 100.0};
    Clock::time_point start = Clock::now();
    Link() {
        server.Start(1);
        client.InsecureConnect(key, 1, addr);
    }
    ~Link() {
        client.Disconnect();
        server.Stop();
    }
    bool ready() { return client.IsConnected() && server.IsClientConnected(0); }
    void send(int side, const Payload &data) {
        auto *msg = static_cast<Echo *>(side ? client.CreateMessage(0) : server.CreateMessage(0, 0));
        check(msg != nullptr);
        msg->bytes = data;
        if (side) client.SendMessage(0, msg);
        else server.SendMessage(0, 0, msg);
    }
    bool pump(int side, Payload &data) {
        double now = 100.0 + std::chrono::duration<double>(Clock::now() - start).count();
        if (side) {
            client.AdvanceTime(now);
            client.SendPackets();
            client.ReceivePackets();
        } else {
            server.AdvanceTime(now);
            server.SendPackets();
            server.ReceivePackets();
        }
        if (!ready()) return false;
        auto *msg = static_cast<Echo *>(side ? client.ReceiveMessage(0) : server.ReceiveMessage(0, 0));
        if (!msg) return false;
        data = msg->bytes;
        if (side) client.ReleaseMessage(msg);
        else server.ReleaseMessage(0, msg);
        return true;
    }
};
#endif

int main(int argc, char **argv) {
    check(argc == 3);
    const int count = std::atoi(argv[2]);
    check(count > 0 && count <= 1000000);
    std::vector<int64_t> samples;
    samples.reserve(count);
    Link pair;
#if defined(BENCH_GNS)
    pair.flush = std::strcmp(argv[1], "gns-no-flush") != 0;
#endif
    Payload data{}, buffer{};
    while (!pair.ready()) {
        pair.pump(1, buffer);
        pair.pump(0, buffer);
    }
    for (int i = 0; i < count + 200; ++i) {
        std::memcpy(data.data(), &i, sizeof i);
        const auto start = Clock::now();
        pair.send(1, data);
        while (!pair.pump(1, buffer)) {
            if (pair.pump(0, buffer)) {
                check(buffer == data);
                pair.send(0, buffer);
            }
        }
        auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - start).count();
        check(buffer == data);
        if (i >= 200) samples.push_back(elapsed);
    }
    std::sort(samples.begin(), samples.end());
    std::printf("%s,%d", argv[1], count);
    for (int rank : {500, 950, 990, 999})
        std::printf(",%.3f", samples[(count * rank + 999) / 1000 - 1] / 1000.0);
    std::puts("");
}
