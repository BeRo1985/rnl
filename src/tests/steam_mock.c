/* Copyright (C) 2026 Benjamin Rosseaux. Distributed under the zlib license in RNL.pas. */
/* Two in-process users of the flat client ABI, with a FIFO per destination and channel. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define API __declspec(dllexport)
#else
#define API __attribute__((visibility("default")))
#endif

#pragma pack(push, 1)
typedef struct {
    int32_t type, size;
    uint64_t id;
    uint8_t reserved[120];
} identity;
#pragma pack(pop)

typedef struct message {
    void *data;
    int32_t size;
    uint32_t connection;
    identity peer;
    int32_t channel;
    struct message *next;
} message;

typedef struct {
    uint64_t id, accepted;
    message *head;
} user;

static user users[] = {{UINT64_C(76561198000000001), 0, NULL}, {UINT64_C(76561198000000002), 0, NULL}};
static int initialized, callbacks, interfaces, outstanding;

API int32_t SteamAPI_GetHSteamUser(void) {
    return initialized;
}

API int32_t SteamAPI_InitFlat(char *error) {
    (void)error;
    assert(!initialized);
    initialized = 1;
    return 0;
}

API void SteamAPI_RunCallbacks(void) {
    assert(initialized);
    ++callbacks;
}

API void SteamAPI_Shutdown(void) {
    assert(initialized && callbacks == 1 && outstanding == 0);
    for (unsigned index = 0; index < 2; ++index) {
        while (users[index].head) {
            message *item = users[index].head;
            users[index].head = item->next;
            free(item);
        }
    }
    initialized = 0;
}

API user *SteamAPI_SteamNetworkingMessages_SteamAPI_v002(void) {
    assert(initialized && interfaces < 2);
    return &users[interfaces++];
}

API user *SteamAPI_SteamNetworkingSockets_SteamAPI_v012(void) {
    assert(initialized && interfaces > 0);
    return &users[interfaces - 1];
}

API void SteamAPI_SteamNetworkingIdentity_SetSteamID64(identity *target, uint64_t id) {
    memset(target, 0, sizeof(*target));
    target->type = 16;
    target->size = 8;
    target->id = id;
}

API uint64_t SteamAPI_SteamNetworkingIdentity_GetSteamID64(const identity *target) {
    return target->type == 16 && target->size == 8 ? target->id : 0;
}

API bool SteamAPI_ISteamNetworkingSockets_GetIdentity(user *local, identity *target) {
    SteamAPI_SteamNetworkingIdentity_SetSteamID64(target, local->id);
    return true;
}

API bool SteamAPI_ISteamNetworkingMessages_AcceptSessionWithUser(user *local, const identity *peer) {
    local->accepted = SteamAPI_SteamNetworkingIdentity_GetSteamID64(peer);
    return true;
}

API int32_t SteamAPI_ISteamNetworkingMessages_SendMessageToUser(user *local, const identity *peer,
                                                             const void *data, uint32_t size,
                                                             int32_t flags, int32_t channel) {
    user *remote = local == &users[0] ? &users[1] : &users[0];
    assert(initialized && (flags == (1 | 32)) && (channel >> 16) == 0x524e);
    assert(size > 2 && size <= 4098);
    if (SteamAPI_SteamNetworkingIdentity_GetSteamID64(peer) != remote->id) {
        return 3;
    }
    message **tail = &remote->head;
    while (*tail) {
        tail = &(*tail)->next;
    }
    message *item = calloc(1, sizeof(*item) + size);
    assert(item);
    item->data = item + 1;
    memcpy(item->data, data, size);
    item->size = (int32_t)size;
    item->channel = channel;
    SteamAPI_SteamNetworkingIdentity_SetSteamID64(&item->peer, local->id);
    *tail = item;
    return 1;
}

API int32_t SteamAPI_ISteamNetworkingMessages_ReceiveMessagesOnChannel(user *local, int32_t channel,
                                                                      message **target, int32_t count) {
    assert(initialized && count == 1 && !outstanding);
    for (message **slot = &local->head; *slot; slot = &(*slot)->next) {
        message *item = *slot;
        if (item->channel == channel && local->accepted == item->peer.id) {
            *target = item;
            *slot = item->next;
            ++outstanding;
            return 1;
        }
    }
    return 0;
}

API void SteamAPI_SteamNetworkingMessage_t_Release(message *item) {
    assert(outstanding == 1);
    --outstanding;
    free(item);
}
