// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "channel_list.h"

std::vector<uint8_t> g_activeChannels;
std::recursive_mutex g_channelsMtx;
std::atomic<bool> g_channelsAmended{false};

static inline bool channelIs2G(uint8_t ch) { return ch >= 1 && ch <= 14; }

std::vector<uint8_t> channelsSnapshot() {
    std::lock_guard<std::recursive_mutex> lk(g_channelsMtx);
    return CHANNELS;
}

#ifdef ARDUINO_XIAO_ESP32C5
std::vector<uint8_t> activeChannelsSnapshot() {
    std::lock_guard<std::recursive_mutex> lk(g_channelsMtx);
    return g_activeChannels.empty() ? CHANNELS : g_activeChannels;
}
#endif

void rebuildActiveChannels() {
    std::lock_guard<std::recursive_mutex> lk(g_channelsMtx);
    const uint8_t bandMode = channelListBandMode();
#ifdef ARDUINO_XIAO_ESP32C5
    if (bandMode != 0 && !channelListSweeping()) {
        static const uint8_t k5g[9] = {36, 40, 44, 48, 149, 153, 157, 161, 165};
        bool have5g = false;
        for (uint8_t ch : CHANNELS) if (!channelIs2G(ch)) { have5g = true; break; }
        if (!have5g) {
            for (uint8_t ch : k5g) CHANNELS.push_back(ch);
            g_channelsAmended.store(true);
            channelListNote("[RF] 5GHz channels added to saved list: 36/40/44/48/149/153/157/161/165");
        }
    }
    if (bandMode == 2 && !channelListSweeping()) {
        bool have2g = false;
        for (uint8_t ch : CHANNELS) if (channelIs2G(ch)) { have2g = true; break; }
        if (!have2g) {
            const uint8_t k2g[3] = {1, 6, 11};
            for (uint8_t ch : k2g) CHANNELS.push_back(ch);
            g_channelsAmended.store(true);
            channelListNote("[RF] 2.4GHz channels added to saved list: 1/6/11");
        }
    }
#endif
    g_activeChannels.clear();
    for (uint8_t ch : CHANNELS) {
        if (bandMode == 0 && !channelIs2G(ch)) continue;
        if (bandMode == 1 && channelIs2G(ch)) continue;
        g_activeChannels.push_back(ch);
    }
    if (g_activeChannels.empty()) g_activeChannels = CHANNELS;
}

uint8_t activeChannelNext(size_t &idx) {
    std::lock_guard<std::recursive_mutex> lk(g_channelsMtx);
    if (g_activeChannels.empty()) return 0;
    idx = (idx + 1) % g_activeChannels.size();
    return g_activeChannels[idx];
}

bool activeChannelsEmpty() {
    std::lock_guard<std::recursive_mutex> lk(g_channelsMtx);
    return g_activeChannels.empty();
}
