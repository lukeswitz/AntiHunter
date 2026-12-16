// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "channel_list.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <thread>

std::vector<uint8_t> CHANNELS = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
static std::atomic<uint8_t> s_band{0};
uint8_t channelListBandMode() { return s_band.load(); }
bool channelListSweeping() { return false; }
void channelListNote(const char *) {}

static bool known(uint8_t ch) {
    static const uint8_t ok[] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 36, 40, 44, 48, 149, 153, 157, 161, 165};
    return std::find(std::begin(ok), std::end(ok), ch) != std::end(ok);
}

int main() {
    rebuildActiveChannels();
    std::atomic<bool> stop{false};
    std::atomic<long> reads{0}, bad{0};
    std::thread hop([&] {
        size_t idx = 0;
        while (!stop.load()) {
#ifdef OLD_HOP_READER
            if (g_activeChannels.empty()) continue;
            idx = (idx + 1) % g_activeChannels.size();
            const uint8_t ch = g_activeChannels[idx];
#else
            const uint8_t ch = activeChannelNext(idx);
#endif
            if (ch && !known(ch)) bad++;
            reads++;
        }
    });
    std::thread cfg([&] {
        const std::vector<std::vector<uint8_t>> lists = {{1, 6, 11}, {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}, {36, 40, 149}};
        for (int i = 0; i < 20000 || reads.load() < 20000; i++) {
            {
                std::lock_guard<std::recursive_mutex> lk(g_channelsMtx);
                CHANNELS = lists[i % lists.size()];
            }
            s_band.store((uint8_t)(i % 3));
            rebuildActiveChannels();
        }
        stop.store(true);
    });
    cfg.join();
    hop.join();
    std::printf("channel list: %ld hop reads during 20000 list and band changes, %ld bad channels\n", reads.load(), bad.load());
    return bad.load() == 0 && reads.load() > 0 ? 0 : 1;
}
