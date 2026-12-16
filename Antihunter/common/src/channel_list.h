// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <vector>

extern std::vector<uint8_t> CHANNELS;
extern std::vector<uint8_t> g_activeChannels;
extern std::recursive_mutex g_channelsMtx;
extern std::atomic<bool> g_channelsAmended;

uint8_t channelListBandMode();
#ifdef ARDUINO_XIAO_ESP32C5
bool channelListSweeping();
void channelListNote(const char *msg);
std::vector<uint8_t> activeChannelsSnapshot();
#endif

std::vector<uint8_t> channelsSnapshot();
void rebuildActiveChannels();
uint8_t activeChannelNext(size_t &idx);
bool activeChannelsEmpty();
