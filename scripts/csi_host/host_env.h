// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include <Arduino.h>
enum MeshPriority { PRIO_CONTROL, PRIO_EVENT };
bool meshEnqueuePrio(const String &msg, MeshPriority prio);
extern std::atomic<bool> meshEnabled;
extern std::atomic<bool> scanStopPending;
extern std::atomic<bool> stopMeshDrain;
constexpr uint32_t STOP_FLUSH_WAIT_MS = 5000;
String getNodeId();
String getFormattedTimestamp();
void *cacheHeapAlloc(size_t bytes);
void sentinel_kill();
bool sentinel_yieldAndWait(uint32_t timeoutMs);
void scanSetCountdown(int secs, bool forever);
bool radioStopSTA();
std::vector<uint8_t> channelsSnapshot();
extern bool apReachDuringScan;
#define AP_CHANNEL 6
#define AP_HOME_DWELL_MS 100
#define COUNTRY "US"
namespace antihunter { extern std::mutex lastResultsMutex; extern std::string lastResults; }
