// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
// Shared internals for the scanner translation units (scanner.cpp + scanner_probe.cpp).
#include "psram_table.h"
#include "scanner.h"
#include <atomic>
#include <mutex>
#include <map>
#include <esp_heap_caps.h>

// ---- Probe-subsystem shared types ----
using ProbeDevicesMap = std::map<String, ProbeDevice, std::less<String>,
    CacheAllocator<std::pair<const String, ProbeDevice>>>;
struct ProbeName {
    uint64_t macs[3];
    uint32_t devices;
    bool responded;
    char ssid[33];
};

constexpr size_t PROBE_RESULTS_SHOW = 200;
constexpr size_t PROBE_NAMES_SHOW = 1000;

// ---- Probe-subsystem globals (defined in scanner.cpp) ----
extern ProbeDevicesMap probeDevices;
extern std::mutex probeMutex;
extern PsramTable<ProbeName> probeNames;

// ---- Probe SSID helpers (defined in scanner_probe.cpp, called from snifferScanTask) ----
void addProbeSsid(ProbeDevice &dev, const char *ssid, bool fromResponse = false);
void probeNoteName(const char *ssid, bool responded);
bool probeNameIsGhost(const char *ssid);
bool extractSsidFromIE(const uint8_t *payload, uint16_t frameLen, uint16_t ieStart, char *ssidBuf, size_t ssidBufSize);
bool extractSsidFromProbe(const uint8_t *payload, uint16_t frameLen, char *ssidBuf, size_t ssidBufSize, bool *isWildcard = nullptr);
// Caller holds probeMutex. Makes room in the cache region for one more probe device.
void probeMakeRoom();
// Caller holds probeMutex. Merges every device into the probe database, reading earlier history back from SD first.
void mergeProbeDevicesToDB(ProbeDevicesMap &devs);
// Caller holds probeMutex. Fills history for devices marked known whose details are still on SD.
void probeDBResolveHistory(ProbeDevicesMap &devs);

// ---- Shared scanner helpers (defined in scanner.cpp, called from scanner_probe.cpp) ----
bool matchesMac(const uint8_t *mac);
String sanitizeAscii(const char *s, size_t maxLen);
uint8_t triScanChannel();
void uniqueNote(const uint8_t mac[6], bool ble);

struct SniffDev {
    Hit hit;
    uint32_t seen = 0;
    uint8_t flags = 0;
};

bool listScanRadioStart();
bool listScanWifiStep(std::map<String, uint32_t> &localDeviceLastSeen, uint32_t LOCAL_DEDUPE_WINDOW,
                      uint32_t &lastWiFiScan, bool triMode);
bool listScanRadioStop();
NimBLEScanResults bleListen(uint32_t ms, uint32_t joinableMs);
extern std::atomic<bool> bleStepRuns;

// ---- Shared scanner state (ScanMode from network.h; NimBLEScan from NimBLE headers) ----
extern std::atomic<bool> scanning;
extern std::atomic<bool> stopRequested;
extern ScanMode currentScanMode;
extern NimBLEScan *pBLEScan;
