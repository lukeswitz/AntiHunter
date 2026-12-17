// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include <Arduino.h>
#include "radar.h"

enum class BaselineState : uint8_t { IDLE, LEARNING, ESTABLISHED };

// Traffic baseline — tracks radar detection rate and device scan counts
// during a user-triggered learning window, then compares live traffic.
// Does NOT persist across reboots.
struct TrafficBaseline {
    BaselineState state          = BaselineState::IDLE;
    uint32_t      learnStart     = 0;
    uint32_t      learnDuration  = 300000;  // ms; default 5 min

    // Learned stats (computed on finalize)
    float radarDetPerMin = 0.0f;
    float devAvgUnique   = 0.0f;
    float devAvgBle      = 0.0f;
    float devAvgWifi     = 0.0f;

    // Learning accumulators
    uint32_t lrnEvents      = 0;
    uint32_t lrnSpdCnt[3]   = {};  // 0-10, 10-30, 30+ km/h
    uint32_t lrnClsCnt[4]   = {};  // per TargetClass
    uint32_t lrnScanCnt     = 0;
    float    lrnUniqueSum   = 0.0f;
    float    lrnBleSum      = 0.0f;
    float    lrnWifiSum     = 0.0f;

    // Rolling radar event ring (last 60) — always populated for live rate
    uint32_t evtRing[60]    = {};
    int      evtHead        = 0;
    int      evtCount       = 0;

    // Last triggered-scan counts
    float lastScanUnique    = 0.0f;
    float lastScanBle       = 0.0f;
    float lastScanWifi      = 0.0f;
};

extern TrafficBaseline    gTrafficBaseline;
extern SemaphoreHandle_t  trafficBaselineMutex;

void   initializeTrafficBaseline();
void   baselineStart(uint32_t durationSecs);
void   baselineStop();
void   baselineFeedRadar(const RadarSample &s);
void   baselineFeedScan(int unique, int ble, int wifi);
void   baselineTick();

// Returns current/baseline ratio; NAN if no established baseline.
float  baselinePhysicalRatio();
float  baselineDeviceRatio();

String baselineStatusJson();
