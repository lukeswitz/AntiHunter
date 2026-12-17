// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include <Arduino.h>
#include <ESPAsyncWebServer.h>
#include <vector>
#include <atomic>
#include "radar.h"

enum class ClassHint : uint8_t {
    None        = 0,
    PhoneApple  = 1,   // Apple Continuity Nearby-Info/Handoff/AirDrop — primary target class
    PhoneGeneric= 2,   // Google FastPair, Samsung Mobile, Microsoft phone — mid-tier phone-class
    VehicleWifi = 3,   // Tesla / BMW / Mercedes / Ford SYNC / OnStar / brand-infotainment SSID
};

struct ScanCandidate {
    String    mac;
    String    name;
    String    manuf;       // BLE: company name/ID from manufacturer-specific AD data
    int       rssi = 0;
    int       channel = 0;
    float     score = 0.0f;
    bool      isWifi = false;
    bool      isMoving = false;
    float     rssiSlope = 0.0f;   // dBm/sample, positive = strengthening (approaching)
    float     rssiR2 = 0.0f;      // R² of linear fit; >R2_MOTION_THRESH = trend explains data (real motion)
    int       direction = 0;   // +1 approaching, -1 receding, 0 unknown
    int       tid = 0;         // 0 = unseen before, >0 = persistent target ID
    ClassHint classHint = ClassHint::None;
};

struct DetectionEvent {
    uint32_t                   t_ms = 0;
    std::vector<ScanCandidate> candidates;
    float       radarDistM = 0.0f;
    float       radarSpeedMps = 0.0f;
    float       radarAngleDeg = 0.0f;
    int         radarDirection = 0;
    float       radarSnr = 0.0f;
    bool        alarm = false;
    TargetClass targetClass = TargetClass::UNKNOWN;
    bool        hasNodeFix  = false;
    double      nodeLat     = 0.0;
    double      nodeLon     = 0.0;
    bool        hasTgtFix   = false;
    double      tgtLat      = 0.0;
    double      tgtLon      = 0.0;
    float       tgtBearing  = NAN;
    int         wifiTotal   = 0;   // true new-arrival counts before list cap
    int         bleTotal    = 0;
    int         movingTotal = 0;
};

template <typename T>
inline void addEventFix(T &o, const DetectionEvent &ev) {
    if (ev.hasNodeFix) { o["nlat"] = ev.nodeLat; o["nlon"] = ev.nodeLon; }
    if (ev.hasTgtFix)  { o["tlat"] = ev.tgtLat;  o["tlon"] = ev.tgtLon; o["brg"] = ev.tgtBearing; }
}

extern std::vector<DetectionEvent> detectionEvents;
extern SemaphoreHandle_t           detectionEventsMutex;
extern AsyncWebSocket              scanWs;
extern std::atomic<bool>           scanRunning;

// -95dBm ~= 100m LOS at 2.4GHz, matching RADAR_MAX_DIST_M; weaker hits are out of radar range
extern std::atomic<int>            scanRssiFloor;
extern std::atomic<uint32_t>       bleDwellMs;

void initializeScanner();
