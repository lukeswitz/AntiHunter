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
    int       rssi;
    int       channel;
    float     score;
    bool      isWifi;
    bool      isMoving;
    float     rssiSlope;   // dBm/sample, positive = strengthening (approaching)
    float     rssiR2;      // R² of linear fit; >R2_MOTION_THRESH = trend explains data (real motion)
    int       direction;   // +1 approaching, -1 receding, 0 unknown
    int       tid;         // 0 = unseen before, >0 = persistent target ID
    ClassHint classHint = ClassHint::None;
};

struct DetectionEvent {
    uint32_t                   t_ms;
    std::vector<ScanCandidate> candidates;
    float       radarDistM;
    float       radarSpeedMps;
    float       radarAngleDeg;
    int         radarDirection;
    float       radarSnr;
    bool        alarm;
    TargetClass targetClass;
    int         wifiTotal   = 0;   // true new-arrival counts before list cap
    int         bleTotal    = 0;
    int         movingTotal = 0;
};

extern std::vector<DetectionEvent> detectionEvents;
extern SemaphoreHandle_t           detectionEventsMutex;
extern AsyncWebSocket              scanWs;
extern std::atomic<bool>           scanRunning;

void initializeScanner();
