#pragma once
#include <Arduino.h>
#include <ESPAsyncWebServer.h>
#include <vector>

struct ScanCandidate {
    String  mac;
    String  name;
    int     rssi;
    int     channel;
    float   score;
    bool    isWifi;
    bool    isMoving;
    float   rssiSlope;   // dBm/sample, positive = strengthening (approaching)
    int     direction;   // +1 approaching, -1 receding, 0 unknown
};

struct DetectionEvent {
    uint32_t                   t_ms;
    std::vector<ScanCandidate> candidates;
    float    radarDistM;
    float    radarSpeedMps;
    float    radarAngleDeg;
    int      radarDirection;
    bool     alarm;
};

extern std::vector<DetectionEvent> detectionEvents;
extern SemaphoreHandle_t           detectionEventsMutex;
extern AsyncWebSocket              scanWs;

void initializeScanner();
