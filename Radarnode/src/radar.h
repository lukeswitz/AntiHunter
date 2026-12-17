// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include <Arduino.h>
#include <HLK_LD2451.h>
#include <ESPAsyncWebServer.h>
#include <vector>
#include <atomic>

#define RADAR_MAX_DIST_M  100.0f
#define RADAR_FOV_DEG      20.0f
#define RADAR_HALF_FOV    (RADAR_FOV_DEG / 2.0f)

// RADAR_RX_PIN / RADAR_TX_PIN defined in hardware.h — do not redefine here

enum class RadarState  { IDLE, TRIGGERED, LINGER };
enum class TargetClass : uint8_t { UNKNOWN = 0, PERSON = 1, VEHICLE = 2 };

// Mirrors the LD2451 sensor-side parameters (protocol 1.2.3 / 1.2.5).
struct RadarSensorCfg {
    uint8_t maxDist;
    uint8_t dir;      // 0 away only, 1 approach only, 2 both
    uint8_t minSpd;
    uint8_t delay;
    uint8_t trigger;
    uint8_t snr;
};

enum class RadarApplyState : uint8_t { IDLE = 0, PENDING = 1, OK = 2, FAILED = 3 };

struct RadarSample {
    uint32_t    t_ms        = 0;
    bool        alarm       = false;
    float       distance_m  = NAN;
    float       speed_mps   = NAN;
    float       angle_deg   = NAN;
    float       snr         = NAN;
    int         direction   = 0;   // -1 receding, +1 approaching
    TargetClass targetClass = TargetClass::UNKNOWN;
};

struct RadarFix {
    double lat     = 0.0;
    double lon     = 0.0;
    float  bearing = NAN;
};

struct RadarLogRow {
    uint32_t t_ms;
    float    d, v, a, snr;
    int      dir;
    bool     alarm;
};

struct RadarStats {
    uint32_t totalDetections;
    uint32_t alarmCount;
    uint32_t lastAlarmMs;
    float    maxSpeedMps;
    float    minDistM;
};

extern HardwareSerial RadarSerial;
extern HLK_LD2451     sensor;

extern RadarSample              latestSample;
extern SemaphoreHandle_t        latestSampleMutex;

extern RadarState               radarState;
extern SemaphoreHandle_t        scanTriggerSemaphore;
extern SemaphoreHandle_t        scanStopSemaphore;

extern std::vector<RadarLogRow> radarLog;
extern size_t                   radarLogHead;
extern bool                     radarLogWrapped;

extern RadarStats               radarStats;
extern SemaphoreHandle_t        radarStatsMutex;

extern std::atomic<bool>     rfEnrichEnabled;
extern std::atomic<uint32_t> rfCooldownMs;
extern std::atomic<uint32_t> radarLingerMs;

extern float    kdist;
extern float    alarmDistM;
extern float    alarmSpeedMps;
extern float    alarmAngleDeg;
extern float    radarHeadingDeg;
extern uint8_t  filterTargetClass;
extern std::atomic<uint32_t> radarTriggerT;

extern std::atomic<uint8_t>  alarmDirMode;
extern std::atomic<uint8_t>  radarApplyState;
extern std::atomic<uint32_t> radarApplyAtMs;

extern AsyncWebSocket radarWs;

void   initializeRadar();
bool   radarNodeFix(double &lat, double &lon);
bool   radarTargetFix(const RadarSample &s, RadarFix &out);
void   broadcastRadarSamples(const RadarSample &best, const RadarSample *t, int n);
void   radarLogPush(const RadarSample &s);
String getRadarDiagLine();

RadarSensorCfg radarSensorCfgFromPrefs();
bool           radarQueueSensorConfig(const RadarSensorCfg &cfg);
String         radarFirmwareString();
