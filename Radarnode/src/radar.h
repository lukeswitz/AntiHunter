#pragma once
#include <Arduino.h>
#include <ESPAsyncWebServer.h>
#include <vector>

// HLK-LD2451 physical limits
#define RADAR_MAX_DIST_M 100.0f
#define RADAR_FOV_DEG     20.0f
#define RADAR_HALF_FOV   (RADAR_FOV_DEG / 2.0f)

extern HardwareSerial RadarSerial;

struct RadarSample {
    uint32_t t_ms       = 0;
    bool     alarm      = false;
    float    distance_m = NAN;
    float    speed_mps  = NAN;
    float    angle_deg  = NAN;
    int      direction  = 0;  // -1 receding, +1 approaching, 0 unknown
    String   rawHex;
};

struct RadarTarget {
    uint32_t t_ms;
    float    distance_m;
    float    speed_mps;
    float    angle_deg;
    int      direction;
    bool     alarm;
};

struct RadarLogRow {
    uint32_t t_ms;
    float    d, v, a;
    int      dir;
    bool     alarm;
};

extern RadarSample             latestSample;
extern AsyncWebSocket          radarWs;
extern std::vector<RadarLogRow> radarLog;
extern size_t                  radarLogHead;
extern bool                    radarLogWrapped;
extern float                   kdist;
extern float                   alarmDistM;
extern float                   alarmSpeedMps;

// Auto-baud
extern int          radarBaudCandidates[];
extern const int    NUM_RADAR_BAUDS;
extern volatile int radarBaudIdx;
extern bool         autoBaudEnabled;

bool   withinRadarSpec(const RadarSample &s);
bool   withinAlarmThreshold(const RadarSample &s);
bool   parseAsciiLine(const String &line, RadarSample &out);
bool   decodeFrame(const uint8_t *data, size_t n, RadarSample &out);
void   broadcastRadarSample();
void   radarLogPush(const RadarSample &s);
void   processRadarByte(uint8_t b);
void   autoBaudTick();
void   initializeRadar();
String toHex(const uint8_t *d, size_t n);
String getRadarDiagLine();
