// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include <Arduino.h>
#include <vector>

static const size_t   TRI_MAX_REPORTS   = 8;
static const uint32_t TRI_WINDOW_MS_DEF = 3000;
static const float    TRI_RANGE_SIGMA_M = 2.0f;
static const int      TRI_MAX_ITER      = 24;
static const double   TRI_STEP_TOL_M    = 0.1;

static const uint16_t GPS_MIN_SAMPLES_TO_JUDGE = 5;
static const float    GPS_HDOP_REJECT_RATIO    = 3.0f;
static const float    GPS_JUMP_REJECT_M        = 40.0f;
static const uint8_t  GPS_REJECT_RESET_COUNT   = 12;

struct TriReport {
    String   nodeId;
    double   nodeLat    = 0.0;
    double   nodeLon    = 0.0;
    bool     hasNodePos = false;
    float    distM      = NAN;
    float    bearingDeg = NAN;
    double   tgtLat     = 0.0;
    double   tgtLon     = 0.0;
    bool     hasTgtFix  = false;
    bool     self       = false;
    uint32_t rxMs       = 0;
    uint16_t samples    = 1;
};

struct NodePosAvg {
    double   lat      = 0.0;
    double   lon      = 0.0;
    float    hdop     = 99.9f;
    float    bestHdop = 99.9f;
    uint16_t samples  = 0;
    uint8_t  rejects  = 0;
    bool     valid    = false;
};

struct TriFix {
    bool        ok           = false;
    double      lat          = 0.0;
    double      lon          = 0.0;
    float       uncertaintyM = NAN;
    float       confidence   = 0.0f;
    uint8_t     nodeCount    = 0;
    const char *method       = "none";
};

void   geodeticToENU(double lat, double lon, double refLat, double refLon, double &e, double &n);
void   enuToGeodetic(double e, double n, double refLat, double refLon, double &lat, double &lon);
float  triHaversineM(double lat1, double lon1, double lat2, double lon2);
bool   triTrilaterate(const std::vector<TriReport> &reports, TriFix &out);

void     triInit();
void     triIngest(const TriReport &r);
bool     triSolve(TriFix &out);
String   triJson();
void     triSetWindowMs(uint32_t ms);
uint32_t triWindowMs();
void     triSetEnabled(bool on);
bool     triEnabled();

void     triFeedGPS(double lat, double lon, float hdop);
bool     triNodePos(double &lat, double &lon);
NodePosAvg triNodePosStats();
void     triResetNodePos();
