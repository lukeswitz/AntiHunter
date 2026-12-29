// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include <Arduino.h>
#include <atomic>
#include "csi_metric.h"

#define CSI_MAX_LINKS 12

struct CsiLinkView {
    char mac[18];
    uint32_t packets;
    uint32_t ageMs;
    uint32_t events;
    int8_t rssi;
    float rate;
    float mad;
    float floorMad;
    float spread;
    float score;
    float acf;
    float vote;
    float z;
    float sig;
    float peakScore;
    bool motion;
};

extern std::atomic<bool> csiRawDump;
extern std::atomic<bool> csiTelemetry;
extern std::atomic<uint8_t> csiPinnedChannel;
extern std::atomic<uint32_t> csiThresholdMilli;
extern std::atomic<uint64_t> csiExcludeMac;
extern std::atomic<uint32_t> csiHoldMs;
extern std::atomic<uint32_t> csiAreaDutyMinS;
extern std::atomic<uint32_t> csiAreaRadiosNeeded;
void setCsiAreaConfig(uint32_t dutyMinS, uint32_t radiosNeeded);
extern std::atomic<uint32_t> csiConsecNeeded;
extern std::atomic<uint32_t> csiSolicitMs;
extern std::atomic<uint32_t> csiMeshGapS;
extern std::atomic<uint8_t> csiNoTx;
extern std::atomic<uint8_t> csiAllowRandom;
extern std::atomic<uint32_t> csiZGateMilli;
void setCsiNoTx(bool noTx);
void setCsiZGate(uint32_t zMilli);
bool csiPresetValues(const String &name, float &thr, uint32_t &dutyMinS, uint32_t &spots, uint32_t &zMilli);
void csiInit();
bool csiAddPeerMac(const uint8_t *m);
void csiAnnouncePeer();
extern std::atomic<uint8_t> csiMgmtOnly;
#if CONFIG_SOC_WIFI_HE_SUPPORT
extern std::atomic<bool> csiRequireCeVld;
#endif

void csiMotionTask(void *pv);
String getCsiResults();
String getCsiJson();
void setCsiConfig(uint8_t channel, float threshold, uint32_t holdMs, uint32_t consec,
                  bool rawDump, bool telemetry);
void loadCsiConfigFromPrefs();
void csiClearCalibration();
#if AH_WEB_UI
bool csiClearResults();
#endif
