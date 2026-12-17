// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include <Arduino.h>
#include <TinyGPSPlus.h>
#include <FS.h>
#include <SD.h>
#include <SPI.h>
#include <Preferences.h>
#include <time.h>
#ifdef ARDUINO_XIAO_ESP32C5
#include <SoftwareSerial.h>
#endif

// ── Pin Definitions ────────────────────────────────────────────────────────
#ifdef ARDUINO_XIAO_ESP32C5
    // RADARNODE-C5
    #define MESH_RX_PIN     7   // GPIO7  = D3 - to MESH TX
    #define MESH_TX_PIN    23   // GPIO23 = D4 - to MESH RX
    #define RADAR_RX_PIN   25   // GPIO25 = D2 - to HLK TX
    #define RADAR_TX_PIN   24   // GPIO24 = D5 - to HLK RX
    #define SD_CS_PIN       1   // D0
    #define SD_CLK_PIN      8   // D8
    #define SD_MISO_PIN     9   // D9
    #define SD_MOSI_PIN    10   // D10
    #define GPS_RX_PIN     12   // D7 (from GPS TX)
    #define GPS_TX_PIN     11   // D6 (to GPS RX)
#else
    // RADARNODE-S3 
    #define RADAR_RX_PIN    3   // D2 (was RTC SDA / I2C)
    #define RADAR_TX_PIN    6   // D5 (was RTC SCL / I2C)
    #define MESH_RX_PIN     4   // D3
    #define MESH_TX_PIN     5   // D4
    #define SD_CS_PIN       1   // D0
    #define SD_CLK_PIN      7   // D8
    #define SD_MISO_PIN     8   // D9
    #define SD_MOSI_PIN     9   // D10
    #define GPS_RX_PIN     44   // D7
    #define GPS_TX_PIN     43   // D6
#endif

#define AP_SSID_PREFIX "RN"
#define AP_PASS        "r4dar123"

// ── GPS ────────────────────────────────────────────────────────────────────
extern TinyGPSPlus      gps;
#ifdef ARDUINO_XIAO_ESP32C5
extern SoftwareSerial   GPS;
#else
extern HardwareSerial   GPS;
#endif
extern bool             gpsValid;
extern float            gpsLat;
extern float            gpsLon;
extern String           lastGPSData;
extern SemaphoreHandle_t gpsMutex;

// ── Software clock (GPS-disciplined) ───
time_t  getClockEpoch();
bool    setClockFromEpoch(time_t epoch);
void    disciplineClockFromGPS();
String  getFormattedTimestamp();

// ── SD ─────────────────────────────────────────────────────────────────────
extern bool sdAvailable;
extern SemaphoreHandle_t sdMutex;

class SDLock {
    bool taken_;
public:
    explicit SDLock(uint32_t timeoutMs = 2000);
    ~SDLock();
    bool ok() const { return taken_; }
    SDLock(const SDLock&) = delete;
    SDLock& operator=(const SDLock&) = delete;
};

// ── Prefs / identity ───────────────────────────────────────────────────────
extern Preferences prefs;
extern String      nodeId;
String getNodeId();
void   setNodeId(const String &id);

// ── SafeSD ─────────────────────────────────────────────────────────────────
class SafeSD {
public:
    static bool      isAvailable();
    static fs::File  open(const char *path, const char *mode = FILE_READ);
    static bool      exists(const char *path);
    static bool      remove(const char *path);
    static bool      mkdir(const char *path);
    static void      setAvailable(bool avail);
};

// ── Init ───────────────────────────────────────────────────────────────────
void initializeHardware();
void initializeSD();
void initializeGPS();

// ── Runtime ────────────────────────────────────────────────────────────────
void   updateGPSLocation();
void   gpsDrain();
void   logToSD(const String &data);
String getDiagnostics();

void saveRadarPrefs(uint8_t maxDist, uint8_t dir, uint8_t minSpd,
                    uint8_t delay, uint8_t trigger, uint8_t snr,
                    float alarmDist, float alarmSpd,
                    float alarmAng, uint8_t filterCls, float distScale);

// ── Defined in network.cpp — forward-declared so hardware.cpp can call them
void sendToMeshSerial(const String &msg, bool canDelay);
