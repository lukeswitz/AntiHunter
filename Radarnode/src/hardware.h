#pragma once
#include <Arduino.h>
#include <TinyGPSPlus.h>
#include <FS.h>
#include <SD.h>
#include <SPI.h>
#include <Preferences.h>
#include <time.h>

// ── Pin Definitions ────────────────────────────────────────────────────────
#ifdef ARDUINO_XIAO_ESP32C5
    // All values are raw GPIO numbers (not Arduino Dx pin indices)
    #define RADAR_RX_PIN  12   // GPIO12 = D7 (canonical XIAO C5 UART RX). NB: GPIO5/MTDO emits JTAG noise — do not use for sensor.
    #define RADAR_TX_PIN  11   // GPIO11 = D6 (canonical XIAO C5 UART TX)
    #define MESH_RX_PIN    7   // GPIO7  = D3
    #define MESH_TX_PIN   23   // GPIO23 = D4
    #define VIBRATION_PIN   2   // GPIO2 pad (back of XIAO C5, labeled GPIO2)
    #define SD_CS_PIN       1   // D0
    #define SD_CLK_PIN      8   // D8
    #define SD_MISO_PIN     9   // D9  — 10kΩ pull-up to 3.3V required
    #define SD_MOSI_PIN    10   // D10
    #define GPS_I2C        1
    #define GPS_SDA_PIN   25   // D2
    #define GPS_SCL_PIN   24   // D5
#else
    // RADARNODE-S3 — PCB identical to DIGINODE-S3; radar on freed RTC pins
    #define RADAR_RX_PIN    3   // D2 (was RTC SDA / I2C)
    #define RADAR_TX_PIN    6   // D5 (was RTC SCL / I2C)
    #define MESH_RX_PIN     4   // D3
    #define MESH_TX_PIN     5   // D4
    #define VIBRATION_PIN   2   // D1
    #define SD_CS_PIN       1   // D0
    #define SD_CLK_PIN      7   // D8
    #define SD_MISO_PIN     8   // D9
    #define SD_MOSI_PIN     9   // D10
    #define GPS_RX_PIN     44   // D7
    #define GPS_TX_PIN     43   // D6
#endif

#define AP_SSID_PREFIX "RADARNODE"
#define AP_PASS        "radar1234"

// ── GPS ────────────────────────────────────────────────────────────────────
extern TinyGPSPlus      gps;
#ifndef GPS_I2C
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

// ── Vibration ──────────────────────────────────────────────────────────────
extern volatile bool  vibrationDetected;
extern unsigned long  lastVibrationTime;
extern unsigned long  lastVibrationAlert;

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
void initializeVibrationSensor();

// ── Runtime ────────────────────────────────────────────────────────────────
void   updateGPSLocation();
void   gpsDrain();
void   checkAndSendVibrationAlert();
void   logToSD(const String &data);
String getDiagnostics();
String getGPSData();

void saveRadarPrefs(uint8_t maxDist, uint8_t dir, uint8_t minSpd,
                    uint8_t delay, uint8_t trigger, uint8_t snr,
                    float alarmDist, float alarmSpd);

// ── Defined in network.cpp — forward-declared so hardware.cpp can call them
void sendToMeshSerial(const String &msg, bool canDelay);
void broadcastToTerminal(const String &msg);
