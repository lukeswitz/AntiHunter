// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "hardware.h"
#include "radar.h"
#include "network.h"
#include "tri.h"
#include <Arduino.h>
#include <ArduinoJson.h>
#include <WiFi.h>
#include <HardwareSerial.h>
#include "driver/gpio.h"
#include "nvs_flash.h"
#include <mutex>

// ── GPS ──────────────────────────────────────────────────────────────────────
TinyGPSPlus    gps;
#ifdef ARDUINO_XIAO_ESP32C5
SoftwareSerial GPS;
#else
HardwareSerial GPS(2);
#endif
bool     gpsValid    = false;
float    gpsLat      = 0.0f;
float    gpsLon      = 0.0f;
String   lastGPSData = "No GPS data";
SemaphoreHandle_t gpsMutex = nullptr;

// ── SD ───────────────────────────────────────────────────────────────────────
bool sdAvailable = false;
SemaphoreHandle_t sdMutex = nullptr;

SDLock::SDLock(uint32_t timeoutMs) : taken_(false) {
    if (sdMutex) taken_ = (xSemaphoreTake(sdMutex, pdMS_TO_TICKS(timeoutMs)) == pdTRUE);
}
SDLock::~SDLock() {
    if (taken_ && sdMutex) xSemaphoreGive(sdMutex);
}

// ── Software clock (GPS-disciplined) ──────/
static volatile time_t   _clockBase  = 0;
static volatile uint32_t _clockSetAt = 0;

time_t getClockEpoch() {
    if (_clockBase == 0) return 0;
    return _clockBase + (millis() - _clockSetAt) / 1000;
}

bool setClockFromEpoch(time_t epoch) {
    if (epoch < 1000000000L) return false;
    bool firstSet = (_clockBase == 0);
    time_t prior = firstSet ? 0 : (time_t)(_clockBase + (millis() - _clockSetAt) / 1000);
    long delta = firstSet ? 0 : (long)(epoch - prior);
    _clockBase  = epoch;
    _clockSetAt = millis();
    if (firstSet || labs(delta) > 30) {
        Serial.printf("[TIME] Clock %s: %lu%s\n",
                      firstSet ? "set" : "resync",
                      (unsigned long)epoch,
                      firstSet ? "" : (String(" (drift ") + delta + "s)").c_str());
    }
    return true;
}

String getFormattedTimestamp() {
    time_t epoch = getClockEpoch();
    if (epoch == 0) {
        uint32_t ts = millis();
        char buf[12];
        snprintf(buf, sizeof(buf), "%02d:%02d:%02d",
                 (int)((ts / 3600000) % 24), (int)((ts / 60000) % 60), (int)((ts / 1000) % 60));
        return String(buf);
    }
    const struct tm *t = gmtime(&epoch);
    char buf[30];
    snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d UTC",
             t->tm_year + 1900, t->tm_mon + 1, t->tm_mday,
             t->tm_hour, t->tm_min, t->tm_sec);
    return String(buf);
}

static time_t gpsDateTimeToEpoch(int year, int month, int day, int hour, int min, int sec) {
    static const int DAYS_IN_MONTH[12] = {31,28,31,30,31,30,31,31,30,31,30,31};
    uint32_t days = 0;
    for (int y = 1970; y < year; y++) {
        bool leap = (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0));
        days += leap ? 366 : 365;
    }
    bool leap = (year % 4 == 0 && (year % 100 != 0 || year % 400 == 0));
    for (int m = 1; m < month; m++) {
        days += DAYS_IN_MONTH[m - 1];
        if (m == 2 && leap) days++;
    }
    days += (uint32_t)(day - 1);
    return (time_t)((uint64_t)days * 86400 + hour * 3600 + min * 60 + sec);
}

void disciplineClockFromGPS() {
    if (!gps.date.isValid() || !gps.time.isValid()) return;
    if (gps.time.age() > 3000 || gps.date.age() > 3000) return;
    int year  = gps.date.year();
    int month = gps.date.month();
    int day   = gps.date.day();
    int hour  = gps.time.hour();
    int min   = gps.time.minute();
    int sec   = gps.time.second();
    if (year < 2020 || year > 2050) return;
    if (month < 1 || month > 12 || day < 1 || day > 31) return;
    if (hour > 23 || min > 59 || sec > 59) return;

    time_t epoch = gpsDateTimeToEpoch(year, month, day, hour, min, sec);
    time_t current = getClockEpoch();
    if (current == 0 || labs((long)(epoch - current)) > 30) {
        setClockFromEpoch(epoch);
    }
}

// ── Identity ─────────────────────────────────────────────────────────────────
Preferences prefs;
String      nodeId = "";

String getNodeId() { return nodeId; }
void   setNodeId(const String &id) { nodeId = id; }

// ── SafeSD ────────────────────────────────────────────────────────────────────
bool SafeSD::isAvailable() { return sdAvailable; }

void SafeSD::setAvailable(bool avail) { sdAvailable = avail; }

fs::File SafeSD::open(const char *path, const char *mode) {
    if (!sdAvailable) return fs::File();
    return SD.open(path, mode);
}

bool SafeSD::exists(const char *path) {
    if (!sdAvailable) return false;
    SDLock lk;
    if (!lk.ok()) return false;
    return SD.exists(path);
}

bool SafeSD::remove(const char *path) {
    if (!sdAvailable) return false;
    SDLock lk;
    if (!lk.ok()) return false;
    return SD.remove(path);
}

bool SafeSD::mkdir(const char *path) {
    if (!sdAvailable) return false;
    SDLock lk;
    if (!lk.ok()) return false;
    return SD.mkdir(path);
}

// ── initializeHardware ────────────────────────────────────────────────────────
void initializeHardware() {
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        nvs_flash_erase();
        err = nvs_flash_init();
    }
    if (err != ESP_OK) {
        Serial.printf("[NVS] FATAL: 0x%x\n", err);
        while (1) delay(5000);
    }

    if (!prefs.begin("radarnode", false)) {
        Serial.println("[NVS] FATAL: cannot open namespace");
        while (1) delay(5000);
    }

    randomSeed(esp_random());

    String id = prefs.getString("nodeId", "");
    if (id.length() == 0) {
        char buf[8];
        snprintf(buf, sizeof(buf), "RN%03d", (int)(esp_random() % 900 + 100));
        id = buf;
        prefs.putString("nodeId", id);
    }
    setNodeId(id);
    Serial.printf("[HW] Node ID: %s\n", id.c_str());
}

// ── initializeSD ──────────────────────────────────────────────────────────────
#if CONFIG_IDF_TARGET_ESP32C5
#include "esp_private/periph_ctrl.h"
#include "hal/spi_ll.h"
#include "hal/spi_types.h"
#include "soc/periph_defs.h"

// arduino-esp32 spiStartBus() has no C5 branch, so SPI2 stays clock-gated and every transfer reads 0x00
static void spi2EnsureBusClock() {
    static bool done = false;
    if (done) return;
    done = true;
    PERIPH_RCC_ACQUIRE_ATOMIC(PERIPH_GPSPI2_MODULE, ref_count) {
        if (ref_count == 0) {
            spi_ll_enable_bus_clock(SPI2_HOST, true);
            spi_ll_reset_register(SPI2_HOST);
            spi_ll_enable_clock(SPI2_HOST, true);
        }
    }
    Serial.println("[SD] C5: SPI2 bus clock ungated");
}
#else
static void spi2EnsureBusClock() {}
#endif

void initializeSD() {
    if (!sdMutex) sdMutex = xSemaphoreCreateMutex();
    Serial.println("Initializing SD card...");
    Serial.printf("[SD] GPIO Pins SCK=%d MISO=%d MOSI=%d CS=%d\n", SD_CLK_PIN, SD_MISO_PIN, SD_MOSI_PIN, SD_CS_PIN);
    SPI.end();
    spi2EnsureBusClock();
    SPI.begin(SD_CLK_PIN, SD_MISO_PIN, SD_MOSI_PIN);
#ifdef ARDUINO_XIAO_ESP32C5
    gpio_set_pull_mode((gpio_num_t)SD_MISO_PIN, GPIO_PULLUP_ONLY);
#endif
    delay(100);
    if (SD.begin(SD_CS_PIN, SPI, 400000)) {
        uint64_t cardSize = SD.cardSize() / (1024 * 1024);
        Serial.printf("SD Card initialized: %lluMB\n", cardSize);
        SafeSD::setAvailable(true);
        return;
    }
    Serial.println("[SD] FAILED");
    sdAvailable = false;
}

// ── initializeGPS ─────────────────────────────────────────────────────────────
static int gpsReadByte() { return GPS.available() ? GPS.read() : -1; }

void gpsDrain() {
    int c;
    while ((c = gpsReadByte()) >= 0) gps.encode((char)c);
}

void initializeGPS() {
    Serial.println("[GPS] Initializing...");
    gpsMutex = xSemaphoreCreateMutex();
#ifdef ARDUINO_XIAO_ESP32C5
    GPS.begin(9600, SWSERIAL_8N1, GPS_RX_PIN, GPS_TX_PIN, false, 256);
    Serial.printf("[GPS] SoftwareSerial RX:%d TX:%d\n", GPS_RX_PIN, GPS_TX_PIN);
#else
    GPS.setRxBufferSize(2048);
    GPS.begin(9600, SERIAL_8N1, GPS_RX_PIN, GPS_TX_PIN);
    Serial.printf("[GPS] UART RX:%d TX:%d\n", GPS_RX_PIN, GPS_TX_PIN);
#endif
    delay(500);

    unsigned long start = millis();
    bool sawSentence = false;
    while (millis() - start < 4000) {
        int c = gpsReadByte();
        if (c < 0) { delay(2); continue; }
        if (gps.encode((char)c)) { sawSentence = true; break; }
    }
    Serial.println(sawSentence ? "[GPS] NMEA detected" : "[GPS] No NMEA — check wiring / allow cold-start time");
}

// ── updateGPSLocation ────────────────────────────────────────────────────────
void updateGPSLocation() {
    static unsigned long lastDataTime = 0;
    static bool wasLocked = false;

    int ch;
    while ((ch = gpsReadByte()) >= 0) {
        if (!gps.encode((char)ch)) continue;
        lastDataTime = millis();
        bool nowLocked = gps.location.isValid();

        if (nowLocked) {
            if (gpsMutex && xSemaphoreTake(gpsMutex, pdMS_TO_TICKS(50)) == pdTRUE) {
                gpsLat   = gps.location.lat();
                gpsLon   = gps.location.lng();
                gpsValid = true;
                xSemaphoreGive(gpsMutex);
            }
            triFeedGPS(gpsLat, gpsLon, gps.hdop.isValid() ? gps.hdop.hdop() : 99.9f);
            lastGPSData = "Lat: " + String(gpsLat, 6) + ", Lon: " + String(gpsLon, 6);
            if (!wasLocked) {
                int sats = gps.satellites.isValid() ? (int)gps.satellites.value() : 0;
                float hdop = gps.hdop.isValid() ? gps.hdop.hdop() : 99.9f;
                Serial.printf("[GPS] LOCKED %s sats=%d HDOP=%.1f\n",
                              lastGPSData.c_str(), sats, hdop);
                String msg = getNodeId() + ": GPS: LOCKED Location="
                           + String(gpsLat, 6) + "," + String(gpsLon, 6)
                           + " sats=" + String(sats) + " HDOP=" + String(hdop, 1);
                sendToMeshSerial(msg, false);
                logToSD("GPS locked: " + lastGPSData);
                broadcastToLog("[GPS] LOCKED " + lastGPSData);
            }
        } else {
            gpsValid    = false;
            lastGPSData = "No valid GPS fix";
            if (wasLocked) {
                Serial.println("[GPS] LOST");
                sendToMeshSerial(getNodeId() + ": GPS: LOST", false);
                broadcastToLog("[GPS] LOST");
            }
        }
        wasLocked = nowLocked;
    }

    if (lastDataTime > 0 && millis() - lastDataTime > 30000 && gpsValid) {
        gpsValid    = false;
        lastGPSData = "No data for " + String((millis() - lastDataTime) / 1000) + "s";
    }
}

// ── logToSD ───────────────────────────────────────────────────────────────────
void logToSD(const String &data) {
    if (!SafeSD::isAvailable()) { Serial.println("[SD] log skip — SD unavailable"); return; }
    SDLock lk;
    if (!lk.ok()) { Serial.println("[SD] log skip — lock timeout"); return; }
    static File logFile;
    static uint32_t writeCount = 0;

    if (!logFile || writeCount % 50 == 0) {
        if (logFile) { logFile.flush(); logFile.close(); }
        logFile = SD.open("/radarnode.log", FILE_APPEND);
        if (!logFile) logFile = SD.open("/radarnode.log", FILE_WRITE);
        if (!logFile) { Serial.println("[SD] Failed to open log"); return; }
        Serial.printf("[SD] log reopened path=/radarnode.log size=%u\n", (unsigned)logFile.size());
    }

    String ts = getFormattedTimestamp();
    size_t n = logFile.printf("[%s] %s\n", ts.c_str(), data.c_str());
    if (n == 0) {
        Serial.println("[SD] Write failed (disk full?)");
        logFile.close();
        return;
    }
    Serial.printf("[SD] log write bytes=%u count=%u\n", (unsigned)n, (unsigned)(writeCount + 1));
    if (++writeCount % 10 == 0) logFile.flush();
}

// ── getDiagnostics ────────────────────────────────────────────────────────────
String getDiagnostics() {
    static std::mutex diagMx;
    static unsigned long lastTime = 0;
    static String cached = "";
    std::lock_guard<std::mutex> lock(diagMx);
    if (millis() - lastTime < 500 && cached.length() > 0) return cached;
    lastTime = millis();

    uint32_t up = millis() / 1000;
    char upBuf[12];
    snprintf(upBuf, sizeof(upBuf), "%02lu:%02lu:%02lu", (unsigned long)(up/3600),
             (unsigned long)((up%3600)/60), (unsigned long)(up%60));

    String s;
    s.reserve(512);
    s += "Node: " + getNodeId() + "\n";
    s += "Uptime: " + String(upBuf) + "\n";
    s += "AP IP: " + WiFi.softAPIP().toString() + "\n";
    s += "Clock: " + getFormattedTimestamp() + "\n";
    s += "GPS: " + String(gpsValid ? "Locked" : "Searching") + "\n";
    if (gpsValid) s += "Location: " + String(gpsLat, 5) + "," + String(gpsLon, 5) + "\n";
    s += "SD: " + String(sdAvailable ? "OK" : "Not available") + "\n";
    s += getRadarDiagLine() + "\n";
    s += "Heap: " + String(ESP.getFreeHeap() / 1024) + "KB free\n";
    cached = s;
    return s;
}

// ── saveRadarPrefs ─────────────────────────────────────────────────────────────
void saveRadarPrefs(uint8_t maxDist, uint8_t dir, uint8_t minSpd,
                    uint8_t delay, uint8_t trigger, uint8_t snr,
                    float alarmDist, float alarmSpd,
                    float alarmAng, uint8_t filterCls, float distScale) {
    prefs.putUChar("rMaxDist",   maxDist);
    prefs.putUChar("rDir",       dir);
    prefs.putUChar("rMinSpd",    minSpd);
    prefs.putUChar("rDelay",     delay);
    prefs.putUChar("rTrigger",   trigger);
    prefs.putUChar("rSnr",       snr);
    prefs.putFloat("rAlarmDist", alarmDist);
    prefs.putFloat("rAlarmSpd",  alarmSpd);
    prefs.putFloat("rAlarmAng",  alarmAng);
    prefs.putUChar("rFilterCls", filterCls);
    prefs.putFloat("rKdist",     distScale);
}
