#include "hardware.h"
#include "radar.h"
#include "network.h"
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
#ifdef ARDUINO_XIAO_ESP32C5
// Dedicated SPI bus for SD on C5 — avoids shared-SPI init issues on RISC-V
static SPIClass sdSpi(FSPI);
#define SD_SPI_BUS sdSpi
#else
#define SD_SPI_BUS SPI
#endif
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
    struct tm *t = gmtime(&epoch);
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
static bool sdTryInit(uint32_t freqHz) {
    SD.end();
    SD_SPI_BUS.end();
    delay(50);

    pinMode(SD_CS_PIN,   OUTPUT);
    pinMode(SD_MOSI_PIN, OUTPUT);
    pinMode(SD_CLK_PIN,  OUTPUT);
    pinMode(SD_MISO_PIN, INPUT_PULLUP);
    digitalWrite(SD_CS_PIN,   HIGH);
    digitalWrite(SD_MOSI_PIN, HIGH);
    digitalWrite(SD_CLK_PIN,  LOW);

    gpio_pullup_en((gpio_num_t)SD_MISO_PIN);
    gpio_pullup_en((gpio_num_t)SD_MOSI_PIN);
    gpio_pullup_en((gpio_num_t)SD_CS_PIN);
    delay(50);

    for (int i = 0; i < 12; ++i) {
        digitalWrite(SD_CLK_PIN, HIGH);
        delayMicroseconds(2);
        digitalWrite(SD_CLK_PIN, LOW);
        delayMicroseconds(2);
    }

    SD_SPI_BUS.begin(SD_CLK_PIN, SD_MISO_PIN, SD_MOSI_PIN, SD_CS_PIN);
    delay(10);

    SD_SPI_BUS.beginTransaction(SPISettings(100000, MSBFIRST, SPI_MODE0));
    digitalWrite(SD_CS_PIN, HIGH);
    for (int i = 0; i < 12; ++i) SD_SPI_BUS.transfer(0xFF);
    SD_SPI_BUS.endTransaction();
    delay(10);

    if (!SD.begin(SD_CS_PIN, SD_SPI_BUS, freqHz)) return false;
    uint8_t  cardType = SD.cardType();
    uint64_t cardMB   = SD.cardSize() / (1024 * 1024);
    if (cardType == CARD_NONE || cardMB == 0) { SD.end(); return false; }
    Serial.printf("[SD] OK: type=%u %lluMB @ %luHz\n",
                  cardType, (unsigned long long)cardMB, (unsigned long)freqHz);
    SafeSD::setAvailable(true);
    return true;
}

void initializeSD() {
    if (!sdMutex) sdMutex = xSemaphoreCreateMutex();
    Serial.println("[SD] Initializing...");
    static const uint32_t freqSweep[] = { 400000, 1000000, 200000, 4000000 };
    static const uint32_t attemptBackoffMs[] = { 0, 250, 500 };
    for (size_t a = 0; a < sizeof(attemptBackoffMs)/sizeof(attemptBackoffMs[0]); ++a) {
        if (attemptBackoffMs[a]) {
            Serial.printf("[SD] retry %u after %ums...\n", (unsigned)a, (unsigned)attemptBackoffMs[a]);
            delay(attemptBackoffMs[a]);
        }
        for (size_t i = 0; i < sizeof(freqSweep)/sizeof(freqSweep[0]); ++i) {
            if (sdTryInit(freqSweep[i])) return;
            delay(200);
        }
    }
    Serial.println("[SD] FAILED — continuing without SD");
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

String getGPSData() { return lastGPSData; }

// ── saveRadarPrefs ─────────────────────────────────────────────────────────────
void saveRadarPrefs(uint8_t maxDist, uint8_t dir, uint8_t minSpd,
                    uint8_t delay, uint8_t trigger, uint8_t snr,
                    float alarmDist, float alarmSpd) {
    prefs.putUChar("rMaxDist",   maxDist);
    prefs.putUChar("rDir",       dir);
    prefs.putUChar("rMinSpd",    minSpd);
    prefs.putUChar("rDelay",     delay);
    prefs.putUChar("rTrigger",   trigger);
    prefs.putUChar("rSnr",       snr);
    prefs.putFloat("rAlarmDist", alarmDist);
    prefs.putFloat("rAlarmSpd",  alarmSpd);
}
