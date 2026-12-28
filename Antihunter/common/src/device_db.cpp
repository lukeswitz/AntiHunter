// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "ah_json.h"
#include <SD.h>
#include <NimBLEDevice.h>
#include <NimBLEScan.h>
#include <algorithm>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <unistd.h>
#include "scanner.h"
#include "hardware.h"
#include "main.h"
#include "scanner_internal.h"
#include "psram_table.h"
#include "cuckoo_filter.h"
#include "mac_hex.h"
#include "detect.h"

extern bool parseMac6(const String &in, uint8_t out[6]);

// SD /devicedb.bin is the full append-only record; RAM is a bounded live cache plus a fixed-size cuckoo filter for "seen this MAC", so memory never rises with the number of distinct devices.

PsramTable<DeviceDBEntry> deviceDB;
static CuckooFilter s_devSeen;
PsramSet<uint64_t> s_devDirty;
std::mutex deviceDBMutex;

const char *DEVICE_DB_BIN = "/devicedb.bin";
static const char *DEVICE_DB_BIN_TMP = "/devicedb.bin.tmp";
static const char *DEVICE_DB_BIN_BAK = "/devicedb.bin.bak";
static const char *DEVICE_DB_BIN_PEND = "/devicedb.bin.pend";
static const char *DEVICE_DB_JSONL = "/devicedb.jsonl";
static const char *DEVICE_DB_JSONL_BAK = "/devicedb.jsonl.bak";
static const char *DEVICE_DB_ARCHIVE = "/devicedb_archive.jsonl";

static const uint32_t DEVICE_DB_IDLE_SECS = 7200;
static const uint32_t DEVICE_DB_SEEN_BUCKETS = 65536;
static const size_t REC = sizeof(DeviceDBEntry);
static const size_t DEV_BUF_BYTES = 32 * 1024;

static uint8_t *s_devBuf = nullptr;
static size_t s_devBufLen = 0;
uint32_t s_devRecords = 0;
static uint32_t s_lastSweepSecs = 0;
static bool s_devBakPending = false;
std::atomic<uint32_t> s_devFileGen{0};
void (*g_devAppendHook)(const uint8_t *data, size_t len, uint32_t firstRec) = nullptr;
int (*g_devNewestRecHook)(uint64_t key, uint32_t *rec) = nullptr;
static std::mutex s_devFileMutex;
static std::atomic<bool> s_devCompacting{false};
static size_t s_devBufCap = 0;

static uint64_t deviceDBKey(const uint8_t mac[6])
{
    uint64_t k = 0;
    for (int i = 0; i < 6; i++) k = (k << 8) | mac[i];
    return k;
}

static uint64_t deviceDBKeyStr(const char *macStr)
{
    uint8_t mac[6];
    if (!parseMacHex(macStr, strnlen(macStr, 18), mac)) return 0;
    return deviceDBKey(mac);
}

uint32_t s_devCleanRecords = 0;
uint32_t s_devNewKeys = 0;

static void devSeenAdd(uint64_t key)
{
    if (s_devSeen.insertIfNew(key)) s_devNewKeys++;
}

static void devBufReserve()
{
    if (s_devBuf) return;
    s_devBuf = static_cast<uint8_t *>(heap_caps_malloc(DEV_BUF_BYTES, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    s_devBufCap = s_devBuf ? DEV_BUF_BYTES : 0;
}

static bool devWritePend(const uint8_t *data, size_t len)
{
    std::lock_guard<std::recursive_mutex> sdLock(SafeSD::fileLock());
    File f = SafeSD::open(DEVICE_DB_BIN_PEND, FILE_APPEND);
    const size_t pos = f ? f.size() : 0;
    const size_t wrote = f ? SafeSD::write(f, data, len) : 0;
    if (f) f.close();
    if (wrote == len) return true;
    if (wrote) truncate((String("/sd") + DEVICE_DB_BIN_PEND).c_str(), pos);
    return false;
}

static bool devWriteWhole(const uint8_t *data, size_t len);

static bool devMergePending(uint32_t *movedOut)
{
    *movedOut = 0;
    if (!SafeSD::exists(DEVICE_DB_BIN_PEND)) return true;
    uint8_t *chunk = static_cast<uint8_t *>(heap_caps_malloc(DEV_BUF_BYTES, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    if (!chunk) return false;
    File f = SafeSD::open(DEVICE_DB_BIN_PEND, FILE_READ);
    bool ok = (bool)f;
    uint32_t moved = 0;
    while (ok && f.available() >= (int)REC) {
        const size_t want = (size_t)f.available() / REC * REC;
        const size_t n = want < DEV_BUF_BYTES ? want : DEV_BUF_BYTES;
        ok = SafeSD::read(f, chunk, n) == n && devWriteWhole(chunk, n);
        if (ok) moved += n / REC;
        vTaskDelay(1);
    }
    if (f) f.close();
    heap_caps_free(chunk);
    *movedOut = moved;
    if (ok) ok = SafeSD::remove(DEVICE_DB_BIN_PEND);
    if (ok) Serial.printf("[DEVDB] Added %u devices saved during compaction\n", (unsigned)moved);
    else Serial.println("[DEVDB] Devices saved during compaction stay in /devicedb.bin.pend for the next save");
    return ok;
}

static bool devWriteWhole(const uint8_t *data, size_t len)
{
    std::lock_guard<std::recursive_mutex> sdLock(SafeSD::fileLock());
    if (s_devBakPending) {
        if (!SafeSD::rename(DEVICE_DB_BIN_BAK, DEVICE_DB_BIN)) return false;
        s_devBakPending = false;
        s_devFileGen++;
    }
    File f = SafeSD::open(DEVICE_DB_BIN, FILE_APPEND);
    const size_t pos = f ? f.size() : 0;
    const size_t wrote = f ? SafeSD::write(f, data, len) : 0;
    if (f) f.close();
    if (wrote == len) {
        if (g_devAppendHook) g_devAppendHook(data, len, (uint32_t)(pos / REC));
        return true;
    }
    if (wrote) truncate((String("/sd") + DEVICE_DB_BIN).c_str(), pos);
    return false;
}

bool devBufFlush()
{
    if (s_devBufLen == 0) return true;
    const bool pend = s_devCompacting.load();
    if (!(pend ? devWritePend(s_devBuf, s_devBufLen) : devWriteWhole(s_devBuf, s_devBufLen))) {
        Serial.printf("[DEVDB] SD write failed: %u devices kept in memory for the next save\n", (unsigned)(s_devBufLen / REC));
        return false;
    }
    s_devBufLen = 0;
    return true;
}

void devAppend(const DeviceDBEntry &e)
{
    devBufReserve();
    if (s_devBuf && s_devBufLen + REC > s_devBufCap) devBufFlush();
    if (!s_devBuf || s_devBufLen + REC > s_devBufCap) {
        const uint8_t *rec = reinterpret_cast<const uint8_t *>(&e);
        if (s_devCompacting.load() ? devWritePend(rec, REC) : devWriteWhole(rec, REC)) {
            s_devRecords++;
        } else {
            Serial.println("[DEVDB] SD write failed: 1 device not saved");
            g_sdRecordsNotSaved++;
        }
        return;
    }
    memcpy(s_devBuf + s_devBufLen, &e, REC);
    s_devBufLen += REC;
    s_devRecords++;
}

static void deviceDBNewEntry(DeviceDBEntry &e, const Hit &h, uint32_t now, bool nameIsReal)
{
    memset(&e, 0, sizeof(e));
    snprintf(e.mac, sizeof(e.mac), "%02X:%02X:%02X:%02X:%02X:%02X",
             h.mac[0], h.mac[1], h.mac[2], h.mac[3], h.mac[4], h.mac[5]);
    e.totalSeen = 1;
    e.firstEpoch = now;
    e.lastEpoch = now;
    e.sessionCount = 1;
    e.bestRssi = h.rssi;
    e.isRandomized = hitRotates(h);
    e.isBLE = h.isBLE;
    e.channel = h.ch;
    if (nameIsReal) strncpy(e.name, h.name, sizeof(e.name) - 1);
    const char *v = (h.isBLE && h.bleAddrType) ? nullptr : lookupOuiVendor(h.mac);
    if (v) strncpy(e.vendor, v, sizeof(e.vendor) - 1);
}

static void deviceDBMergeHit(DeviceDBEntry &e, const Hit &h, uint32_t now, bool nameIsReal, bool newSession)
{
    if (newSession) {
        e.totalSeen++;
        e.sessionCount++;
    }
    e.lastEpoch = now;
    if (h.rssi > e.bestRssi) e.bestRssi = h.rssi;
    if (h.ch) e.channel = h.ch;
    if (nameIsReal && !e.name[0]) {
        strncpy(e.name, h.name, sizeof(e.name) - 1);
        e.name[sizeof(e.name) - 1] = '\0';
    }
    const char *v = (h.isBLE && h.bleAddrType) ? nullptr : lookupOuiVendor(h.mac);
    if (v) {
        strncpy(e.vendor, v, sizeof(e.vendor) - 1);
        e.vendor[sizeof(e.vendor) - 1] = '\0';
    }
}

static void deviceDBEvictHook(const PsramTable<DeviceDBEntry>::Entry &e, void *)
{
    devAppend(e.val);
    s_devDirty.erase(e.key);
    g_sdRecordsMoved++;
}

static size_t deviceDBShedForOtherCache(void *)
{
    if (!deviceDBMutex.try_lock()) return 0;
    const size_t n = deviceDB.shed(getEventTimestamp());
    deviceDBMutex.unlock();
    return n;
}

static void deviceDBImportLegacy()
{
    for (const char *path : {DEVICE_DB_JSONL, DEVICE_DB_JSONL_BAK, DEVICE_DB_ARCHIVE}) {
        if (!SafeSD::exists(path)) continue;
        File f = SafeSD::open(path, FILE_READ);
        if (!f) continue;
        uint32_t n = 0;
        while (f.available()) {
            String line = f.readStringUntil('\n');
            line.trim();
            if (line.length() < 10) continue;
            JsonDocument doc(AhJsonAllocator::get());
            if (deserializeJson(doc, line) != DeserializationError::Ok) continue;
            const char *mac = doc["m"] | "";
            uint8_t mb[6];
            if (strlen(mac) < 17 || !parseMac6(String(mac), mb)) continue;
            DeviceDBEntry e = {};
            strncpy(e.mac, mac, 17);
            e.mac[17] = '\0';
            e.totalSeen = doc["t"].as<uint32_t>();
            e.firstEpoch = doc["f"].as<uint32_t>();
            e.lastEpoch = doc["l"].as<uint32_t>();
            e.sessionCount = doc["s"].as<uint16_t>();
            e.bestRssi = doc["r"] | -128;
            e.isRandomized = doc["rd"].as<bool>();
            e.isBLE = doc["ble"].as<bool>();
            e.channel = doc["c"].as<uint8_t>();
            strncpy(e.name, doc["n"] | "", sizeof(e.name) - 1);
            const char *ov = lookupOuiVendor(mb);
            strncpy(e.vendor, ov ? ov : (doc["v"] | ""), sizeof(e.vendor) - 1);
            devSeenAdd(deviceDBKey(mb));
            devAppend(e);
            if ((++n & 0x3FF) == 0) vTaskDelay(1);
        }
        f.close();
    }
    devBufFlush();
}

void loadDeviceDB()
{
    std::lock_guard<std::mutex> lock(deviceDBMutex);
    deviceDB.setEvictHook(deviceDBEvictHook, nullptr);
    cacheHeapAddShedder(&deviceDB, deviceDBShedForOtherCache, nullptr);
    devBufReserve();
    s_devSeen.reserve(DEVICE_DB_SEEN_BUCKETS);
    s_devSeen.clear();
    s_devDirty.clear();
    s_devBufLen = s_devRecords = s_devCleanRecords = s_devNewKeys = 0;
    Serial.printf("[DEVDB] seen filter %u KB fixed\n", (unsigned)(s_devSeen.bytes() / 1024));

    s_devBakPending = !SafeSD::exists(DEVICE_DB_BIN) && SafeSD::exists(DEVICE_DB_BIN_BAK) &&
                      !SafeSD::rename(DEVICE_DB_BIN_BAK, DEVICE_DB_BIN);
    uint32_t pendMoved = 0;
    devMergePending(&pendMoved);
    const char *src = s_devBakPending ? DEVICE_DB_BIN_BAK : DEVICE_DB_BIN;
    if (s_devBakPending) Serial.printf("[DEVDB] Could not restore %s; reading it in place\n", DEVICE_DB_BIN_BAK);
    if (!SafeSD::exists(src)) {
        if (SafeSD::exists(DEVICE_DB_JSONL) || SafeSD::exists(DEVICE_DB_JSONL_BAK) || SafeSD::exists(DEVICE_DB_ARCHIVE)) {
            deviceDBImportLegacy();
            Serial.printf("[DEVDB] Imported %u devices from the old format\n", (unsigned)s_devSeen.count());
            return;
        }
        Serial.println("[DEVDB] No database on SD");
        return;
    }

    File f = SafeSD::open(src, FILE_READ);
    if (!f) {
        Serial.println("[DEVDB] Failed to open database");
        return;
    }
    DeviceDBEntry e;
    uint32_t total = 0;
    while (f.available() >= (int)REC) {
        if (SafeSD::read(f, reinterpret_cast<uint8_t *>(&e), REC) != REC) break;
        e.mac[17] = '\0';
        if (s_devSeen.insertIfNew(deviceDBKeyStr(e.mac))) s_devCleanRecords++;
        total++;
        if ((total & 0x3FF) == 0) vTaskDelay(1);
    }
    f.close();
    s_devRecords = total;
    const uint32_t exact = s_devBakPending ? 0 : sdCleanCount(DEVICE_DB_BIN, total);
    if (exact) s_devCleanRecords = exact;
    Serial.printf("[DEVDB] Loaded %u devices from SD%s\n", (unsigned)s_devSeen.count(), exact ? " (compacted, no duplicates)" : "");
}

uint64_t deviceDBRecKey(uint8_t *rec)
{
    DeviceDBEntry *e = reinterpret_cast<DeviceDBEntry *>(rec);
    e->mac[17] = '\0';
    return deviceDBKeyStr(e->mac);
}

static uint32_t deviceDBRecTime(const uint8_t *rec)
{
    return reinterpret_cast<const DeviceDBEntry *>(rec)->lastEpoch;
}

void deviceDBCompact()
{
#if AH_WEB_UI
    extern std::atomic<int> s_devStreams;
    if (s_devStreams.load() > 0) return;
#endif
    std::lock_guard<std::mutex> fileLock(s_devFileMutex);
    uint32_t newKeysBefore = 0;
    {
        std::lock_guard<std::mutex> lock(deviceDBMutex);
        if (!devBufFlush()) return;
        newKeysBefore = s_devNewKeys;
        s_devCompacting = true;
    }
    const int32_t kept = sdCompactNewestPerKey(DEVICE_DB_BIN, DEVICE_DB_BIN_TMP, DEVICE_DB_BIN_BAK, REC, deviceDBRecKey,
                                               deviceDBRecTime, "DEVDB");
    std::lock_guard<std::mutex> lock(deviceDBMutex);
    s_devCompacting = false;
    s_devFileGen++;
    uint32_t moved = 0;
    devMergePending(&moved);
    if (kept >= 0) {
        s_devCleanRecords = (uint32_t)kept;
        s_devRecords = (uint32_t)kept + moved + (uint32_t)(s_devBufLen / REC);
        s_devNewKeys -= newKeysBefore;
    }
    devBufFlush();
}

static int32_t devReadNewestByIndex(const uint64_t *keys, size_t m, DeviceDBEntry *found, uint8_t *hit)
{
    if (!g_devNewestRecHook) return -1;
    std::lock_guard<std::recursive_mutex> sdLock(SafeSD::fileLock());
    File f = SafeSD::open(DEVICE_DB_BIN, FILE_READ);
    if (!f) return -1;
    int32_t got = 0;
    for (size_t k = 0; k < m; k++) {
        uint32_t rec = 0;
        const int r = g_devNewestRecHook(keys[k], &rec);
        if (r < 0) {
            got = -1;
            break;
        }
        if (r == 0) continue;
        uint8_t buf[sizeof(DeviceDBEntry)];
        if (!f.seek((size_t)rec * REC) || SafeSD::read(f, buf, REC) != REC || deviceDBRecKey(buf) != keys[k]) {
            got = -1;
            break;
        }
        memcpy(&found[k], buf, REC);
        hit[k] = 1;
        got++;
    }
    f.close();
    if (got < 0) memset(hit, 0, m);
    return got;
}

void DeviceDBHistory::clear()
{
    heap_caps_free(keys);
    heap_caps_free(recs);
    heap_caps_free(hit);
    keys = nullptr;
    recs = nullptr;
    hit = nullptr;
    live = nullptr;
    count = liveCount = 0;
    ready = false;
}

bool DeviceDBHistory::wasLive(const uint8_t mac[6]) const
{
    return std::binary_search(live, live + liveCount, deviceDBKey(mac));
}

// Reads back from SD the newest record of each listed device seen in an earlier scan, so its counts continue.
bool DeviceDBHistory::load(const uint8_t *macs, size_t n)
{
    clear();
    if (n == 0) {
        ready = true;
        return true;
    }
    std::lock_guard<std::mutex> fileLock(s_devFileMutex);
    std::lock_guard<std::mutex> lock(deviceDBMutex);
    keys = static_cast<uint64_t *>(heap_caps_malloc(n * sizeof(uint64_t), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    if (!keys) return false;
    size_t m = 0, tail = n;
    for (size_t i = 0; i < n; i++) {
        const uint64_t k = deviceDBKey(macs + i * 6);
        if (deviceDB.find(k)) keys[--tail] = k;
        else if (s_devSeen.contains(k)) keys[m++] = k;
    }
    live = keys + tail;
    liveCount = n - tail;
    std::sort(live, live + liveCount);
    if (m == 0) {
        ready = true;
        return true;
    }
    std::sort(keys, keys + m);
    m = (size_t)(std::unique(keys, keys + m) - keys);
    recs = static_cast<DeviceDBEntry *>(heap_caps_malloc(m * REC, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    hit = static_cast<uint8_t *>(heap_caps_calloc(m, 1, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
    if (!recs || !hit) {
        Serial.printf("[DEVDB] Not enough memory to read the history of %u devices from SD\n", (unsigned)m);
        clear();
        return false;
    }
    devBufFlush();
    int32_t got = devReadNewestByIndex(keys, m, recs, hit);
    if (got < 0) got = sdReadNewestRecords(DEVICE_DB_BIN, REC, deviceDBRecKey, keys, m, reinterpret_cast<uint8_t *>(recs), hit);
    if (got < 0) {
        Serial.printf("[DEVDB] Could not read the history of %u returning devices\n", (unsigned)m);
        clear();
        return false;
    }
    count = m;
    ready = true;
    Serial.printf("[DEVDB] Read the history of %d returning devices from SD (%u looked up, %u in this batch)\n", (int)got, (unsigned)m, (unsigned)n);
    return true;
}

bool mergeHitToDeviceDB(const Hit &h, bool newSession, DeviceDBHistory &history)
{
    bool nameIsReal = h.name[0] &&
                      strcmp(h.name, "Unknown") != 0 &&
                      strcmp(h.name, "WiFi") != 0 &&
                      strcmp(h.name, "[Hidden]") != 0;

    std::lock_guard<std::mutex> lock(deviceDBMutex);
    const uint32_t now = getEventTimestamp();
    const uint64_t key = deviceDBKey(h.mac);
    DeviceDBEntry *old = nullptr;
    if (!deviceDB.find(key) && s_devSeen.contains(key)) {
        const size_t i = (size_t)(std::lower_bound(history.keys, history.keys + history.count, key) - history.keys);
        const bool looked = i < history.count && history.keys[i] == key;
        if (looked && history.hit[i]) {
            old = &history.recs[i];
        } else if (!newSession) {
            return true;
        } else if (!history.ready || history.wasLive(h.mac)) {
            return false;
        }
    }

    bool isNew = false;
    auto *te = deviceDB.upsert(key, now, &isNew);
    DeviceDBEntry direct = {};
    DeviceDBEntry &e = te ? te->val : direct;
    const bool live = te && !isNew;
    if (live || old) {
        if (!live) e = *old;
        deviceDBMergeHit(e, h, now, nameIsReal, newSession);
    } else {
        deviceDBNewEntry(e, h, now, nameIsReal);
        devSeenAdd(key);
    }
    if (old) *old = e;
    if (te) s_devDirty.insert(key);
    else devAppend(e);
    return true;
}

// Flush idle devices to SD and drop them from RAM; called from the scan loop.
void deviceDBIdleSweep()
{
    std::lock_guard<std::mutex> lock(deviceDBMutex);
    const uint32_t now = getEventTimestamp();
    if (now - s_lastSweepSecs < 60) return;
    s_lastSweepSecs = now;
    deviceDB.eraseOlderThan(now, DEVICE_DB_IDLE_SECS);
}

#if AH_SELFTEST
size_t deviceDBForceSweep(uint32_t maxAgeSecs)
{
    std::lock_guard<std::mutex> lock(deviceDBMutex);
    const size_t n = deviceDB.eraseOlderThan(getEventTimestamp(), maxAgeSecs);
    devBufFlush();
    return n;
}
#endif

bool deviceDBFlushPending()
{
    std::unique_lock<std::mutex> lock(deviceDBMutex, std::defer_lock);
    for (int i = 0; i < 200 && !lock.try_lock(); i++) vTaskDelay(pdMS_TO_TICKS(10));
    if (!lock.owns_lock()) return false;
    for (const uint64_t key : s_devDirty) {
        const auto *e = deviceDB.find(key);
        if (e) devAppend(e->val);
    }
    s_devDirty.clear();
    devBufFlush();
    return true;
}

static bool devFlushDirty()
{
    for (const uint64_t key : s_devDirty) {
        const auto *e = deviceDB.find(key);
        if (e) devAppend(e->val);
    }
    s_devDirty.clear();
    return devBufFlush();
}

#if AH_WEB_UI
bool deviceDBFlushDirtyToSD()
{
    std::lock_guard<std::mutex> fileLock(s_devFileMutex);
    std::lock_guard<std::mutex> lock(deviceDBMutex);
    return devFlushDirty();
}
#endif

void saveDeviceDB()
{
    bool compact = false;
    {
        std::lock_guard<std::mutex> lock(deviceDBMutex);
        const uint32_t uniq = (uint32_t)s_devSeen.count();
        compact = devFlushDirty() && uniq > 0 && s_devRecords > uniq * 2;
    }
    if (compact) deviceDBCompact();
    std::lock_guard<std::mutex> fileLock(s_devFileMutex);
    std::lock_guard<std::mutex> lock(deviceDBMutex);
    const bool flushed = devFlushDirty();
    if (flushed)
        Serial.printf("[DEVDB] Saved: %u devices on SD (%u live in memory)\n",
                      (unsigned)s_devSeen.count(), (unsigned)deviceDB.size());
    else
        Serial.printf("[DEVDB] Save incomplete: %u devices are still waiting for SD\n",
                      (unsigned)(s_devBufLen / REC));
    deviceDB.clear();
}

uint32_t getDeviceDBSize()
{
    std::lock_guard<std::mutex> lock(deviceDBMutex);
    return (uint32_t)s_devSeen.count();
}

bool clearDeviceDB()
{
    std::lock_guard<std::mutex> fileLock(s_devFileMutex);
    std::lock_guard<std::mutex> lock(deviceDBMutex);
    deviceDB.clear();
    s_devSeen.clear();
    s_devDirty.clear();
    s_devBufLen = s_devRecords = s_devCleanRecords = s_devNewKeys = 0;
    s_devFileGen++;
    bool ok = SafeSD::isAvailable();
    sdCleanCountDrop(DEVICE_DB_BIN);
    for (const char *p : {DEVICE_DB_BIN, DEVICE_DB_BIN_TMP, DEVICE_DB_BIN_BAK, DEVICE_DB_BIN_PEND, DEVICE_DB_JSONL,
                          DEVICE_DB_JSONL_BAK, DEVICE_DB_ARCHIVE})
        if (SafeSD::exists(p) && !SafeSD::remove(p)) ok = false;
    if (ok) sdOrderMarkWrite(DEVICE_DB_BIN);
    Serial.println(ok ? "[DEVDB] Database cleared" : "[DEVDB] Database clear failed on SD");
    return ok;
}
