// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include <SD.h>
#include <NimBLEDevice.h>
#include <NimBLEScan.h>
#include <algorithm>
#include <atomic>
#include <deque>
#include <functional>
#include <mutex>
#include <vector>
#include "web_api.h"
#include "scanner.h"
#include "hardware.h"
#include "scanner_internal.h"
#include "psram_table.h"
#include "detect.h"
#include "db_view.h"
#include "device_catalog.h"

extern std::mutex deviceDBMutex;
extern const char *DEVICE_DB_BIN;
static const size_t REC = sizeof(DeviceDBEntry);
extern uint32_t s_devRecords;
extern std::atomic<uint32_t> s_devFileGen;
extern uint32_t s_devCleanRecords;
extern uint32_t s_devNewKeys;
extern bool deviceDBFlushDirtyToSD();
extern uint64_t deviceDBRecKey(uint8_t *rec);
extern void deviceDBCompact();

static bool devHasDuplicates()
{
    return s_devRecords > s_devCleanRecords + s_devNewKeys;
}

static DbKeepMask s_devKeep;

std::atomic<int> s_devStreams{0};

template <typename F>
static bool devScanNewest(bool rows, F fn)
{
    return dbScanNewest<DeviceDBEntry>(s_devKeep, DEVICE_DB_BIN, deviceDBMutex, s_devStreams, s_devFileGen, devHasDuplicates,
                                       deviceDBRecKey, rows, fn);
}

static bool devKeepFresh()
{
    if (devCatalogBuild() && devCatalogKeepMask(s_devKeep)) return true;
    return devScanNewest(false, [](const DeviceDBEntry &, uint32_t) {});
}

DeviceDBStream::~DeviceDBStream()
{
    if (holds) s_devStreams--;
    heap_caps_free(blk);
}

static std::atomic<uint32_t> s_devPrepReq{0};
static std::atomic<uint32_t> s_devPrepDone{0};
static std::atomic<bool> s_devPrepOk{true};

static void deviceDBPrepareList()
{
    s_devPrepOk = deviceDBFlushDirtyToSD() && devKeepFresh();
}

void deviceDBServicePrep()
{
    const uint32_t want = s_devPrepReq.load();
    if (want == s_devPrepDone.load()) return;
    deviceDBPrepareList();
    s_devPrepDone = want;
}

static constexpr uint32_t DB_WORKER_STACK = 12288;
static TaskHandle_t s_dbWorker = nullptr;

int32_t dbWorkerStackFree()
{
    return s_dbWorker ? (int32_t)uxTaskGetStackHighWaterMark(s_dbWorker) : -1;
}
static std::mutex s_sdJobsMutex;
static std::deque<std::function<void()>> s_sdJobs;

static void dbWorkerTask(void *)
{
    for (;;) {
        ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
        deviceDBServicePrep();
        probeDBServicePrep();
        for (;;) {
            std::function<void()> job;
            {
                std::lock_guard<std::mutex> lock(s_sdJobsMutex);
                if (s_sdJobs.empty()) break;
                job = std::move(s_sdJobs.front());
                s_sdJobs.pop_front();
            }
            job();
        }
    }
}

bool sdWorkerRun(std::function<void()> job)
{
    {
        std::lock_guard<std::mutex> lock(s_sdJobsMutex);
        s_sdJobs.push_back(job);
    }
    if (dbWorkerKick()) return true;
    std::lock_guard<std::mutex> lock(s_sdJobsMutex);
    s_sdJobs.pop_back();
    return false;
}

static bool workerKick(TaskHandle_t &h, TaskFunction_t fn, const char *name)
{
    static std::mutex m;
    std::lock_guard<std::mutex> lock(m);
    if (!h) {
#ifdef ARDUINO_XIAO_ESP32C5
        xTaskCreatePinnedToCoreWithCaps(fn, name, DB_WORKER_STACK, nullptr, 1, &h, tskNO_AFFINITY, MALLOC_CAP_SPIRAM);
#else
        xTaskCreatePinnedToCore(fn, name, DB_WORKER_STACK, nullptr, 1, &h, tskNO_AFFINITY);
#endif
        if (!h) return false;
    }
    xTaskNotifyGive(h);
    return true;
}

bool dbWorkerKick()
{
    return workerKick(s_dbWorker, dbWorkerTask, "dbprep");
}

static TaskHandle_t s_quickWorker = nullptr;
static std::mutex s_quickJobsMutex;
static std::deque<std::function<void()>> s_quickJobs;

int32_t sdQuickStackFree()
{
    return s_quickWorker ? (int32_t)uxTaskGetStackHighWaterMark(s_quickWorker) : -1;
}

static void quickWorkerTask(void *)
{
    for (;;) {
        ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
        for (;;) {
            std::function<void()> job;
            {
                std::lock_guard<std::mutex> lock(s_quickJobsMutex);
                if (s_quickJobs.empty()) break;
                job = std::move(s_quickJobs.front());
                s_quickJobs.pop_front();
            }
            job();
        }
    }
}

bool sdQuickRun(std::function<void()> job)
{
    {
        std::lock_guard<std::mutex> lock(s_quickJobsMutex);
        s_quickJobs.push_back(job);
    }
    if (workerKick(s_quickWorker, quickWorkerTask, "sdquick")) return true;
    std::lock_guard<std::mutex> lock(s_quickJobsMutex);
    s_quickJobs.pop_back();
    return false;
}

static size_t deviceDBFormatRow(const DeviceDBEntry &e, bool first, char *out, size_t cap)
{
    String v = sanitizeAscii(e.vendor, sizeof(e.vendor));
    String n = sanitizeAscii(e.name, sizeof(e.name));
    int len = snprintf(out, cap,
                       "%s{\"mac\":\"%s\",\"seen\":%u,\"sessions\":%u,\"first\":%u,\"last\":%u,"
                       "\"rssi\":%d,\"vendor\":\"%s\",\"name\":\"%s\",\"rand\":%s,\"ble\":%s,\"ch\":%u}",
                       first ? "" : ",", e.mac, (unsigned)e.totalSeen, (unsigned)e.sessionCount,
                       (unsigned)e.firstEpoch, (unsigned)e.lastEpoch, (int)e.bestRssi, v.c_str(), n.c_str(),
                       e.isRandomized ? "true" : "false", e.isBLE ? "true" : "false", (unsigned)e.channel);
    if (len < 0) return 0;
    return (size_t)len < cap ? (size_t)len : cap - 1;
}

// Streams one newest row per device from the SD record for /api/devicedb.
void deviceDBStreamPrepare(DeviceDBStream &st)
{
    st.waitGen = s_devPrepReq.fetch_add(1) + 1;
    deviceDBServicePrep();
}

size_t deviceDBStreamFill(DeviceDBStream &st, uint8_t *buf, size_t maxLen)
{
    size_t written = 0;
    while (written < maxLen) {
        if (st.pendOff < st.pendLen) {
            size_t n = st.pendLen - st.pendOff;
            if (n > maxLen - written) n = maxLen - written;
            memcpy(buf + written, st.pend + st.pendOff, n);
            st.pendOff += n;
            written += n;
            continue;
        }
        st.pendOff = st.pendLen = 0;
        if (st.phase == 0) {
            if (!st.waitGen) {
                st.waitGen = s_devPrepReq.fetch_add(1) + 1;
                if (!dbWorkerKick()) deviceDBServicePrep();
            }
            if ((int32_t)(s_devPrepDone.load() - st.waitGen) < 0) return DB_STREAM_WAIT;
            if (!s_devPrepOk.load()) break;
            std::lock_guard<std::mutex> lock(deviceDBMutex);
            st.end = s_devKeep.end;
            st.keep = s_devKeep.bits;
            st.holds = true;
            s_devStreams++;
            st.pend[0] = '[';
            st.pendLen = 1;
            st.cursor = 0;
            st.first = 1;
            st.phase = 1;
            continue;
        }
        if (st.phase == 1) {
            if (st.cursor + REC > st.end) {
                st.phase = 2;
            } else {
                if (st.cursor < st.blkStart || st.cursor + REC > st.blkStart + st.blkLen) {
                    const size_t kBlkRecs = 64;
                    if (!st.blk) st.blk = static_cast<uint8_t *>(heap_caps_malloc(kBlkRecs * REC, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
                    size_t want = st.end - st.cursor;
                    if (want > kBlkRecs * REC) want = kBlkRecs * REC;
                    want -= want % REC;
                    size_t got = 0;
                    if (st.blk) {
                        std::lock_guard<std::mutex> lock(deviceDBMutex);
                        File f = SafeSD::open(DEVICE_DB_BIN, FILE_READ);
                        if (f && f.seek(st.cursor)) got = SafeSD::read(f, st.blk, want);
                        if (f) f.close();
                    }
                    if (got < REC) {
                        Serial.println("[DEVDB] Read failed while sending the device list");
                        st.phase = 3;
                        break;
                    }
                    st.blkStart = st.cursor;
                    st.blkLen = got - got % REC;
                }
                if (!dbKeep(st.keep, (uint32_t)(st.cursor / REC))) {
                    st.cursor += REC;
                    continue;
                }
                DeviceDBEntry e;
                memcpy(&e, st.blk + (st.cursor - st.blkStart), REC);
                e.mac[17] = '\0';
                st.pendLen = (uint16_t)deviceDBFormatRow(e, st.first != 0, st.pend, sizeof(st.pend));
                st.first = 0;
                st.cursor += REC;
                continue;
            }
        }
        if (st.phase == 2) {
            st.pend[0] = ']';
            st.pendLen = 1;
            st.phase = 3;
            continue;
        }
        break;
    }
    return written;
}

template <typename F>
static bool devScanAll(F fn)
{
    if (devCatalogBuild()) return devCatalogForEach(fn);
    return devScanNewest(true, fn);
}

void deviceListCatalogStart()
{
    devCatalogInit();
}

static bool devReadRecs(const uint32_t *recs, size_t n, DeviceDBEntry *out)
{
    return dbReadRecs<DeviceDBEntry>(DEVICE_DB_BIN, deviceDBMutex, recs, n, out);
}

static void devAppendRows(String &out, const uint32_t *recs, size_t n)
{
    std::vector<DeviceDBEntry> rows(n);
    if (n && !devReadRecs(recs, n, rows.data())) n = 0;
    char line[320];
    for (size_t i = 0; i < n; i++) {
        const size_t len = deviceDBFormatRow(rows[i], i == 0, line, sizeof(line));
        out.concat(line, len);
    }
}

// Per device: record number, last-seen event, and first-seen event when it is over 60 s before last.
struct DevTlEntry {
    uint32_t rec;
    uint32_t last;
    uint32_t first;
};
static DevTlEntry *s_tlDevs = nullptr;
static uint32_t s_tlCount = 0, s_tlLo = 0, s_tlHi = 0, s_tlGen = UINT32_MAX;

static bool deviceDBTimelineBuild(uint32_t gen)
{
    cacheHeapRelease(s_tlDevs);
    s_tlDevs = nullptr;
    s_tlCount = 0;
    s_tlGen = UINT32_MAX;
    const size_t maxRecs = (SafeSD::exists(DEVICE_DB_BIN) ? SafeSD::size(DEVICE_DB_BIN) / REC : 0) + 256;
    s_tlDevs = static_cast<DevTlEntry *>(cacheHeapAlloc(maxRecs * sizeof(DevTlEntry)));
    if (!s_tlDevs) return false;
    uint32_t lo = UINT32_MAX, hi = 0, n = 0;
    const bool ok = devScanAll([&](const DeviceDBEntry &e, uint32_t rec) {
        const bool lOk = dbEpochOk(e.lastEpoch), fOk = dbEpochOk(e.firstEpoch);
        const bool span = lOk && fOk && e.lastEpoch > e.firstEpoch + 60;
        if (!lOk || n >= maxRecs) return;
        s_tlDevs[n++] = {rec, e.lastEpoch, span ? e.firstEpoch : 0};
        const uint32_t a = span ? e.firstEpoch : e.lastEpoch;
        if (a < lo) lo = a;
        if (e.lastEpoch > hi) hi = e.lastEpoch;
    });
    if (!ok) {
        cacheHeapRelease(s_tlDevs);
        s_tlDevs = nullptr;
        return false;
    }
    s_tlCount = n;
    s_tlLo = lo == UINT32_MAX ? 0 : lo;
    s_tlHi = hi;
    s_tlGen = gen;
    return true;
}

static void deviceDBRunTimeline(DbView &v, uint32_t gen)
{
    const bool cat = devCatalogBuild();
    if (cat) {
        cacheHeapRelease(s_tlDevs);
        s_tlDevs = nullptr;
        s_tlCount = 0;
        s_tlGen = UINT32_MAX;
    } else if ((v.fresh || s_tlGen != gen) && !deviceDBTimelineBuild(gen)) {
        v.out = "{\"error\":\"Not enough memory or SD read failed\"}";
        return;
    }
    struct TlHit {
        uint32_t t;
        uint32_t rec;
    };
    std::vector<uint32_t> cells(v.cells, 0);
    std::vector<TlHit> tl;
    const double step = (v.cells && v.tlTo > v.tlFrom) ? (v.tlTo - v.tlFrom) / v.cells : 0;
    auto tlBefore = [](const TlHit &a, const TlHit &b) { return a.t != b.t ? a.t > b.t : a.rec > b.rec; };
    uint32_t outLo = s_tlLo, outHi = s_tlHi;
    auto visit = [&](const DevTlEntry &d) {
        uint32_t best = 0;
        for (const uint32_t t : {d.last, d.first}) {
            if (!t) continue;
            if (step > 0 && t >= v.tlFrom && t < v.tlTo) {
                size_t c = (size_t)((t - v.tlFrom) / step);
                if (c >= cells.size()) c = cells.size() - 1;
                cells[c]++;
            }
            if (t >= v.listFrom && t < v.listTo && t > best) best = t;
        }
        if (!best) return;
        const TlHit h{best, d.rec};
        if (tl.size() < v.listLim) {
            tl.push_back(h);
            std::push_heap(tl.begin(), tl.end(), tlBefore);
        } else if (tlBefore(h, tl.front())) {
            std::pop_heap(tl.begin(), tl.end(), tlBefore);
            tl.back() = h;
            std::push_heap(tl.begin(), tl.end(), tlBefore);
        }
    };
    if (cat) {
        uint32_t lo = UINT32_MAX, hi = 0;
        const bool ok = devCatalogTimes([&](uint32_t rec, uint32_t first, uint32_t last) {
            const bool lOk = dbEpochOk(last), fOk = dbEpochOk(first);
            const bool span = lOk && fOk && last > first + 60;
            if (!lOk) return;
            const uint32_t a = span ? first : last;
            if (a < lo) lo = a;
            if (last > hi) hi = last;
            visit(DevTlEntry{rec, last, span ? first : 0});
        });
        if (!ok) {
            v.out = "{\"error\":\"Not enough memory or SD read failed\"}";
            return;
        }
        outLo = lo == UINT32_MAX ? 0 : lo;
        outHi = hi;
    } else {
        for (uint32_t i = 0; i < s_tlCount; i++) visit(s_tlDevs[i]);
    }
    std::sort_heap(tl.begin(), tl.end(), tlBefore);
    std::vector<uint32_t> recs;
    for (const TlHit &h : tl) recs.push_back(h.rec);
    v.out = "{\"lo\":" + String(outLo) + ",\"hi\":" + String(outHi) + ",\"cells\":[";
    for (size_t i = 0; i < cells.size(); i++) {
        if (i) v.out += ',';
        v.out += String(cells[i]);
    }
    v.out += "],\"rows\":[";
    devAppendRows(v.out, recs.data(), recs.size());
    v.out += "]}";
}

static DbIndex s_devIndex;

struct DevLazy {
    uint32_t gen = UINT32_MAX;
    uint32_t end = 0;
    uint32_t cursor = 0;
    uint32_t first = UINT32_MAX;
    uint32_t last = 0;
    uint32_t *recs = nullptr;
    uint32_t count = 0;
    uint32_t cap = 0;
    uint64_t *seen = nullptr;
    uint32_t slots = 0;
    std::unique_ptr<DbTopK> top;
    void release()
    {
        cacheHeapRelease(recs);
        cacheHeapRelease(seen);
        recs = nullptr;
        seen = nullptr;
        count = cap = slots = 0;
    }
};
static DevLazy s_devLazy;

static bool devLazyReserve(DevLazy &z, uint32_t need)
{
    if (need > z.cap) {
        uint32_t cap = z.cap ? z.cap : 1024;
        while (cap < need) cap *= 2;
        uint32_t *r = static_cast<uint32_t *>(cacheHeapAlloc((size_t)cap * sizeof(uint32_t)));
        if (!r) return false;
        if (z.count) memcpy(r, z.recs, (size_t)z.count * sizeof(uint32_t));
        cacheHeapRelease(z.recs);
        z.recs = r;
        z.cap = cap;
    }
    if ((uint64_t)need * 2 > z.slots) {
        uint32_t slots = z.slots ? z.slots : 2048;
        while ((uint64_t)slots < (uint64_t)need * 2) slots *= 2;
        uint64_t *t = static_cast<uint64_t *>(cacheHeapAlloc((size_t)slots * sizeof(uint64_t)));
        if (!t) return false;
        memset(t, 0, (size_t)slots * sizeof(uint64_t));
        for (uint32_t i = 0; i < z.slots; i++) {
            if (!z.seen[i]) continue;
            const uint64_t key = z.seen[i] - 1;
            sdKeySetInsert(t, slots - 1, key, sdKeyMix(key));
        }
        cacheHeapRelease(z.seen);
        z.seen = t;
        z.slots = slots;
    }
    return true;
}

static bool devLazyFill(uint32_t want, uint32_t gen)
{
    static const uint32_t kBlkFirst = 64, kBlkMax = 256;
    uint32_t blkRecs = kBlkFirst;
    DevLazy &z = s_devLazy;
    std::unique_ptr<uint8_t, void (*)(void *)> blk(static_cast<uint8_t *>(cacheHeapAlloc(kBlkMax * REC)), cacheHeapRelease);
    if (!blk) return false;
    s_devStreams++;
    File f;
    uint32_t end;
    {
        std::lock_guard<std::mutex> lock(deviceDBMutex);
        f = SafeSD::open(DEVICE_DB_BIN, FILE_READ);
        end = f ? (uint32_t)(f.size() / REC) : 0;
    }
    bool ok = (bool)f || end == 0;
    if (ok && (z.gen != gen || z.end != end || !z.top)) {
        z.gen = gen;
        z.end = z.cursor = end;
        z.first = UINT32_MAX;
        z.last = 0;
        z.release();
        z.top.reset(new (std::nothrow) DbTopK());
        if (!z.top) ok = false;
    }
    char vs[sizeof(DeviceDBEntry::vendor) + 1];
    while (ok && z.count < want && z.cursor > 0) {
        const uint32_t n = z.cursor < blkRecs ? z.cursor : blkRecs;
        if (blkRecs < kBlkMax) blkRecs *= 2;
        const uint32_t pos = z.cursor - n;
        ok = devLazyReserve(z, z.count + n);
        if (ok) {
            std::lock_guard<std::mutex> lock(deviceDBMutex);
            ok = f.seek((size_t)pos * REC) && SafeSD::read(f, blk.get(), (size_t)n * REC) == (size_t)n * REC;
        }
        for (uint32_t j = n; ok && j-- > 0;) {
            uint8_t *raw = blk.get() + (size_t)j * REC;
            const uint64_t key = deviceDBRecKey(raw);
            if (!sdKeySetInsert(z.seen, z.slots - 1, key, sdKeyMix(key))) continue;
            const DeviceDBEntry &e = *reinterpret_cast<const DeviceDBEntry *>(raw);
            z.recs[z.count++] = pos + j;
            const uint32_t lo = dbEpochOk(e.firstEpoch) ? e.firstEpoch : (dbEpochOk(e.lastEpoch) ? e.lastEpoch : 0);
            const uint32_t hi = dbEpochOk(e.lastEpoch) ? e.lastEpoch : lo;
            if (lo && lo < z.first) z.first = lo;
            if (hi > z.last) z.last = hi;
            dbSanitize(e.vendor, sizeof(e.vendor), vs, sizeof(vs));
            z.top->add(vs);
        }
        if (ok) z.cursor = pos;
        vTaskDelay(1);
    }
    if (f) {
        std::lock_guard<std::mutex> lock(deviceDBMutex);
        f.close();
    }
    s_devStreams--;
    if (!ok) z.gen = UINT32_MAX;
    return ok;
}

static bool devLazyView(DbView &v)
{
    static bool ordered = false;
    if (!ordered && !(ordered = sdOrderMarked(DEVICE_DB_BIN)) && !scanning.load() && SafeSD::exists(DEVICE_DB_BIN))
        deviceDBCompact();
    if (!devLazyFill(v.off + v.lim, s_devFileGen.load())) return false;
    const DevLazy &z = s_devLazy;
    const uint32_t loaded = z.count;
    const uint32_t total = z.cursor == 0 ? loaded : (getDeviceDBSize() > loaded ? getDeviceDBSize() : loaded);
    v.out = "{\"total\":" + String(total) + ",\"first\":" + String(z.first == UINT32_MAX ? 0 : z.first) +
            ",\"last\":" + String(z.last) + ",\"top\":" + z.top->json() + ",\"rows\":[";
    const uint32_t from = v.off < loaded ? v.off : loaded;
    const uint32_t to = from + v.lim < loaded ? from + v.lim : loaded;
    if (to > from) {
        std::vector<DeviceDBEntry> rows(to - from);
        if (!devReadRecs(z.recs + from, to - from, rows.data())) return false;
        std::vector<char> line(700);
        for (size_t i = 0; i < rows.size(); i++) {
            const size_t len = deviceDBFormatRow(rows[i], i == 0, line.data(), line.size());
            v.out.concat(line.data(), len);
        }
    }
    v.out += "]}";
    return true;
}

static void deviceDBRunView(DbView &v)
{
    if (!v.timeline && v.sort == 9 && !v.asc && !v.q.length() && !v.rangeFrom && !v.rangeTo) {
        if (v.fresh && !deviceDBFlushDirtyToSD()) {
            v.out = "{\"error\":\"SD write failed\"}";
            return;
        }
        if (!devLazyView(v)) v.out = "{\"error\":\"Not enough memory or SD read failed\"}";
        return;
    }
    const uint32_t fileGen = s_devFileGen.load();
    const bool deeper = (uint64_t)v.off + v.lim > s_devIndex.sorted() && s_devIndex.sorted() < s_devIndex.count;
    const bool rebuild = v.timeline ? (v.fresh || s_tlGen != fileGen)
                                    : (dbIndexStale(s_devIndex, v) || s_devIndex.gen != fileGen || deeper);
    if (rebuild && !deviceDBFlushDirtyToSD()) {
        v.out = "{\"error\":\"SD write failed\"}";
        return;
    }
    if (v.timeline) {
        deviceDBRunTimeline(v, fileGen);
        return;
    }
    if (rebuild && devCatalogBuild() && devCatalogIndex(s_devIndex, v, fileGen)) {
        dbServeIndex<DeviceDBEntry>(s_devIndex, v, devReadRecs, deviceDBFormatRow);
        return;
    }
    if (deeper) s_devIndex.reset();
    const size_t maxRecs = (SafeSD::exists(DEVICE_DB_BIN) ? SafeSD::size(DEVICE_DB_BIN) / REC : 0) + 256;
    dbIndexedView<DeviceDBEntry>(
        s_devIndex, v, fileGen, maxRecs, v.sort == 0 || v.sort == 2 || v.sort == 3,
        [](const std::function<void(const DeviceDBEntry &, uint32_t)> &fn) { return devScanAll(fn); },
        devReadRecs,
        deviceDBFormatRow,
        [](const DeviceDBEntry &e, uint8_t sort, const char *vend, const char *nm, DbSortKey &k) {
            if (!dbKeyCommon(e, sort, vend, nm, k)) k.num = e.isRandomized;
        },
        [](const DeviceDBEntry &e, const char *ql, const char *vend, const char *nm) {
            return dbMatchCommon(e, ql, vend, nm);
        });
}

bool deviceDBViewStart(std::shared_ptr<DbView> v)
{
    return sdWorkerRun([v]() {
        deviceDBRunView(*v);
        v->done = true;
        if (v->then) v->then();
    });
}
