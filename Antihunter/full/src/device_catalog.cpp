// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "device_catalog.h"

#include <Arduino.h>
#include <algorithm>
#include <atomic>
#include <cstring>
#include <memory>
#include <mutex>
#include <new>

#include "cache_heap.h"
#include "mac_hex.h"
#include "sd_store.h"

extern std::mutex deviceDBMutex;
extern const char *DEVICE_DB_BIN;
extern std::atomic<uint32_t> s_devFileGen;
extern std::atomic<int> s_devStreams;
extern void (*g_devAppendHook)(const uint8_t *data, size_t len, uint32_t firstRec);
extern int (*g_devNewestRecHook)(uint64_t key, uint32_t *rec);

namespace {

struct CatEntry {
    uint32_t rec;
    uint32_t first;
    uint32_t last;
    uint32_t total;
    uint16_t session;
    uint16_t vendor;
    uint8_t mac[6];
    int8_t rssi;
    uint8_t ch;
    uint8_t flags;
    uint8_t name[3];
};
static_assert(sizeof(CatEntry) == 32, "catalog row is 32 bytes");

constexpr size_t REC = sizeof(DeviceDBEntry);
constexpr uint32_t kBlockShift = 9;
constexpr uint32_t kBlockLen = 1u << kBlockShift;
constexpr size_t kNameBlock = 16384;
constexpr uint32_t kNoName = 0xFFFFFF;
constexpr size_t kVendLen = 32;
constexpr uint32_t kVendPerBlock = 256;
constexpr uint32_t kMaxVendors = 65535;
constexpr uint8_t kFlagBle = 1, kFlagRandom = 2;

enum : uint8_t { kNone, kBuilding, kReady };

std::mutex s_mx;
uint8_t s_state = kNone;
uint32_t s_gen = 0;
bool s_failed = false;
uint32_t s_failMs = 0, s_failGen = 0;

CatEntry **s_blocks = nullptr;
uint32_t s_nBlocks = 0, s_blocksCap = 0, s_count = 0;
uint32_t *s_index = nullptr;
uint32_t s_slots = 0;

char **s_nameBlk = nullptr;
uint32_t s_nNameBlk = 0, s_nameBlkCap = 0;
size_t s_nameUsed = kNameBlock;

char **s_vendBlk = nullptr;
uint32_t s_nVendBlk = 0, s_vendBlkCap = 0, s_vendCount = 0;
uint16_t *s_vendIdx = nullptr;
uint32_t s_vendSlots = 0;

uint32_t mix(uint64_t k)
{
    k ^= k >> 33;
    k *= 0xff51afd7ed558ccdULL;
    k ^= k >> 33;
    k *= 0xc4ceb9fe1a85ec53ULL;
    k ^= k >> 33;
    return (uint32_t)k;
}

uint32_t strHash(const char *s)
{
    uint32_t h = 2166136261u;
    while (*s) h = (h ^ (uint8_t)*s++) * 16777619u;
    return h;
}

CatEntry &at(uint32_t i) { return s_blocks[i >> kBlockShift][i & (kBlockLen - 1)]; }

uint64_t keyOf(const uint8_t m[6])
{
    uint64_t k = 0;
    for (int i = 0; i < 6; i++) k = (k << 8) | m[i];
    return k;
}

template <typename T>
bool growPtrs(T **&arr, uint32_t &cap, uint32_t n)
{
    if (n < cap) return true;
    const uint32_t nc = cap ? cap * 2 : 16;
    T **na = static_cast<T **>(cacheHeapAlloc(nc * sizeof(T *)));
    if (!na) return false;
    if (arr) {
        memcpy(na, arr, n * sizeof(T *));
        cacheHeapRelease(arr);
    }
    arr = na;
    cap = nc;
    return true;
}

void releaseAll()
{
    for (uint32_t b = 0; b < s_nBlocks; b++) cacheHeapRelease(s_blocks[b]);
    for (uint32_t b = 0; b < s_nNameBlk; b++) cacheHeapRelease(s_nameBlk[b]);
    for (uint32_t b = 0; b < s_nVendBlk; b++) cacheHeapRelease(s_vendBlk[b]);
    cacheHeapRelease(s_blocks);
    cacheHeapRelease(s_index);
    cacheHeapRelease(s_nameBlk);
    cacheHeapRelease(s_vendBlk);
    cacheHeapRelease(s_vendIdx);
    s_blocks = nullptr;
    s_index = nullptr;
    s_nameBlk = nullptr;
    s_vendBlk = nullptr;
    s_vendIdx = nullptr;
    s_nBlocks = s_blocksCap = s_count = s_slots = 0;
    s_nNameBlk = s_nameBlkCap = 0;
    s_nameUsed = kNameBlock;
    s_nVendBlk = s_vendBlkCap = s_vendCount = s_vendSlots = 0;
    s_state = kNone;
}

size_t bytesUsed()
{
    return (size_t)s_nBlocks * kBlockLen * sizeof(CatEntry) + (size_t)s_blocksCap * sizeof(CatEntry *) +
           (size_t)s_slots * sizeof(uint32_t) + (size_t)s_nNameBlk * kNameBlock + (size_t)s_nameBlkCap * sizeof(char *) +
           (size_t)s_nVendBlk * kVendPerBlock * kVendLen + (size_t)s_vendBlkCap * sizeof(char *) +
           (size_t)s_vendSlots * sizeof(uint16_t);
}

void indexInsert(uint64_t key, uint32_t idx)
{
    uint32_t i = mix(key) % s_slots;
    while (s_index[i]) i = i + 1 == s_slots ? 0 : i + 1;
    s_index[i] = idx + 1;
}

bool indexFull() { return ((size_t)s_count + 1) * 4 > (size_t)s_slots * 3; }

bool growIndex(uint32_t want)
{
    uint32_t ns = want * 3 / 2 + 1024;
    if (ns <= s_slots) ns = s_slots * 3 / 2;
    uint32_t *ni = static_cast<uint32_t *>(cacheHeapAlloc((size_t)ns * sizeof(uint32_t)));
    if (!ni) return false;
    cacheHeapRelease(s_index);
    s_index = ni;
    s_slots = ns;
    memset(s_index, 0, (size_t)ns * sizeof(uint32_t));
    for (uint32_t i = 0; i < s_count; i++) indexInsert(keyOf(at(i).mac), i);
    return true;
}

CatEntry *find(uint64_t key)
{
    if (!s_slots) return nullptr;
    for (uint32_t i = mix(key) % s_slots;; i = i + 1 == s_slots ? 0 : i + 1) {
        const uint32_t v = s_index[i];
        if (!v) return nullptr;
        CatEntry &c = at(v - 1);
        if (keyOf(c.mac) == key) return &c;
    }
}

const char *vendorStr(uint16_t id) { return id ? s_vendBlk[(id - 1) / kVendPerBlock] + ((id - 1) % kVendPerBlock) * kVendLen : ""; }

bool vendIdxInsert(const char *s, uint16_t id)
{
    const uint32_t m = s_vendSlots - 1;
    uint32_t i = strHash(s) & m;
    while (s_vendIdx[i]) i = (i + 1) & m;
    s_vendIdx[i] = id;
    return true;
}

bool growVendIdx()
{
    const uint32_t ns = s_vendSlots ? s_vendSlots * 2 : 4096;
    uint16_t *ni = static_cast<uint16_t *>(cacheHeapAlloc((size_t)ns * sizeof(uint16_t)));
    if (!ni) return false;
    cacheHeapRelease(s_vendIdx);
    s_vendIdx = ni;
    s_vendSlots = ns;
    memset(s_vendIdx, 0, (size_t)ns * sizeof(uint16_t));
    for (uint32_t id = 1; id <= s_vendCount; id++) vendIdxInsert(vendorStr((uint16_t)id), (uint16_t)id);
    return true;
}

bool internVendor(const char *v, size_t len, uint16_t *out)
{
    if (!len) {
        *out = 0;
        return true;
    }
    char s[kVendLen];
    memcpy(s, v, len);
    s[len] = '\0';
    if (s_vendSlots) {
        const uint32_t m = s_vendSlots - 1;
        for (uint32_t i = strHash(s) & m; s_vendIdx[i]; i = (i + 1) & m) {
            if (!strcmp(vendorStr(s_vendIdx[i]), s)) {
                *out = s_vendIdx[i];
                return true;
            }
        }
    }
    if (s_vendCount >= kMaxVendors) return false;
    if ((s_vendCount + 1) * 2 > s_vendSlots && !growVendIdx()) return false;
    if (s_vendCount == s_nVendBlk * kVendPerBlock) {
        if (!growPtrs(s_vendBlk, s_vendBlkCap, s_nVendBlk)) return false;
        char *b = static_cast<char *>(cacheHeapAlloc(kVendPerBlock * kVendLen));
        if (!b) return false;
        s_vendBlk[s_nVendBlk++] = b;
    }
    const uint16_t id = (uint16_t)++s_vendCount;
    memcpy(const_cast<char *>(vendorStr(id)), s, len + 1);
    vendIdxInsert(s, id);
    *out = id;
    return true;
}

uint32_t nameOff(const CatEntry &c) { return (uint32_t)c.name[0] << 16 | (uint32_t)c.name[1] << 8 | c.name[2]; }

const char *nameStr(uint32_t off) { return off == kNoName ? "" : s_nameBlk[off / kNameBlock] + off % kNameBlock; }

bool setName(CatEntry &c, const char *n, size_t len, bool fresh)
{
    uint32_t off = kNoName;
    if (len) {
        const uint32_t cur = fresh ? kNoName : nameOff(c);
        const char *old = nameStr(cur);
        if (cur != kNoName && strlen(old) == len && !memcmp(old, n, len)) return true;
        if (s_nameUsed + len + 1 > kNameBlock) {
            if ((size_t)(s_nNameBlk + 1) * kNameBlock > kNoName) return false;
            if (!growPtrs(s_nameBlk, s_nameBlkCap, s_nNameBlk)) return false;
            char *b = static_cast<char *>(cacheHeapAlloc(kNameBlock));
            if (!b) return false;
            s_nameBlk[s_nNameBlk++] = b;
            s_nameUsed = 0;
        }
        off = (uint32_t)((s_nNameBlk - 1) * kNameBlock + s_nameUsed);
        char *dst = s_nameBlk[s_nNameBlk - 1] + s_nameUsed;
        memcpy(dst, n, len);
        dst[len] = '\0';
        s_nameUsed += len + 1;
    }
    c.name[0] = (uint8_t)(off >> 16);
    c.name[1] = (uint8_t)(off >> 8);
    c.name[2] = (uint8_t)off;
    return true;
}

bool upsert(const uint8_t *raw, uint32_t rec)
{
    DeviceDBEntry e;
    memcpy(&e, raw, REC);
    uint8_t mac[6] = {0};
    parseMacHex(e.mac, strnlen(e.mac, sizeof(e.mac)), mac);
    const uint64_t key = keyOf(mac);
    CatEntry *c = find(key);
    const bool fresh = c == nullptr;
    if (c && c->rec > rec) return true;
    if (!c) {
        if (s_count == s_nBlocks * kBlockLen) {
            if (!growPtrs(s_blocks, s_blocksCap, s_nBlocks)) return false;
            CatEntry *b = static_cast<CatEntry *>(cacheHeapAlloc(kBlockLen * sizeof(CatEntry)));
            if (!b) return false;
            s_blocks[s_nBlocks++] = b;
        }
        if (indexFull() && !growIndex(s_count + 1)) return false;
        c = &at(s_count);
        memset(c, 0, sizeof(*c));
        memcpy(c->mac, mac, 6);
        indexInsert(key, s_count++);
    }
    char vs[sizeof(e.vendor) + 1], ns[sizeof(e.name) + 1];
    dbSanitize(e.vendor, sizeof(e.vendor), vs, sizeof(vs));
    dbSanitize(e.name, sizeof(e.name), ns, sizeof(ns));
    dbLower(ns, ns, sizeof(ns));
    uint16_t vend = 0;
    if (!internVendor(vs, strlen(vs), &vend)) return false;
    if (!setName(*c, ns, strlen(ns), fresh)) return false;
    c->rec = rec;
    c->first = e.firstEpoch;
    c->last = e.lastEpoch;
    c->total = e.totalSeen;
    c->session = e.sessionCount;
    c->vendor = vend;
    c->rssi = e.bestRssi;
    c->ch = e.channel;
    c->flags = (e.isBLE ? kFlagBle : 0) | (e.isRandomized ? kFlagRandom : 0);
    return true;
}

void toEntry(const CatEntry &c, DeviceDBEntry &e)
{
    static const char hx[] = "0123456789ABCDEF";
    for (int i = 0; i < 6; i++) {
        e.mac[i * 3] = hx[c.mac[i] >> 4];
        e.mac[i * 3 + 1] = hx[c.mac[i] & 15];
        e.mac[i * 3 + 2] = i < 5 ? ':' : '\0';
    }
    e.totalSeen = c.total;
    e.firstEpoch = c.first;
    e.lastEpoch = c.last;
    e.sessionCount = c.session;
    e.bestRssi = c.rssi;
    strncpy(e.vendor, vendorStr(c.vendor), sizeof(e.vendor));
    strncpy(e.name, nameStr(nameOff(c)), sizeof(e.name));
    e.isRandomized = c.flags & kFlagRandom;
    e.isBLE = c.flags & kFlagBle;
    e.channel = c.ch;
}

bool readyLocked() { return s_state == kReady && s_gen == s_devFileGen.load(); }

uint16_t *vendorRanks()
{
    const uint32_t n = s_vendCount + 1;
    uint16_t *ord = static_cast<uint16_t *>(cacheHeapAlloc(n * sizeof(uint16_t)));
    uint16_t *rank = static_cast<uint16_t *>(cacheHeapAlloc(n * sizeof(uint16_t)));
    if (!ord || !rank) {
        cacheHeapRelease(ord);
        cacheHeapRelease(rank);
        return nullptr;
    }
    auto lowCmp = [](uint16_t a, uint16_t b) {
        const char *x = vendorStr(a), *y = vendorStr(b);
        for (;; x++, y++) {
            const int cx = tolower((unsigned char)*x), cy = tolower((unsigned char)*y);
            if (cx != cy || !cx) return cx - cy;
        }
    };
    for (uint32_t i = 0; i < n; i++) ord[i] = (uint16_t)i;
    std::sort(ord, ord + n, [&](uint16_t a, uint16_t b) { return lowCmp(a, b) < 0; });
    uint16_t r = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (i && lowCmp(ord[i - 1], ord[i])) r++;
        rank[ord[i]] = r;
    }
    cacheHeapRelease(ord);
    return rank;
}

int64_t numKey(const CatEntry &c, uint8_t sort)
{
    switch (sort) {
    case 1: return (c.flags & kFlagBle) ? 1 : 0;
    case 4: return c.rssi;
    case 5: return c.ch;
    case 6: return c.session;
    case 7: return c.total;
    case 8: return c.first;
    case 9: return c.last;
    default: return (c.flags & kFlagRandom) ? 1 : 0;
    }
}

void onAppend(const uint8_t *data, size_t len, uint32_t firstRec)
{
    std::lock_guard<std::mutex> lock(s_mx);
    if (s_state == kNone) return;
    if (s_gen != s_devFileGen.load()) {
        releaseAll();
        return;
    }
    for (size_t o = 0; o + REC <= len; o += REC) {
        if (!upsert(data + o, firstRec + (uint32_t)(o / REC))) {
            s_failed = true;
            releaseAll();
            return;
        }
    }
}

int newestRec(uint64_t key, uint32_t *rec)
{
    std::lock_guard<std::mutex> lock(s_mx);
    if (!readyLocked()) return -1;
    const CatEntry *c = find(key);
    if (!c) return 0;
    *rec = c->rec;
    return 1;
}

size_t shed(void *)
{
    if (!s_mx.try_lock()) return 0;
    const size_t n = bytesUsed();
    releaseAll();
    s_mx.unlock();
    return n;
}

}  // namespace

void devCatalogInit()
{
    g_devAppendHook = onAppend;
    g_devNewestRecHook = newestRec;
    cacheHeapAddShedder(&s_mx, shed, nullptr);
}

bool devCatalogBuild()
{
    const uint32_t gen = s_devFileGen.load();
    {
        std::lock_guard<std::mutex> lock(s_mx);
        if (readyLocked()) return true;
        if (s_failMs && s_failGen == gen && millis() - s_failMs < 60000) return false;
        releaseAll();
        s_state = kBuilding;
        s_gen = gen;
        s_failed = false;
    }
    const uint32_t devices = getDeviceDBSize();
    size_t end;
    {
        std::lock_guard<std::mutex> lock(deviceDBMutex);
        end = SafeSD::exists(DEVICE_DB_BIN) ? SafeSD::size(DEVICE_DB_BIN) : 0;
    }
    {
        std::lock_guard<std::mutex> lock(s_mx);
        if (s_state == kBuilding && !growIndex(devices)) {
            s_failed = true;
            releaseAll();
        }
    }
    constexpr uint32_t kBlkRecs = 1024;
    uint8_t *blk = static_cast<uint8_t *>(cacheHeapAlloc(kBlkRecs * REC));
    bool ok = blk != nullptr;
    s_devStreams++;
    for (uint32_t pos = (uint32_t)(end / REC); ok && pos > 0;) {
        const uint32_t n = pos < kBlkRecs ? pos : kBlkRecs;
        pos -= n;
        size_t got = 0;
        {
            std::lock_guard<std::mutex> lock(deviceDBMutex);
            File f = SafeSD::open(DEVICE_DB_BIN, FILE_READ);
            if (f && f.seek((size_t)pos * REC)) got = SafeSD::read(f, blk, (size_t)n * REC);
            if (f) f.close();
        }
        if (got != (size_t)n * REC) {
            ok = false;
            break;
        }
        std::lock_guard<std::mutex> lock(s_mx);
        if (s_state != kBuilding) break;
        for (uint32_t j = n; j-- > 0;) {
            if (!upsert(blk + (size_t)j * REC, pos + j)) {
                s_failed = true;
                releaseAll();
                break;
            }
        }
    }
    s_devStreams--;
    cacheHeapRelease(blk);
    std::lock_guard<std::mutex> lock(s_mx);
    if (ok && s_state == kBuilding && !s_failed && s_gen == s_devFileGen.load()) {
        s_state = kReady;
        s_failMs = 0;
        Serial.printf("[DEVDB] Device list catalog: %u devices, %u bytes\n", (unsigned)s_count, (unsigned)bytesUsed());
        return true;
    }
    releaseAll();
    s_failMs = millis() | 1;
    s_failGen = gen;
    Serial.printf("[DEVDB] Device list catalog not built (cache free %u bytes)\n", (unsigned)cacheHeapFreeBytes());
    return false;
}

bool devCatalogForEach(const std::function<void(const DeviceDBEntry &, uint32_t)> &fn)
{
    constexpr uint32_t kChunk = 64;
    DeviceDBEntry *buf = static_cast<DeviceDBEntry *>(cacheHeapAlloc(kChunk * REC));
    if (!buf) return false;
    uint32_t recs[kChunk];
    bool ok = true;
    for (uint32_t i = 0;;) {
        uint32_t n = 0;
        {
            std::lock_guard<std::mutex> lock(s_mx);
            if (!readyLocked()) {
                ok = false;
                break;
            }
            for (; n < kChunk && i < s_count; n++, i++) {
                memset(&buf[n], 0, REC);
                toEntry(at(i), buf[n]);
                recs[n] = at(i).rec;
            }
        }
        if (!n) break;
        for (uint32_t k = 0; k < n; k++) fn(buf[k], recs[k]);
    }
    cacheHeapRelease(buf);
    return ok;
}

bool devCatalogTimes(const std::function<void(uint32_t rec, uint32_t first, uint32_t last)> &fn)
{
    constexpr uint32_t kChunk = 256;
    uint32_t rec[kChunk], first[kChunk], last[kChunk];
    for (uint32_t i = 0;;) {
        uint32_t n = 0;
        {
            std::lock_guard<std::mutex> lock(s_mx);
            if (!readyLocked()) return false;
            for (; n < kChunk && i < s_count; n++, i++) {
                const CatEntry &c = at(i);
                rec[n] = c.rec;
                first[n] = c.first;
                last[n] = c.last;
            }
        }
        if (!n) return true;
        for (uint32_t k = 0; k < n; k++) fn(rec[k], first[k], last[k]);
    }
}

bool devCatalogIndex(DbIndex &ix, const DbView &v, uint32_t gen)
{
    ix.reset();
    char ql[65];
    dbLower(v.q.c_str(), ql, sizeof(ql));
    std::unique_ptr<DbTopK> top(new (std::nothrow) DbTopK());
    if (!top) return false;
    std::lock_guard<std::mutex> lock(s_mx);
    if (!readyLocked() || s_gen != gen) return false;
    const uint32_t total = s_count;
    const uint64_t want = ((uint64_t)v.off + v.lim) * 2;
    const uint32_t cap = want < 1000 ? 1000 : (want > total ? total : (uint32_t)want);
    const uint32_t k = cap < total ? cap : total;
    uint32_t *sel = k ? static_cast<uint32_t *>(cacheHeapAlloc((size_t)k * sizeof(uint32_t))) : nullptr;
    if (k && !sel) return false;
    uint16_t *rank = v.sort == 2 ? vendorRanks() : nullptr;
    if (v.sort == 2 && !rank) {
        cacheHeapRelease(sel);
        return false;
    }
    const uint8_t sort = v.sort;
    const bool asc = v.asc;
    auto before = [&](uint32_t ia, uint32_t ib) {
        const CatEntry &a = at(ia), &b = at(ib);
        int c;
        if (sort == 0) c = memcmp(a.mac, b.mac, 6);
        else if (sort == 2) c = (int)rank[a.vendor] - (int)rank[b.vendor];
        else if (sort == 3) c = strncmp(nameStr(nameOff(a)), nameStr(nameOff(b)), 32);
        else {
            const int64_t x = numKey(a, sort), y = numKey(b, sort);
            c = x < y ? -1 : (x > y ? 1 : 0);
        }
        if (c) return asc ? c < 0 : c > 0;
        return a.rec > b.rec;
    };
    uint32_t n = 0, hs = 0, firstLo = UINT32_MAX, lastHi = 0;
    DeviceDBEntry e;
    for (uint32_t i = 0; i < total; i++) {
        const CatEntry &c = at(i);
        if (!dbRangeOk(v, c.first, c.last)) continue;
        const char *vend = vendorStr(c.vendor);
        if (ql[0]) {
            memset(&e, 0, REC);
            toEntry(c, e);
            if (!dbMatchCommon(e, ql, vend, nameStr(nameOff(c)))) continue;
        }
        const uint32_t lo = dbEpochOk(c.first) ? c.first : (dbEpochOk(c.last) ? c.last : 0);
        const uint32_t hi = dbEpochOk(c.last) ? c.last : lo;
        if (lo && lo < firstLo) firstLo = lo;
        if (hi > lastHi) lastHi = hi;
        top->add(vend);
        n++;
        if (hs < k) {
            sel[hs++] = i;
            std::push_heap(sel, sel + hs, before);
        } else if (before(i, sel[0])) {
            std::pop_heap(sel, sel + hs, before);
            sel[hs - 1] = i;
            std::push_heap(sel, sel + hs, before);
        }
    }
    std::sort_heap(sel, sel + hs, before);
    for (uint32_t j = 0; j < hs; j++) sel[j] = at(sel[j]).rec;
    cacheHeapRelease(rank);
    if (hs) {
        ix.recs = static_cast<uint32_t *>(cacheHeapShrink(sel, (size_t)hs * sizeof(uint32_t)));
    } else {
        cacheHeapRelease(sel);
        ix.recs = nullptr;
    }
    ix.count = n;
    ix.have = hs;
    ix.first = firstLo == UINT32_MAX ? 0 : firstLo;
    ix.last = lastHi;
    ix.top = top->json();
    ix.key = dbViewKey(v);
    ix.gen = gen;
    return true;
}

bool devCatalogKeepMask(DbKeepMask &m)
{
    std::lock_guard<std::mutex> dbLock(deviceDBMutex);
    std::lock_guard<std::recursive_mutex> sdLock(SafeSD::fileLock());
    std::lock_guard<std::mutex> lock(s_mx);
    if (!readyLocked()) return false;
    size_t end = SafeSD::exists(DEVICE_DB_BIN) ? SafeSD::size(DEVICE_DB_BIN) : 0;
    end -= end % REC;
    const uint32_t total = (uint32_t)(end / REC);
    const size_t maskBytes = (total + 7) / 8 + 1;
    std::shared_ptr<uint8_t> bits(static_cast<uint8_t *>(cacheHeapAlloc(maskBytes)), [](uint8_t *p) { cacheHeapRelease(p); });
    if (!bits) return false;
    memset(bits.get(), 0, maskBytes);
    for (uint32_t i = 0; i < s_count; i++) {
        const uint32_t r = at(i).rec;
        if (r < total) bits.get()[r >> 3] |= (uint8_t)(1u << (r & 7));
    }
    m.bits = bits;
    m.end = end;
    m.gen = s_gen;
    return true;
}
