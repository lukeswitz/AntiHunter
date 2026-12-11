// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include <ArduinoJson.h>
#include <SD.h>
#include <NimBLEDevice.h>
#include <NimBLEScan.h>
#include <algorithm>
#include <atomic>
#include <functional>
#include <mutex>
#include "web_api.h"
#include "randomization.h"
#include "scanner.h"
#include "hardware.h"
#include "detect.h"
#include "main.h"
#include "scanner_internal.h"
#include "psram_table.h"
#include "db_view.h"

extern bool parseMac6(const String &in, uint8_t out[6]);

extern std::mutex probeDBMutex;
extern std::atomic<uint32_t> s_probeFileGen;
extern uint32_t s_probeRecords;
extern uint32_t s_probeCleanRecords;
extern uint32_t s_probeNewKeys;
extern const char *PROBE_DB_BIN;
static const size_t PREC = sizeof(ProbeDBEntry);
extern bool probeDBFlushDirty();
extern uint64_t probeDBRecKey(uint8_t *rec);

static bool probeHasDuplicates()
{
    return s_probeRecords > s_probeCleanRecords + s_probeNewKeys;
}

static DbKeepMask s_probeKeep;

std::atomic<int> s_probeStreams{0};

template <typename F>
static bool probeScanNewest(bool rows, F fn)
{
    return dbScanNewest<ProbeDBEntry>(s_probeKeep, PROBE_DB_BIN, probeDBMutex, s_probeStreams, s_probeFileGen,
                                      probeHasDuplicates, probeDBRecKey, rows, fn);
}

static bool probeKeepFresh()
{
    return probeScanNewest(false, [](const ProbeDBEntry &, uint32_t) {});
}

ProbeDBStream::~ProbeDBStream()
{
    if (holds) s_probeStreams--;
    heap_caps_free(blk);
}

static std::atomic<uint32_t> s_probePrepReq{0};
static std::atomic<uint32_t> s_probePrepDone{0};
static std::atomic<bool> s_probePrepOk{true};

void probeDBServicePrep()
{
    const uint32_t want = s_probePrepReq.load();
    if (want == s_probePrepDone.load()) return;
    bool ok;
    {
        std::lock_guard<std::mutex> lock(probeDBMutex);
        ok = probeDBFlushDirty();
    }
    s_probePrepOk = ok && probeKeepFresh();
    s_probePrepDone = want;
}

static size_t probeDBFormatRow(const ProbeDBEntry &e, bool first, char *out, size_t cap)
{
    const String v = sanitizeAscii(e.vendor, sizeof(e.vendor));
    const String n = sanitizeAscii(e.name, sizeof(e.name));
    int len = snprintf(out, cap,
        "%s{\"mac\":\"%s\",\"seen\":%u,\"sessions\":%u,\"first\":%u,\"last\":%u,\"rssi\":%d,"
        "\"vendor\":\"%s\",\"name\":\"%s\",\"rand\":%s,\"ble\":%s,\"ch\":%u,\"ssids\":[",
        first ? "" : ",", e.mac, (unsigned)e.totalSeen, (unsigned)e.sessionCount, (unsigned)e.firstEpoch,
        (unsigned)e.lastEpoch, (int)e.bestRssi, v.c_str(), n.c_str(), e.isRandomized ? "true" : "false",
        e.isBLE ? "true" : "false", (unsigned)e.channel);
    bool sfirst = true;
    for (uint8_t i = 0; i < e.ssidCount && i < 8 && len > 0 && (size_t)len < cap; i++) {
        const String s = sanitizeAscii(e.ssids[i], 33);
        if (s.length() == 0) continue;
        len += snprintf(out + len, cap - len, "%s\"%s\"", sfirst ? "" : ",", s.c_str());
        sfirst = false;
    }
    if (len > 0 && (size_t)len < cap) len += snprintf(out + len, cap - len, "]}");
    return (len > 0 && (size_t)len < cap) ? (size_t)len : 0;
}

void probeDBStreamPrepare(ProbeDBStream &st)
{
    st.waitGen = s_probePrepReq.fetch_add(1) + 1;
    probeDBServicePrep();
}

size_t probeDBStreamFill(ProbeDBStream &st, uint8_t *buf, size_t maxLen)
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
                st.waitGen = s_probePrepReq.fetch_add(1) + 1;
                if (!dbWorkerKick()) probeDBServicePrep();
            }
            if ((int32_t)(s_probePrepDone.load() - st.waitGen) < 0) return DB_STREAM_WAIT;
            if (!s_probePrepOk.load()) break;
            std::lock_guard<std::mutex> lock(probeDBMutex);
            st.end = s_probeKeep.end;
            st.keep = s_probeKeep.bits;
            st.holds = true;
            s_probeStreams++;
            st.pend[0] = '[';
            st.pendLen = 1;
            st.cursor = 0;
            st.phase = 1;
            continue;
        }
        if (st.phase == 1) {
            if (st.cursor + PREC > st.end) {
                st.phase = 2;
            } else {
                if (st.cursor < st.blkStart || st.cursor + PREC > st.blkStart + st.blkLen) {
                    const size_t kBlkRecs = 64;
                    if (!st.blk) st.blk = static_cast<uint8_t *>(heap_caps_malloc(kBlkRecs * PREC, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
                    size_t want = st.end - st.cursor;
                    if (want > kBlkRecs * PREC) want = kBlkRecs * PREC;
                    want -= want % PREC;
                    size_t got = 0;
                    if (st.blk) {
                        std::lock_guard<std::mutex> lock(probeDBMutex);
                        File f = SafeSD::open(PROBE_DB_BIN, FILE_READ);
                        if (f && f.seek(st.cursor)) got = SafeSD::read(f, st.blk, want);
                        if (f) f.close();
                    }
                    if (got < PREC) {
                        Serial.println("[PROBEDB] Read failed while sending the probe list");
                        st.phase = 3;
                        break;
                    }
                    st.blkStart = st.cursor;
                    st.blkLen = got - got % PREC;
                }
                if (!dbKeep(st.keep, (uint32_t)(st.cursor / PREC))) {
                    st.cursor += PREC;
                    continue;
                }
                ProbeDBEntry e;
                memcpy(&e, st.blk + (st.cursor - st.blkStart), PREC);
                e.mac[17] = '\0';
                st.pendLen = (uint16_t)probeDBFormatRow(e, st.first, st.pend, sizeof(st.pend));
                st.first = false;
                st.cursor += PREC;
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

static void probeSsidJoin(const ProbeDBEntry &e, char *out, size_t cap)
{
    size_t n = 0;
    out[0] = '\0';
    for (uint8_t i = 0; i < e.ssidCount && i < 8; i++) {
        const String s = sanitizeAscii(e.ssids[i], 33);
        if (!s.length()) continue;
        n += snprintf(out + n, n < cap ? cap - n : 0, "%s%s", n ? "," : "", s.c_str());
        if (n >= cap) break;
    }
}

static DbIndex s_probeIndex;

static void probeDBRunView(DbView &v)
{
    const uint32_t gen = s_probeFileGen.load();
    if (dbIndexStale(s_probeIndex, v) || s_probeIndex.gen != gen) {
        bool ok;
        {
            std::lock_guard<std::mutex> lock(probeDBMutex);
            ok = probeDBFlushDirty();
        }
        if (!ok) {
            v.out = "{\"error\":\"SD write failed\"}";
            return;
        }
    }
    const size_t maxRecs = (SafeSD::exists(PROBE_DB_BIN) ? SafeSD::size(PROBE_DB_BIN) / PREC : 0) + 256;
    dbIndexedView<ProbeDBEntry>(
        s_probeIndex, v, gen, maxRecs, v.sort == 0 || v.sort == 2 || v.sort == 3 || v.sort == 10,
        [](const std::function<void(const ProbeDBEntry &, uint32_t)> &fn) {
            return probeScanNewest(true, fn);
        },
        [](const uint32_t *recs, size_t n, ProbeDBEntry *out) {
            return dbReadRecs<ProbeDBEntry>(PROBE_DB_BIN, probeDBMutex, recs, n, out);
        },
        probeDBFormatRow,
        [](const ProbeDBEntry &e, uint8_t sort, const char *vend, const char *nm, DbSortKey &k) {
            if (dbKeyCommon(e, sort, vend, nm, k)) return;
            if (sort == 10) {
                char all[300];
                probeSsidJoin(e, all, sizeof(all));
                dbLower(all, k.str, sizeof(k.str));
            } else {
                k.num = e.isRandomized;
            }
        },
        [](const ProbeDBEntry &e, const char *ql, const char *vend, const char *nm) {
            if (dbMatchCommon(e, ql, vend, nm)) return true;
            char ss[34];
            for (uint8_t i = 0; i < e.ssidCount && i < 8; i++) {
                dbSanitize(e.ssids[i], 33, ss, sizeof(ss));
                if (dbHas(ss, ql)) return true;
            }
            return false;
        });
}

bool probeDBViewStart(std::shared_ptr<DbView> v)
{
    return sdWorkerRun([v]() {
        probeDBRunView(*v);
        v->done = true;
        if (v->then) v->then();
    });
}

static void probeEventLineRender(const char *text, size_t len, PsramJsonString &out)
{
    String line;
    line.concat(text, len);
    line.trim();
    if (line.length() < 10) return;

    DynamicJsonDocument doc(768);
    if (deserializeJson(doc, line) != DeserializationError::Ok) return;

    const char *mac = doc["mac"] | "";
    uint8_t macBytes[6];
    const char *v = (strlen(mac) >= 17 && parseMac6(String(mac), macBytes))
                    ? lookupOuiVendor(macBytes) : nullptr;

    if (!doc.containsKey("ble")) doc["ble"] = (doc["ch"].as<int>() == 0);

    if (doc["ble"].as<bool>() && doc.containsKey("v") && !doc.containsKey("n")) {
        doc["n"] = doc["v"];
        doc.remove("v");
    }
    if (v) doc["v"] = v;

    String rendered;
    serializeJson(doc, rendered);
    out.append(rendered.c_str(), rendered.length());
    out.push_back('\n');
}

size_t probeEventsStreamFill(ProbeLogStream &st, uint8_t *buf, size_t maxLen)
{
    if (!st.started) {
        st.started = true;
        st.end = SafeSD::size("/probes.jsonl");
    }
    size_t written = 0;
    while (written < maxLen) {
        if (st.pendOff < st.pend.size()) {
            size_t n = st.pend.size() - st.pendOff;
            if (n > maxLen - written) n = maxLen - written;
            memcpy(buf + written, st.pend.data() + st.pendOff, n);
            st.pendOff += n;
            written += n;
            continue;
        }
        st.pend.clear();
        st.pendOff = 0;
        if (st.eof) break;
        uint8_t chunk[1024];
        const size_t want = st.end > st.offset ? std::min(sizeof(chunk), st.end - st.offset) : 0;
        const size_t n = want ? SafeSD::readAt("/probes.jsonl", st.offset, chunk, want) : 0;
        st.offset += n;
        if (n == 0) {
            st.eof = true;
            if (!st.carry.empty()) probeEventLineRender(st.carry.data(), st.carry.size(), st.pend);
            st.carry.clear();
            continue;
        }
        st.carry.append(reinterpret_cast<const char *>(chunk), n);
        size_t pos = 0;
        for (size_t nl; (nl = st.carry.find('\n', pos)) != PsramJsonString::npos; pos = nl + 1)
            probeEventLineRender(st.carry.data() + pos, nl - pos, st.pend);
        st.carry.erase(0, pos);
    }
    return written;
}
