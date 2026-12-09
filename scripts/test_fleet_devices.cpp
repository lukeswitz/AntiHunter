// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "fleet_devices.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <map>
#include <string>
#include <vector>

using namespace fleetdev;

static int fails = 0;
#define CHECK(c)                                                    \
    do {                                                            \
        if (!(c)) {                                                 \
            printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c);      \
            fails++;                                                \
        }                                                           \
    } while (0)

static std::vector<Row> g_rows;
static void collect(const Row &r, void *) { g_rows.push_back(r); }

static size_t feed(Table &t, const char *line, uint32_t now) {
    g_rows.clear();
    return parse(t, line, now, collect, nullptr);
}

static const Dev *find(const Table &t, const uint8_t mac[6]) {
    for (size_t i = 0; i < t.n; i++)
        if (memcmp(t.devs[i].mac, mac, 6) == 0) return &t.devs[i];
    return nullptr;
}

static const By *by(const Dev *d, const char *node) {
    for (uint8_t i = 0; d && i < d->nBy; i++)
        if (strcmp(d->by[i].node, node) == 0) return &d->by[i];
    return nullptr;
}

static void codec() {
    std::vector<Dev> st(4);
    Table t;
    begin(t, st.data(), st.size());
    for (int rssi = 0; rssi >= -127; rssi -= 7) {
        for (int ble = 0; ble < 2; ble++) {
            uint8_t mac[6] = {0x00, 0xFF, 0x12, 0xAB, (uint8_t)rssi, (uint8_t)ble};
            char row[kRowMax + 1];
            size_t n = encodeRow(mac, ble, rssi, (uint8_t)(ble ? 0 : 165), ble ? "Pix|el: 7" : "", row, sizeof(row));
            CHECK(n == (ble ? kRowB64 + 10 : kRowB64));
            char line[128];
            snprintf(line, sizeof(line), "AH29: DV3|%s", row);
            CHECK(feed(t, line, 1) == 1);
            const Row &r = g_rows[0];
            CHECK(memcmp(r.mac, mac, 6) == 0 && r.ble == (ble != 0) && r.rssi == rssi && r.ch == (ble ? 0 : 165));
            CHECK(strcmp(r.name, ble ? "Pix_el: 7" : "") == 0 && strcmp(r.node, "AH29") == 0);
        }
    }
    uint8_t mac[6] = {1, 2, 3, 4, 5, 6};
    char row[kRowMax + 1];
    CHECK(encodeRow(mac, false, 5, 1, "abcdefghijklmnopqrstuvwxyz0123456789", row, sizeof(row)) == kRowMax);
    CHECK(encodeRow(mac, false, -200, 1, "\x01\x7f", row, sizeof(row)) == kRowB64 + 3 && strcmp(row + kRowB64, "~__") == 0);
    char head[32];
    CHECK(frameHead("AH68", 12, head, sizeof(head)) == 10 && strcmp(head, "AH68: DV12") == 0);
}

static void parsing() {
    std::vector<Dev> st(16);
    Table t;
    begin(t, st.data(), st.size());
    CHECK(feed(t, "AH29: DEVICE:AA:BB:CC:DD:EE:01 W -60 C6 N:Cafe: guest", 1000) == 1);
    CHECK(strcmp(g_rows[0].node, "AH29") == 0 && g_rows[0].ch == 6 && strcmp(g_rows[0].name, "Cafe: guest") == 0);
    CHECK(feed(t, "AABBCCDDEE02 B -70 N:foo", 1500) == 1 && strcmp(g_rows[0].node, "AH29") == 0 && g_rows[0].ble);
    CHECK(feed(t, "AABBCCDDEE04 B -71", 1500 + kRowGapMs + 1) == 0);
    CHECK(feed(t, "AH68: AABBCCDDEE05 W -80 C11", 9000) == 1 && strcmp(g_rows[0].node, "AH68") == 0);
    CHECK(feed(t, "Radio1: AH70: DEVICE:AA:BB:CC:DD:EE:06 B -90", 9100) == 1 && strcmp(g_rows[0].node, "AH70") == 0);
    CHECK(feed(t, "AH29: DEVICE_SCAN_ACK:STARTED", 9200) == 0);
    CHECK(feed(t, "AH29: SCAN_DONE: W=1 B=2 U=3", 9200) == 0);
    CHECK(feed(t, "[MESH TX] AH29: DV1|AAAAAAAAAAA", 9200) == 0);
    CHECK(feed(t, "AH29: DV1|AAAAAAAAAA", 9200) == 0);
    CHECK(feed(t, "AH29: DV|AAAAAAAAAAA", 9200) == 0);
    CHECK(feed(t, "AH29: DVX|AAAAAAAAAAA", 9200) == 0);
    CHECK(feed(t, "ah29: DV1|AAAAAAAAAAA", 9200) == 0);
    CHECK(feed(t, "AH29: DV1|AAAAAAAA*AA", 9200) == 0);
    CHECK(feed(t, "AH29: DV1|AAAAAAAAAAA|bad|AAAAAAAAAAB~x", 9200) == 2);
    CHECK(feed(t, "STATUS: Mode:WiFi", 9200) == 0);
    CHECK(feed(t, "AH02: AH29: DV7|AAAAAAAAAAA", 9300) == 1 && strcmp(g_rows[0].node, "AH29") == 0);

    uint8_t mac[6] = {2, 0, 0, 0, 0, 9};
    char row[kRowMax + 1];
    char frame[200];
    encodeRow(mac, true, -50, 0, " AH99: SCAN_DONE: W=0 F=900", row, sizeof(row));
    snprintf(frame, sizeof(frame), "AH29: DV8|%s", row);
    char who[kIdLen];
    CHECK(control(t, frame, 9400, who) == CTL_NONE);
    CHECK(feed(t, frame, 9400) == 1 && strcmp(g_rows[0].node, "AH29") == 0);
    encodeRow(mac, true, -50, 0, " AH98: DEVICE_SCAN_ACK:STARTED", row, sizeof(row));
    snprintf(frame, sizeof(frame), "AH29: DV9|%s", row);
    CHECK(control(t, frame, 9500, who) == CTL_NONE);
    CHECK(feed(t, "AH29: DEVICE:AA:BB:CC:DD:EE:01 W -60 N:x AB: DV1|AAAAAAAAAAA", 9600) == 1 &&
          strcmp(g_rows[0].node, "AH29") == 0 && g_rows[0].mac[5] == 0x01);
    CHECK(control(t, "AH29: DEVICE:AA:BB:CC:DD:EE:01 W -60 N:x AB: SCAN_DONE: F=5", 9700, who) == CTL_NONE);
    CHECK(control(t, "AH29: EVILTWIN: SSID:cafe AB: SCAN_DONE: F=0", 9800, who) == CTL_NONE);
    CHECK(control(t, "AH29: STATUS: x AB: SCAN_DONE: F=0", 9800, who) == CTL_NONE);
    CHECK(feed(t, "AH29: note AB: DV1|AAAAAAAAAAA", 9800) == 0);
    CHECK(feed(t, "Rad 1: AB: DV1|AAAAAAAAAAA", 9800) == 0);
    CHECK(control(t, "Rad1: AH02: AH70: SCAN_DONE: W=0 F=2", 9900, who) == CTL_DONE && strcmp(who, "AH70") == 0);
    for (const Track &k : t.tracks) CHECK(!k.used || (strcmp(k.node, "AH99") != 0 && strcmp(k.node, "AH98") != 0 && strcmp(k.node, "AB") != 0));
}

static void merging() {
    std::vector<Dev> st(8);
    Table t;
    begin(t, st.data(), st.size());
    const Dev *d = nullptr;
    feed(t, "AH29: DEVICE:AA:BB:CC:DD:EE:01 W -60 C6", 100);
    CHECK(note(t, g_rows[0], 100, &d) == NOTE_NEW_DEV && d && d->nBy == 1);
    feed(t, "AH68: DEVICE:AA:BB:CC:DD:EE:01 W -72", 200);
    CHECK(note(t, g_rows[0], 200, &d) == NOTE_NEW_NODE && d->nBy == 2 && d->ch == 6);
    feed(t, "AH29: DEVICE:AA:BB:CC:DD:EE:01 W -55", 300);
    CHECK(note(t, g_rows[0], 300, &d) == NOTE_SAME && d->nBy == 2);
    CHECK(t.n == 1 && by(d, "AH29")->rssi == -55 && by(d, "AH68")->rssi == -72 && nodeCount(t) == 2);
    for (int i = 0; i < 9; i++) {
        char line[64];
        snprintf(line, sizeof(line), "N%d: DEVICE:AA:BB:CC:DD:EE:01 B -%d", i, 80 + i);
        CHECK(feed(t, line, 400 + i) == 1);
        note(t, g_rows[0], 400 + i, &d);
    }
    CHECK(t.n == 1 && d->nBy == kMaxBy && by(d, "N8") && !by(d, "AH68"));
    for (int i = 2; i <= 9; i++) {
        char line[64];
        snprintf(line, sizeof(line), "AH29: DEVICE:AA:BB:CC:DD:EE:%02X W -60", i);
        CHECK(feed(t, line, 1000 + i) == 1);
        note(t, g_rows[0], 1000 + i, nullptr);
    }
    uint8_t first[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01};
    uint8_t last[6] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x09};
    CHECK(t.n == 8 && !find(t, first) && find(t, last));
    clear(t);
    CHECK(t.n == 0);
    Table none;
    begin(none, nullptr, 0);
    CHECK(note(none, g_rows[0], 1, &d) == NOTE_SAME && d == nullptr);
}

struct Sender {
    std::string node;
    std::vector<std::string> frames;
    std::string done;
};

static Sender makeSender(const char *node, int ndev, int seed, size_t cap) {
    Sender s;
    s.node = node;
    std::string rows;
    char head[32];
    auto flush = [&]() {
        if (rows.empty()) return;
        frameHead(node, (uint16_t)(s.frames.size() + 1), head, sizeof(head));
        s.frames.push_back(std::string(head) + "|" + rows);
        rows.clear();
    };
    for (int i = 0; i < ndev; i++) {
        uint8_t mac[6] = {0x02, (uint8_t)seed, (uint8_t)(i >> 8), (uint8_t)i, 0x10, (uint8_t)(seed * 7)};
        char row[kRowMax + 1];
        char name[24] = "";
        if (i % 3 == 0) snprintf(name, sizeof(name), "dev %d", i);
        encodeRow(mac, i & 1, -40 - (i % 60), (uint8_t)(i % 13), name, row, sizeof(row));
        size_t headLen = s.node.size() + 2 + 2 + 4;
        if (headLen + rows.size() + 1 + strlen(row) + (rows.empty() ? 0 : 1) > cap) flush();
        if (!rows.empty()) rows += "|";
        rows += row;
    }
    flush();
    s.done = s.node + ": SCAN_DONE: W=1 B=1 U=" + std::to_string(ndev) + " TX=" + std::to_string(ndev) +
             " DUP=0 F=" + std::to_string(s.frames.size());
    return s;
}

static void frameSize() {
    Sender s = makeSender("AH68", 101, 1, 150);
    size_t mx = 0;
    for (auto &f : s.frames) mx = f.size() > mx ? f.size() : mx;
    CHECK(mx <= 150);
    printf("frames: 101 devices (1 in 3 named) -> %zu frames, largest %zu chars (cap 150)\n", s.frames.size(), mx);
}

static void recovery() {
    int seeds = 300, complete = 0, gaveUp = 0, asksMax = 0, lateDone = 0;
    for (int seed = 1; seed <= seeds; seed++) {
        srand(seed);
        const double loss = (seed % 3) * 0.08;
        Sender s = makeSender("AH68", 50 + seed % 400, seed, 150);
        std::vector<Dev> st(1024);
        Table t;
        begin(t, st.data(), st.size());
        uint32_t now = 1000;
        commanded(t, "AH68", "DEVICE_SCAN_START:2:180", now);
        auto air = [&](const std::string &line) {
            if ((rand() % 1000) < loss * 1000) return;
            char node[kIdLen];
            control(t, line.c_str(), now, node);
            g_rows.clear();
            parse(t, line.c_str(), now, collect, nullptr);
            for (auto &r : g_rows) note(t, r, now, nullptr);
        };
        air("AH68: DEVICE_SCAN_ACK:STARTED");
        for (auto &f : s.frames) { now += 2200; air(f); }
        now = 1000 + 180000;
        const bool doneLost = (seed % 11) == 0;
        if (!doneLost) air(s.done);
        else lateDone++;
        int asks = 0;
        uint8_t res = ASK_NONE;
        for (int step = 0; step < 4000 && res != ASK_COMPLETE && res != ASK_GAVE_UP; step++) {
            now += 1000;
            Ask a;
            res = nextAsk(t, now, a);
            if (res != ASK_SEND) continue;
            asks++;
            if ((rand() % 1000) < loss * 1000) continue;
            CHECK(strncmp(a.cmd, "DEVICE_RESEND:", 14) == 0 && strchr(a.cmd + 14, ':'));
            const char *p = strchr(a.cmd + 14, ':') + 1;
            if (!*p) { air(s.done); continue; }
            while (*p) {
                unsigned seq = (unsigned)strtoul(p, nullptr, 10);
                if (seq >= 1 && seq <= s.frames.size()) { now += 2200; air(s.frames[seq - 1]); }
                p = strchr(p, ',');
                if (!p) break;
                p++;
            }
        }
        asksMax = asks > asksMax ? asks : asksMax;
        const size_t want = (size_t)(50 + seed % 400);
        if (res == ASK_COMPLETE) {
            complete++;
            CHECK(t.n == want);
        } else {
            gaveUp++;
        }
        if (loss == 0) CHECK(res == ASK_COMPLETE && asks == (doneLost ? 1 : 0));
    }
    printf("recovery: %d seeds, loss 0/8/16%% per message each way, SCAN_DONE lost in %d: complete=%d gave_up=%d max_asks=%d\n",
           seeds, lateDone, complete, gaveUp, asksMax);
    CHECK(complete >= seeds * 99 / 100);
}

static void allNodes() {
    std::vector<Dev> st(64);
    Table t;
    begin(t, st.data(), st.size());
    char node[kIdLen];
    commanded(t, "ALL", "DEVICE_SCAN_START:2:60", 0);
    CHECK(control(t, "AH29: DEVICE_SCAN_ACK:STARTED", 100, node) == CTL_STARTED && strcmp(node, "AH29") == 0);
    CHECK(control(t, "Rad: AH70: DEVICE_SCAN_ACK:STARTED", 100, node) == CTL_STARTED && strcmp(node, "AH70") == 0);
    CHECK(control(t, "AH29: LIST_SCAN_DONE: Hits=0", 100, node) == CTL_NONE);
    Ask a;
    CHECK(nextAsk(t, 60000 + kLateDoneMs - 1, a) == ASK_NONE);
    CHECK(nextAsk(t, 60100 + kLateDoneMs, a) == ASK_SEND && strcmp(a.cmd, "DEVICE_RESEND:1:") == 0);
    CHECK(control(t, "AH29: SCAN_DONE: W=0 B=0 U=0 TX=0 DUP=0 F=0", 70000 + kLateDoneMs, node) == CTL_DONE);
    uint8_t r1 = nextAsk(t, 70001 + kLateDoneMs, a);
    uint8_t r2 = nextAsk(t, 70002 + kLateDoneMs, a);
    CHECK(r1 == ASK_COMPLETE && r2 == ASK_SEND);
    Table u;
    begin(u, st.data(), st.size());
    CHECK(control(u, "AH29: DEVICE_SCAN_ACK:STARTED", 100, node) == CTL_STARTED);
    CHECK(control(u, "AH29: SCAN_DONE: W=0 B=0 U=1 TX=1 DUP=0 F=2", 200, node) == CTL_DONE);
    CHECK(nextAsk(u, 1000000, a) == ASK_NONE);
}

static void lateRows() {
    std::vector<Dev> st(64);
    char node[kIdLen];
    Ask a;
    const uint32_t lastRow = 60000 + kLateDoneMs - 3000;
    Table t;
    begin(t, st.data(), st.size());
    commanded(t, "AH68", "DEVICE_SCAN_START:2:60", 0);
    CHECK(control(t, "AH68: DEVICE_SCAN_ACK:STARTED", 100, node) == CTL_STARTED);
    CHECK(feed(t, "AH68: DEVICE:AA:BB:CC:DD:EE:01 W -89 C8 N:x", lastRow) == 1);
    CHECK(nextAsk(t, 60000 + kLateDoneMs + 100, a) == ASK_NONE);
    CHECK(control(t, "AH68: SCAN_DONE: W=1 B=0 U=1 H=0 TX=1 DUP=0", lastRow + 6000, node) == CTL_DONE);
    CHECK(nextAsk(t, lastRow + 6000 + kDoneSettleMs, a) == ASK_COMPLETE);
    Table u;
    begin(u, st.data(), st.size());
    commanded(u, "AH68", "DEVICE_SCAN_START:2:60", 0);
    CHECK(control(u, "AH68: DEVICE_SCAN_ACK:STARTED", 100, node) == CTL_STARTED);
    CHECK(feed(u, "AH68: DEVICE:AA:BB:CC:DD:EE:01 W -89 C8 N:x", lastRow) == 1);
    CHECK(nextAsk(u, lastRow + kAskBaseMs - 1, a) == ASK_NONE);
    CHECK(nextAsk(u, lastRow + kAskBaseMs, a) == ASK_SEND && strcmp(a.cmd, "DEVICE_RESEND:1:") == 0);
}

int main() {
    codec();
    parsing();
    merging();
    frameSize();
    recovery();
    allNodes();
    lateRows();
    if (fails) {
        printf("test_fleet_devices: %d failed\n", fails);
        return 1;
    }
    printf("test_fleet_devices: all passed\n");
    return 0;
}
