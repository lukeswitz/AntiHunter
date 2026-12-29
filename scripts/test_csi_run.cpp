// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "csi.cpp"
#include "host_radio.h"
extern Preferences prefs;

static unsigned long rng = 12345;
static float frand() { rng = rng * 1103515245UL + 12345UL; return (float)((rng >> 16) & 0x7fff) / 32767.0f; }
static float gauss() { float u = frand(), v = frand(); if (u < 1e-7f) u = 1e-7f; return sqrtf(-2.0f * logf(u)) * cosf(6.2831853f * v); }

struct Path { float amp, delay, dopp, phase; };
struct Tx {
    uint8_t mac[6];
    uint8_t ch;
    uint64_t periodUs, nextUs;
    std::vector<Path> room, walker;
    std::function<float(double)> walk;
    std::function<bool(double)> alive;
    float fwChance;
    std::vector<Path> second = {};
    std::function<float(double)> sign = nullptr;
};
static std::vector<Tx> txs;
static uint64_t endUs;

static std::vector<Path> mkRoom() {
    std::vector<Path> p;
    for (int i = 0; i < 6; i++) p.push_back({1.0f / (1.0f + i * 0.6f), (float)i * 25e-9f, 0.0f, frand() * 6.2831853f});
    return p;
}
static std::vector<Path> mkWalker() {
    const float fd[4] = {1.5f, 3.0f, 6.5f, 11.0f}, am[4] = {0.30f, 0.22f, 0.15f, 0.10f};
    std::vector<Path> p;
    for (int i = 0; i < 4; i++) p.push_back({am[i], (110.0f + 15.0f * i) * 1e-9f, fd[i], frand() * 6.2831853f});
    return p;
}
#if CONFIG_SOC_WIFI_HE_SUPPORT
static void put12(int8_t *b, float v) {
    int x = (int)lrintf(v);
    if (x > 2047) x = 2047;
    if (x < -2048) x = -2048;
    const uint16_t u = (uint16_t)(x & 0x0FFF);
    b[0] = (int8_t)(u & 0xFF);
    b[1] = (int8_t)(u >> 8);
}
#endif
static void synth(Tx &x, double t, Frame &f) {
#if CONFIG_SOC_WIFI_HE_SUPPORT
    f.len = 106;
    const int bins = (106 - 2) / 4;
    const float full = 700.0f, noise = 2.0f * 700.0f / 45.0f;
#else
    f.len = 128;
    const int bins = 64;
    const float full = 45.0f, noise = 2.0f;
#endif
    float re[64], im[64], pw = 0;
    const float w = x.walk ? x.walk(t) : 0.0f;
    const float sign = x.sign ? x.sign(t) : 0.0f;
    for (int k = 0; k < bins; k++) {
        const float fk = (bins == 64 ? (float)(k < 32 ? k : k - 64) : 2.0f * k - bins) * (20e6f / 64);
        float sr = 0, si = 0;
        auto add = [&](const Path &p, float g) {
            const float ph = p.phase + (float)fmod(6.283185307 * p.dopp * t, 6.283185307) - 6.2831853f * fk * p.delay;
            sr += g * p.amp * cosf(ph);
            si += g * p.amp * sinf(ph);
        };
        for (auto &p : x.room) add(p, 1.0f);
        for (auto &p : x.second) add(p, sign);
        if (w > 0) for (auto &p : x.walker) add(p, w);
        re[k] = sr; im[k] = si; pw += sr * sr + si * si;
    }
    const float g = full / sqrtf(pw / bins);
    memset(f.buf, 0, sizeof f.buf);
    for (int k = 0; k < bins; k++) {
        const float r = g * re[k] + noise * gauss(), q = g * im[k] + noise * gauss();
#if CONFIG_SOC_WIFI_HE_SUPPORT
        put12(f.buf + k * 4, q);
        put12(f.buf + k * 4 + 2, r);
#else
        f.buf[k * 2] = (int8_t)lrintf(fmaxf(-127, fminf(127, q)));
        f.buf[k * 2 + 1] = (int8_t)lrintf(fmaxf(-127, fminf(127, r)));
#endif
    }
}
static bool nextFrame(Frame &f) {
    for (;;) {
        Tx *b = nullptr;
        for (auto &x : txs) if (!b || x.nextUs < b->nextUs) b = &x;
        if (!b || b->nextUs >= endUs) return false;
        const uint64_t us = b->nextUs;
        b->nextUs += b->periodUs;
        const double t = us / 1e6;
        if (b->alive && !b->alive(t)) continue;
        f = {};
        f.us = us; f.ts = (uint32_t)us; f.rssi = -50; f.ch = b->ch;
        memcpy(f.mac, b->mac, 6);
        f.fw = b->fwChance < 0 ? ((int)t & 1) != 0 : (b->fwChance > 0 && frand() < b->fwChance);
        synth(*b, t, f);
        if (f.fw) memset(f.buf, 0x55, 4);
        return true;
    }
}
static void addTx(int id, std::function<float(double)> walk = nullptr, std::function<bool(double)> alive = nullptr, float fw = 0, uint8_t ch = 6) {
    Tx x = {{0x00, 0x10, 0x20, (uint8_t)(0x30 + id), 0x40, 0x50}, ch, 33333, 1000000u + (uint64_t)id * 7000u, mkRoom(), mkWalker(), walk, alive, fw};
    txs.push_back(x);
}

static const float CHAIN_DELAY = 200e-9f;
static void pattern(Tx &x, float sign, float *a) {
    Frame f = {};
    x.sign = [sign](double) { return sign; };
    synth(x, 0.0, f);
#if CONFIG_SOC_WIFI_HE_SUPPORT
    csiAmplitudesLen(f.buf, f.len, false, a);
#else
    csiAmplitudes(f.buf, a);
#endif
}
static bool twoAntennaRoom(Tx &x) {
#if CONFIG_SOC_WIFI_HE_SUPPORT
    static const CsiSignBasis basis((CSI_LEN_LLTF - 2) / 4);
#else
    static const CsiSignBasis basis(CSI_NSUB);
#endif
    x.room = mkRoom();
    x.second = mkRoom();
    for (size_t i = 1; i < x.room.size(); i++) x.room[i].amp *= 0.5f;
    for (size_t i = 0; i < x.second.size(); i++) {
        if (i) x.second[i].amp *= 0.5f;
        x.second[i].delay += CHAIN_DELAY;
    }
    float usual[CSI_NSUB];
    float flipped[CSI_NSUB];
    pattern(x, 1.0f, usual);
    pattern(x, -1.0f, flipped);
    return csiSignOpposite(csiSignLikeness(basis, usual, flipped));
}

struct Line { uint32_t ms; std::string s; };
static std::vector<Line> logLines;
static void begin() {
    rng = 12345;
    txs.clear(); logLines.clear();
    radio = Radio();
    prefs = Preferences();
    g_peerCount.store(0); g_knownApCount.store(0); g_peerWonSurvey.store(false); g_probeTargetSet = false;
    g_areaPeakLinks = 0; g_areaPeakScore = 0.0f;
    stopRequested = false;
    csiNoTx.store(1); csiSolicitMs.store(0); csiRawDump.store(false); csiTelemetry.store(false);
    csiHoldMs.store(CSI_HOLD_MS_DEFAULT); csiConsecNeeded.store(CSI_CONSEC_NEEDED_DEFAULT);
    csiPinnedChannel.store(6);
    Serial.sink = [](const std::string &s) { logLines.push_back({millis(), s}); };
}
static void preset(char p) {
#if CONFIG_SOC_WIFI_HE_SUPPORT
    csiThresholdMilli.store(p == 'H' ? 56 : 70);
#else
    csiThresholdMilli.store(p == 'H' ? 115 : 140);
#endif
    csiAreaDutyMinS.store(p == 'H' ? 4 : 8);
    csiAreaRadiosNeeded.store(p == 'L' ? 2 : 1);
    csiZGateMilli.store(p == 'L' ? 500 : 0);
}
static void at(double s, std::function<void()> fn) { radio.at.insert({(uint64_t)(s * 1e6), fn}); }
static void run(double secs) {
    endUs = (uint64_t)(secs * 1e6);
    radio.src = nextFrame;
    at(secs, [] { stopRequested = true; });
    try { csiMotionTask(nullptr); } catch (TaskEnd &) {}
}
static int count(const char *k) { int n = 0; for (auto &m : radio.mesh) if (m.text.find(k) != std::string::npos) n++; return n; }
static void showMesh() { for (auto &m : radio.mesh) if (m.text.find("CSI_PEER") == std::string::npos) printf("     %6.1fs %s\n", m.ms / 1000.0, m.text.c_str()); }
static float sigMax() { float v = 0; for (int i = 0; i < CSI_MAX_LINKS; i++) if (g_links[i].used && g_links[i].sc.settled() && g_links[i].sc.sigVar > v) v = g_links[i].sc.sigVar; return v; }
static int bad = 0;
static void verdict(const char *id, bool fault, const char *what) { printf("%s %-8s %s\n\n", fault ? "FAIL " : "ok   ", id, what); if (fault) bad++; }
static std::function<float(double)> during(double a, double b, float g = 1.0f) { return [=](double t) { return t >= a && t < b ? g : 0.0f; }; }

int main() {
    csiInit();

    for (char p : {'L', 'M', 'H'}) {
        begin(); preset(p);
        for (int i = 0; i < 3; i++) addTx(i, during(60, 100));
        run(150);
        showMesh();
        printf("     preset %c\n", p);
        verdict("walk", count("CSI_MOTION:") != 1 || count("CSI_CLEAR:") != 1, "a 40 s walk gives one CSI_MOTION and one CSI_CLEAR");
    }

    begin(); preset('H');
    float stillEnd = 0;
    for (int i = 0; i < 3; i++) addTx(i);
    at(1790, [&] { stillEnd = sigMax(); });
    run(1800);
    showMesh();
    verdict("still", stillEnd <= 0 || count("CSI_MOTION:") != 0, "30 min of a still room on High gives no alarm");

    begin(); addTx(0);
    int rooms = 0;
    for (int i = 0; i < 500; i++) rooms += twoAntennaRoom(txs.back());
    printf("     a flip is recognized in %d of 500 rooms\n", rooms);
    verdict("rooms", rooms < 400, "a flipped antenna is recognized in at least 4 of 5 rooms");

    for (char p : {'L', 'M', 'H'}) {
        begin(); preset(p);
        for (int i = 0; i < 3; i++) {
            addTx(i, during(300, 340));
            for (int tries = 0; tries < 50 && !twoAntennaRoom(txs.back()); tries++) {}
            txs.back().sign = [](double t) { return t >= 100 && t < 220 && ((int)(t / 8) & 1) ? -1.0f : 1.0f; };
        }
        run(400);
        showMesh();
        int early = 0, inWalk = 0;
        for (auto &m : radio.mesh) if (m.text.find("CSI_MOTION:") != std::string::npos) (m.ms < 300000 ? early : inWalk)++;
        printf("     preset %c: alarms while a router flips one antenna %d, during the walk %d\n", p, early, inWalk);
        verdict("sign", early != 0 || inWalk != 1, "a router flipping one antenna is not movement, a walk after it is");
    }

    for (char p : {'L', 'M', 'H'}) {
        for (bool mixed : {false, true}) {
            begin(); preset(p);
            for (int i = 0; i < 3; i++) {
                addTx(i, during(160, 200));
                for (int tries = 0; tries < 50 && !twoAntennaRoom(txs.back()); tries++) {}
                std::vector<char> turned(9000, 0);
                for (auto &v : turned) v = frand() < 0.27f;
                txs.back().sign = [mixed, turned](double t) {
                    if (t < 100 || t >= 280) return 1.0f;
                    return (mixed ? turned[(size_t)(t * 30.0)] != 0 : ((int)(t / 8) & 1) != 0) ? -1.0f : 1.0f;
                };
            }
            run(280);
            showMesh();
            int before = 0, inWalk = 0, after = 0;
            for (auto &m : radio.mesh) if (m.text.find("CSI_MOTION:") != std::string::npos) (m.ms < 160000 ? before : m.ms < 205000 ? inWalk : after)++;
            printf("     preset %c, %s: alarms before the walk %d, during %d, after %d\n", p, mixed ? "27% of packets flipped at random" : "flipped every other 8 s", before, inWalk, after);
            verdict("both", before != 0 || inWalk != 1 || after != 0, "a walk while the signal flips still raises one alarm, and the flips alone raise none");
        }
    }

    for (char p : {'L', 'M', 'H'}) {
        begin(); preset(p);
        for (int i = 0; i < 3; i++) {
            addTx(i, during(1960, 2000));
            for (int tries = 0; tries < 50 && !twoAntennaRoom(txs.back()); tries++) {}
            txs.back().sign = [](double t) { return t >= 100 && t < 1900 ? -1.0f : 1.0f; };
        }
        run(2060);
        showMesh();
        int still = 0, inWalk = 0;
        for (auto &m : radio.mesh) if (m.text.find("CSI_MOTION:") != std::string::npos) (m.ms < 1960000 ? still : inWalk)++;
        printf("     preset %c: alarms while the antenna stays flipped for 30 min and flips back %d, during the walk %d\n", p, still, inWalk);
        verdict("stay", still != 0 || inWalk != 1, "an antenna that stays flipped is not movement, a walk after it is");
    }

    for (char p : {'M', 'H'}) {
        int early = 0, walks = 0;
        for (int start = 0; start < 10; start++) {
            begin(); preset(p);
            for (int i = 0; i < start * 7; i++) frand();
            addTx(0, during(200, 240));
            for (int tries = 0; tries < 50 && !twoAntennaRoom(txs.back()); tries++) {}
            std::vector<char> turned(9000, 0);
            for (auto &v : turned) v = frand() < 0.5f;
            txs.back().sign = [turned](double t) { return turned[(size_t)(t * 30.0)] ? -1.0f : 1.0f; };
            run(280);
            bool walk = false;
            for (auto &m : radio.mesh) if (m.text.find("CSI_MOTION:") != std::string::npos) (m.ms < 200000 ? early++ : (walk = true));
            walks += walk;
        }
        printf("     preset %c: half of the packets flipped from the first one on, 10 starts: alarms before the walk %d, walks found %d\n", p, early, walks);
        verdict("start", early != 0 || walks != 10, "a transmitter that already flips when the scan starts is not movement, a walk is");
    }

    for (char p : {'M', 'H'}) {
        for (bool walking : {false, true}) {
            int alarms = 0, weak = 0;
            for (int room = 0; room < 40; room++) {
                begin(); preset(p);
                for (int i = 0; i < room * 7; i++) frand();
                addTx(0, [walking](double t) { return !walking ? 0.4f : t >= 600 && t < 640 ? 1.2f : 0.3f; });
                if (!walking) txs.back().periodUs = 250000;
                twoAntennaRoom(txs.back());
                txs.back().sign = [walking](double t) { return walking || t < 600 ? 1.0f : 0.1f; };
                float before = 0, top = 0;
                for (int s = 300; s < 600; s++) at(s, [&] { before = fmaxf(before, csiLinkRatio(g_links[0])); });
                for (int s = 600; s < 800; s++) at(s, [&] { top = fmaxf(top, csiLinkRatio(g_links[0])); });
                run(800);
                if (before >= 1.0f || top < 1.0f || top >= 4.0f) continue;
                weak++;
                alarms += count("CSI_MOTION:") > 0;
            }
            printf("     preset %c, one transmitter in a busy room, 1 to 4 times the trigger: %s in %d of 40 rooms, rooms with an alarm %d\n", p, walking ? "a 40 s walk" : "one lasting jump", weak, alarms);
            if (walking) verdict("weak", weak < 10 || alarms * 4 < weak * 3, "one transmitter is enough to find a weak walk in at least 3 of 4 rooms");
            else verdict("jump", weak < 10 || alarms != 0, "a signal that jumps once and then stays still is not movement");
        }
    }

    for (float g : {0.45f, 0.55f, 1.00f}) {
        begin(); preset('M');
        addTx(0, during(120, 180, g));
        float top = 0;
        for (int s = 100; s < 200; s++) at(s, [&] { top = fmaxf(top, sigMax()); });
        run(240);
        showMesh();
        printf("     walk strength %.2f, one transmitter, strongest value %.2f times the trigger\n", g, top * 1000.0f / csiThresholdMilli.load());
        verdict("single", count("CSI_MOTION:") != 1, "a walk seen by one transmitter raises one alarm");
    }

    begin(); preset('M'); csiThresholdMilli.store(2000);
    float mx = 0;
    for (int i = 0; i < 3; i++) addTx(i, during(60, 100));
    for (int s = 60; s < 110; s++) at(s, [&] { mx = fmaxf(mx, sigMax()); });
    run(150);
    showMesh();
    printf("     trigger 2.000, strongest movement value %.3f\n", mx);
    verdict("trigger", mx <= CSI_PRESET_ETA_MEDIUM || mx >= 2.0f || count("CSI_MOTION:") > 0,"no alarm while every value is under the trigger the user set");

    begin(); preset('M'); csiPinnedChannel.store(0);
    {
        wifi_ap_record_t a = {{0x00, 0x10, 0x20, 0x30, 0x40, 0x50}, 6, -50}, a2 = {{0x00, 0x10, 0x20, 0x31, 0x40, 0x50}, 6, -51}, b = {{0x00, 0x10, 0x20, 0x3A, 0x40, 0x50}, 11, -52};
        radio.aps = {a, a2, b};
    }
    addTx(0); addTx(1); addTx(10, nullptr, nullptr, 0, 11);
    txs[0].periodUs = 20000; txs[1].periodUs = 25000;
    at(60, [] { csiAddPeerMac(g_surveyPickMac); });
    int foreign = 0, own = 0, seenCh = 0;
    at(85, [&] {
        seenCh = g_csiActiveChannel;
        for (int i = 0; i < CSI_MAX_LINKS; i++)
            if (g_links[i].used) ((g_links[i].mac[3] == 0x3A) != (seenCh == 11) ? foreign : own) += (int)g_links[i].packets;
    });
    run(90);
    for (auto &l : logLines) if (l.s.find("Selected") != std::string::npos || l.s.find("moving") != std::string::npos || l.s.find("locked") != std::string::npos) printf("     %6.1fs %s", l.ms / 1000.0, l.s.c_str());
    int surveys = 0;
    for (auto &l : logLines) surveys += l.s.find("Selected ch") != std::string::npos;
    printf("     surveys %d, listening on ch%d, packets in the link table: this channel %d, other channel %d\n", surveys, seenCh, own, foreign);
    verdict("survey", surveys < 2 || own == 0 || foreign > 0, "after a repeat survey no other-channel transmitter is tracked");

    begin(); preset('M');
    for (int i = 0; i < 3; i++) addTx(i, during(60, 100));
    run(90);
    showMesh();
    verdict("stop", count("CSI_MOTION:") == 0 || count("CSI_MOTION:") != count("CSI_CLEAR:") || getCsiJson().s.find("\"open\":true") != std::string::npos, "stopping during movement closes the event");

    begin(); preset('M');
    for (int i = 0; i < 3; i++) addTx(i, during(60, 100));
    at(90, [] { stopMeshDrain.store(true); });
    at(92, [] {
        while (!radio.mesh.empty() && radio.mesh.back().ms >= 90000) radio.mesh.pop_back();
        stopMeshDrain.store(false);
    });
    run(90);
    showMesh();
    verdict("flush", count("CSI_MOTION:") != 1 || count("CSI_CLEAR:") != 1, "a stop that empties the send queue still sends CSI_CLEAR");

    {
        std::string moved[2];
        double cleared = 0;
        for (int pass = 0; pass < 2; pass++) {
            begin(); preset('M');
            for (int i = 0; i < 3; i++) addTx(i, during(60, 100));
            run(pass ? cleared - 2.0 : 150);
            for (auto &m : radio.mesh) {
                const size_t d = m.text.find(" D=");
                if (m.text.find("CSI_CLEAR:") == std::string::npos || d == std::string::npos) continue;
                moved[pass] = m.text.substr(d + 1);
                if (!pass) cleared = m.ms / 1000.0;
            }
        }
        printf("     movement time by itself %s, when stopped 2 s before the clear %s\n", moved[0].c_str(), moved[1].c_str());
        verdict("length", moved[0].empty() || moved[0] != moved[1], "a stop after the movement ended reports the same movement time");
    }

    begin(); preset('M');
    for (int i = 0; i < 3; i++) addTx(i, during(60, 100));
    std::string before, after;
    const auto shown = [] {
        const std::string k = getCsiJson().s;
        const size_t s = k.find("\"ev\":[") + 6, e = k.find(']', s), c = k.rfind(',', e);
        return k.substr((c != std::string::npos && c > s) ? c + 1 : s, e - ((c != std::string::npos && c > s) ? c + 1 : s));
    };
    at(110, [&] { before = shown(); csiClearResults(); });
    at(115.5, [&] { after = shown(); });
    run(120);
    printf("     events in the newest block: %s, after clearing the results %s\n", before.c_str(), after.c_str());
    verdict("cleared", before.empty() || after != "0", "clearing the results leaves no events in the activity strip");

    begin(); preset('M');
    for (int i = 0; i < 4; i++) addTx(i, [i](double t) { return (t >= 60 && t < 63) ? 1.0f : (i < 2 && t >= 200 && t < 240) ? 0.7f : 0.0f; });
    run(260);
    showMesh();
    {
        int seen = 0, wrong = 0;
        for (auto &m : radio.mesh) {
            if (m.text.find("CSI_MOTION:") == std::string::npos || m.ms <= 190000) continue;
            seen++;
            wrong += m.text.find("N=2") == std::string::npos;
        }
        verdict("count", !seen || wrong, "only two transmitters moved in the event, so N is 2");
    }

    begin(); preset('L');
    for (int i = 0; i < 3; i++) addTx(i);
    double armedAt = -1, readyAt = -1;
    for (int ds = 0; ds < 600; ds++) {
        const double t = 1 + ds / 10.0;
        at(t, [&, t] {
            int ready = 0;
            for (int i = 0; i < CSI_MAX_LINKS; i++) if (g_links[i].used && g_links[i].sc.shlen >= CSI_ACF_MIN_HIST) ready++;
            if (armedAt < 0 && csiArmedCount() >= 2) armedAt = t;
            if (readyAt < 0 && ready >= 2) readyAt = t;
        });
    }
    run(62);
    printf("     shown as armed at %.1fs, Low can first fire at %.1fs\n", armedAt, readyAt);
    verdict("armed", armedAt < 0 || readyAt < 0 || readyAt - armedAt > 1.0, "armed means the active setting can fire");

    begin(); preset('M');
    for (int i = 0; i < 3; i++) addTx(i, during(125, 135));
    int live = -1, want = -1;
    at(177.95, [&] {
        const std::string k = getCsiJson().s;
        const size_t s = k.find("\"heat\":[") + 8, e = k.find(']', s), c = k.rfind(',', e);
        live = atoi(k.c_str() + ((c != std::string::npos && c > s) ? c + 1 : s));
        want = (int)((double)g_heatSum / g_heatCurSec + 0.5);
        printf("     live cell covers %u s and shows %d, finished-cell scale gives %d\n", g_heatCurSec, live, want);
    });
    run(180);
    verdict("chart", want <= 0 || live != want, "the live chart cell uses the same scale as finished cells");

#if CONFIG_SOC_WIFI_HE_SUPPORT
    begin(); preset('M'); csiNoTx.store(0); csiSolicitMs.store(50);
    addTx(0);
    int polls = 0;
    radio.onTx = [&](const uint8_t *p, int) {
        if (p[0] != 0x48 || ++polls == 50) return;
        uint8_t *q = const_cast<uint8_t *>(p);
        esp_80211_tx_info_t t = {q + 4, q + 10, q, 24};
        radio.txDone(&t);
    };
    run(60);
    printf("     polls sent %d, number 50 lost its callback\n", polls);
    verdict("poll", polls <= 50, "one lost sent-callback does not stop polling for good");
    verdict("default", csiGateEta(0) != CSI_PRESET_ETA_LOW, "with nothing saved the trigger equals Low");
    __real_hal_he_set_mmss_and_aid(0, 0, 1, 0);
    const uint32_t he = radio.ownId;
    __real_hal_vht_sta_set_aid(2);
    const uint32_t vht = radio.ownId;
    radio.ownId = 0;
    __wrap_hal_he_set_mmss_and_aid(0, 5, 1, 0);
    const uint32_t heAfter = radio.ownId;
    __wrap_hal_vht_sta_set_aid(1);
    printf("     driver alone sets own ID %u and %u, with the guard %u and %u, spacing %d\n", (unsigned)he, (unsigned)vht, (unsigned)heAfter, (unsigned)radio.ownId, radio.mmss);
    verdict("client", he != 1 || vht != 2 || heAfter != 0 || radio.ownId != 0 || radio.mmss != 5, "a joining client's number does not become the node's own ID");
#endif
    printf("%d failure(s)\n", bad);
    return bad ? 1 : 0;
}
