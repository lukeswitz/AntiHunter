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

    printf("%d failure(s)\n", bad);
    return bad ? 1 : 0;
}
