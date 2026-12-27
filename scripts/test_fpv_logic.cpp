// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "fpv_logic.h"

#include <cmath>
#include <cstdio>
#include <cstring>
#include <initializer_list>
#include <string>

static int failures = 0;

#define CHECK(cond)                                                    \
    do {                                                               \
        if (!(cond)) {                                                 \
            std::printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #cond); \
            failures++;                                                \
        }                                                              \
    } while (0)

static uint8_t pack(int i, int q) { return (uint8_t)(((i & 0xF) << 4) | (q & 0xF)); }

static uint8_t indexOf(const char *name) {
    for (uint8_t i = 0; i < fpv::kChannelCount; i++) {
        char nm[3];
        fpv::channelName(i, nm);
        if (std::strcmp(nm, name) == 0) return i;
    }
    return fpv::kNoChannel;
}

static void testTable() {
    using namespace fpv;
    CHECK(freqMhz(indexOf("A1")) == 5865);
    CHECK(freqMhz(indexOf("A8")) == 5725);
    CHECK(freqMhz(indexOf("B1")) == 5733);
    CHECK(freqMhz(indexOf("E5")) == 5885);
    CHECK(freqMhz(indexOf("F1")) == 5740);
    CHECK(freqMhz(indexOf("R4")) == 5769);
    CHECK(freqMhz(indexOf("R5")) == 5806);
    CHECK(freqMhz(indexOf("L8")) == 5621);
    CHECK(freqMhz(kChannelCount) == 0 && !supported(kChannelCount) && !supported(kNoChannel));
    int usable = 0;
    for (uint8_t i = 0; i < kChannelCount; i++) usable += supported(i) ? 1 : 0;
    CHECK(usable == 44);
    for (const char *off : {"E6", "E7", "E8", "R8"}) CHECK(!supported(indexOf(off)));
}

static void testVisits() {
    using namespace fpv;
    CHECK(kCenters[nearestCenter(5865)].wifiChannel == 173);
    CHECK(kCenters[nearestCenter(5885)].wifiChannel == 177);
    CHECK(kCenters[nearestCenter(5362)].wifiChannel == 132);
    CHECK(kCenters[nearestCenter(5733)].wifiChannel == 149);
    uint64_t seen = 0;
    size_t total = 0;
    for (uint8_t c = 0; c < kCenterCount; c++) {
        uint8_t list[kChannelCount];
        const uint8_t n = channelsAt(c, list);
        CHECK(n > 0);
        for (uint8_t k = 0; k < n; k++) {
            CHECK(supported(list[k]));
            CHECK(!((seen >> list[k]) & 1u));
            seen |= (uint64_t)1 << list[k];
        }
        total += n;
    }
    CHECK(total == 44);
}

static void testMeasure() {
    using namespace fpv;
    uint8_t buf[512];
    for (size_t k = 0; k < sizeof(buf); k++) {
        const double a = (double)k * 15.0 * M_PI / 180.0;
        buf[k] = pack((int)std::lround(5.0 * std::cos(a)), (int)std::lround(5.0 * std::sin(a)));
    }
    const Measure tone = measureIq(buf, sizeof(buf));
    CHECK(tone.valid && tone.coherence >= 95);
    CHECK(tone.level >= 44 && tone.level <= 56);

    uint32_t seed = 12345;
    for (size_t k = 0; k < sizeof(buf); k++) {
        seed = seed * 1664525u + 1013904223u;
        const int i = (int)((seed >> 16) % 5) - 2;
        seed = seed * 1664525u + 1013904223u;
        const int q = (int)((seed >> 16) % 5) - 2;
        buf[k] = pack(i, q);
    }
    const Measure noise = measureIq(buf, sizeof(buf));
    CHECK(noise.valid && !noise.quiet && noise.level <= 20 && noise.coherence < kMinCoherence);

    for (int stuck : {0x00, 0x0F, 0x5A, 0x88}) {
        std::memset(buf, stuck, sizeof(buf));
        const Measure still = measureIq(buf, sizeof(buf));
        CHECK(still.valid && still.quiet && still.level == 0 && still.coherence == 0);
    }
    CHECK(!measureIq(buf, kMinCapture - 1).valid);
    CHECK(lowNibble(0x0F) == -1 && lowNibble(0x07) == 7 && lowNibble(0x08) == -8);
    CHECK(highNibble(0xF0) == -1 && highNibble(0x70) == 7 && highNibble(0x80) == -8);
}

static void testThresholds() {
    using namespace fpv;
    uint8_t lv[kChannelCount];
    std::memset(lv, kNoLevel, sizeof(lv));
    CHECK(noiseFloor(lv) == kFallbackFloor);
    for (int i = 0; i < 8; i++) lv[i] = (uint8_t)(10 + i);
    lv[8] = 90;
    lv[9] = 120;
    CHECK(noiseFloor(lv) == 12);
    CHECK(isTransmitter(22, 40, 10));
    CHECK(!isTransmitter(21, 60, 10));
    CHECK(!isTransmitter(60, 39, 10));
    CHECK(!isTransmitter(kNoLevel, 100, 0));
    CHECK(smooth(kNoLevel, 40) == 40);
    CHECK(smooth(0, 100) == 25);
    CHECK(smooth(100, 0) == 75);
    CHECK(signalPercent(kNoLevel, 0) == 0 && signalPercent(10, 10) == 0);
    CHECK(signalPercent(60, 10) == 50 && signalPercent(131, 1) == 100 && signalPercent(250, 10) == 100);
}

static void testBleed() {
    using namespace fpv;
    uint8_t lv[kChannelCount];
    std::memset(lv, 0, sizeof(lv));
    lv[indexOf("A8")] = 166;
    lv[indexOf("R3")] = 151;
    lv[indexOf("B1")] = 68;
    lv[indexOf("F1")] = 16;
    const uint64_t b = bleedMask(lv);
    CHECK(!((b >> indexOf("A8")) & 1u));
    CHECK((b >> indexOf("R3")) & 1u);
    CHECK((b >> indexOf("B1")) & 1u);
    CHECK((b >> indexOf("F1")) & 1u);
    std::memset(lv, kNoLevel, sizeof(lv));
    CHECK(bleedMask(lv) == 0);
}

static bool visitFinds(fpv::Reading &r, const fpv::Measure *heard, int n) {
    int looks = 0;
    do {
        r.add(heard[looks < n ? looks : n - 1]);
    } while (++looks < fpv::kMaxLooks && r.wantsAnotherLook());
    return fpv::isTransmitter(r.level, r.coherence, 0);
}

static void testLooks() {
    using namespace fpv;
    const Measure quiet = {true, true, 0, 0};
    const Measure noise = {true, false, 1, 0};
    const Measure video = {true, false, 131, 100};
    const Measure burst = {true, false, 96, 66};

    Reading idle;
    idle.add(quiet);
    CHECK(idle.level == 0 && !idle.wantsAnotherLook());
    idle.add(noise);
    CHECK(!idle.wantsAnotherLook());

    const Measure on[] = {video};
    CHECK(visitFinds(idle, on, 1));

    Reading calm;
    calm.add(quiet);
    const Measure passing[] = {burst, quiet};
    CHECK(!visitFinds(calm, passing, 2));
    const Measure longer[] = {burst, burst, quiet};
    CHECK(!visitFinds(calm, longer, 3));

    Reading first;
    CHECK(!visitFinds(first, passing, 2));

    const Measure off[] = {quiet};
    int visits = 0;
    while (visitFinds(idle, off, 1)) visits++;
    CHECK(visits <= 2);
}

struct Bench {
    fpv::Tracker t;
    uint32_t now = 1000;

    void sweep(std::initializer_list<const char *> on, uint8_t level = 48, uint32_t stepMs = 2000) {
        t.beginSweep();
        for (const char *name : on) t.observe(indexOf(name), level, 1, 80, now);
        t.endSweep(now);
        now += stepMs;
    }
    std::string found() {
        char out[200];
        return t.nextFound(out, sizeof(out), now) ? out : "";
    }
    std::string lost() {
        char out[200];
        return t.nextLost(out, sizeof(out), now) ? out : "";
    }
};

static void testOneBurstIsNotATransmitter() {
    Bench b;
    b.sweep({"A8"});
    CHECK(b.t.confirmedCount() == 0);
    CHECK(b.found().empty());
    b.sweep({});
    b.sweep({"A8"});
    CHECK(b.t.confirmedCount() == 0);
    CHECK(b.found().empty());
}

static void testOneMessagePerTransmitter() {
    Bench b;
    b.sweep({"A8"});
    b.sweep({"A8"});
    CHECK(b.t.confirmedCount() == 1);
    CHECK(b.found() == "analog A8 5725MHz 47%");
    for (int i = 0; i < 300; i++) {
        b.sweep({"A8"});
        CHECK(b.found().empty());
        CHECK(b.lost().empty());
    }
    CHECK(b.t.confirmedCount() == 1);
}

static void testDriftBetweenNeighboursIsOneTransmitter() {
    Bench b;
    int messages = 0;
    for (int i = 0; i < 40; i++) {
        if (i % 2) b.sweep({"R3"});
        else b.sweep({"A8"});
        messages += b.found().empty() ? 0 : 1;
    }
    CHECK(b.t.confirmedCount() == 1);
    CHECK(messages == 1);
}

static void testFindsAreGrouped() {
    Bench b;
    b.sweep({"A8", "R1"});
    b.sweep({"A8", "R1"});
    CHECK(b.found() == "analog A8 5725MHz 47%, R1 5658MHz 47%");
    b.sweep({"A8", "R1", "L1"});
    b.sweep({"A8", "R1", "L1"});
    CHECK(b.found().empty());
    b.now += fpv::kMeshGapMs;
    CHECK(b.found() == "analog L1 5362MHz 47%");
    CHECK(b.found().empty());
}

static void testLostOnceThenBack() {
    Bench b;
    b.sweep({"A8"});
    b.sweep({"A8"});
    CHECK(!b.found().empty());
    int lostCount = 0;
    for (int i = 0; i < 100; i++) {
        b.sweep({});
        const std::string gone = b.lost();
        if (gone.empty()) continue;
        CHECK(gone == "A8 5725MHz");
        lostCount++;
    }
    CHECK(lostCount == 1);
    CHECK(b.t.confirmedCount() == 1);
    CHECK(b.t.activeCount() == 0);
    b.sweep({"A8"});
    CHECK(b.found().empty());
    b.sweep({"A8"});
    CHECK(b.t.activeCount() == 1);
    b.now += fpv::kMeshGapMs * 2;
    CHECK(b.found() == "analog A8 5725MHz 47%");
    CHECK(b.found().empty());
}

static void testLostNeedsAReport() {
    Bench b;
    b.sweep({"A8"});
    b.sweep({"A8"});
    for (int i = 0; i < 100; i++) b.sweep({});
    CHECK(b.found().empty());
    CHECK(b.lost().empty());
}

static void testWorstCaseTraffic() {
    Bench b;
    const char *all[] = {"A1", "F4", "A8", "E4", "R1", "L8", "L5", "L4", "L3", "L1"};
    int found = 0;
    int lost = 0;
    int separate = 0;
    const uint32_t start = b.now;
    const uint32_t span = 1800000;
    while (b.now - start < span) {
        b.t.beginSweep();
        uint32_t slot = 0;
        for (const char *name : all) {
            const uint32_t phase = (b.now - start + 17000 * slot++) % 150000;
            if (phase < 10000) b.t.observe(indexOf(name), 48, 1, 80, b.now);
        }
        b.t.endSweep(b.now);
        while (b.t.nextNew()) separate++;
        found += b.found().empty() ? 0 : 1;
        lost += b.lost().empty() ? 0 : 1;
        b.now += 2000;
    }
    std::printf("fpv_logic: 10 transmitters coming and going for 30 minutes: %d finds logged, %d + %d messages\n",
                separate, found, lost);
    CHECK(separate > 100);
    CHECK(found > 0 && lost > 0 && found + lost <= 20);
    b.sweep({"L2"});
    b.sweep({"L2"});
    CHECK(b.found().find("L2 5399MHz") != std::string::npos);
}

static void testLogOncePerFind() {
    Bench b;
    b.sweep({"A8"});
    CHECK(b.t.nextNew() == nullptr);
    b.sweep({"A8"});
    const fpv::Transmitter *t = b.t.nextNew();
    CHECK(t && t->channel == indexOf("A8"));
    CHECK(b.t.nextNew() == nullptr);
    b.sweep({"A8"});
    CHECK(b.t.nextNew() == nullptr);
    for (int i = 0; i < 100; i++) b.sweep({});
    b.sweep({"A8"});
    b.sweep({"A8"});
    CHECK(b.t.nextNew() != nullptr);
}

static void testSummary() {
    Bench b;
    char out[200];
    b.t.summary(out, sizeof(out));
    CHECK(std::string(out) == "Found=0 analog");
    b.sweep({"A8", "R1"});
    b.sweep({"A8", "R1"});
    b.t.summary(out, sizeof(out));
    CHECK(std::string(out) == "Found=2 analog: A8 5725MHz, R1 5658MHz");
    b.sweep({"A8", "R1", "L1", "L3", "L5"});
    b.sweep({"A8", "R1", "L1", "L3", "L5"});
    for (size_t cap = 24; cap <= sizeof(out); cap++) {
        std::memset(out, 'x', sizeof(out));
        b.t.summary(out, cap);
        CHECK(std::strlen(out) < cap);
        const std::string s(out);
        const bool whole = s == "Found=5 analog: A8 5725MHz, R1 5658MHz, L1 5362MHz, L3 5436MHz, L5 5510MHz";
        CHECK(whole || s.find(" more") == s.size() - 5);
    }
}

static void testLineFits() {
    using namespace fpv;
    Bench b;
    for (int k = 0; k < 2; k++) {
        b.t.beginSweep();
        for (uint8_t i = 0; i < kChannelCount; i++)
            if (supported(i)) b.t.observe(i, 254, 1, 90, b.now);
        b.t.endSweep(b.now);
        b.now += 2000;
    }
    CHECK(b.t.confirmedCount() == b.t.count());
    char tight[40];
    CHECK(b.t.nextFound(tight, sizeof(tight), b.now));
    CHECK(std::strlen(tight) < sizeof(tight));
    CHECK(std::strstr(tight, "MHz") != nullptr && tight[std::strlen(tight) - 1] == '%');
    b.now += kMeshGapMs;
    char rest[40];
    CHECK(b.t.nextFound(rest, sizeof(rest), b.now));
    CHECK(std::strcmp(tight, rest) != 0);
}

static void testMissedChannelIsNotAHit() {
    using namespace fpv;
    const Measure quiet = {true, true, 0, 0};
    const Measure video = {true, false, 131, 100};
    const uint8_t a8 = indexOf("A8");
    Spectrum s;
    Tracker t;
    auto sweep = [&](uint32_t now, const Measure *heard) {
        s.beginSweep();
        for (uint8_t i = 0; i < kChannelCount; i++) {
            if (!supported(i) || (i == a8 && !heard)) continue;
            s.readings[i].add(i == a8 ? *heard : quiet);
        }
        s.endSweep(t, now);
    };
    sweep(1000, &video);
    CHECK(s.percent(a8) == 100);
    sweep(3400, nullptr);
    CHECK(t.confirmedCount() == 0);
    sweep(5800, &video);
    sweep(8200, &video);
    CHECK(t.confirmedCount() == 1 && t.activeCount() == 1);
    for (uint32_t now = 10600; now <= 8200 + kLostMs + 2400; now += 2400) sweep(now, nullptr);
    CHECK(t.confirmedCount() == 1 && t.activeCount() == 0);
}

int main() {
    testMissedChannelIsNotAHit();
    testTable();
    testVisits();
    testMeasure();
    testThresholds();
    testBleed();
    testLooks();
    testOneBurstIsNotATransmitter();
    testOneMessagePerTransmitter();
    testDriftBetweenNeighboursIsOneTransmitter();
    testFindsAreGrouped();
    testLostOnceThenBack();
    testLostNeedsAReport();
    testWorstCaseTraffic();
    testLogOncePerFind();
    testSummary();
    testLineFits();
    if (failures == 0) std::printf("fpv_logic: all checks passed\n");
    return failures == 0 ? 0 : 1;
}
