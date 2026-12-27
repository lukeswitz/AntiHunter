// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

namespace fpv {

constexpr uint8_t kBandCount = 6;
constexpr uint8_t kPerBand = 8;
constexpr uint8_t kChannelCount = kBandCount * kPerBand;
constexpr uint8_t kNoChannel = 0xFF;
constexpr uint8_t kNoLevel = 0xFF;
constexpr uint8_t kMaxLevel = 254;
constexpr uint16_t kTuneMinMhz = 5180;
constexpr uint16_t kTuneMaxMhz = 5885;

constexpr char kBandLetters[kBandCount] = {'A', 'B', 'E', 'F', 'R', 'L'};

constexpr uint16_t kFreqMhz[kChannelCount] = {
    5865, 5845, 5825, 5805, 5785, 5765, 5745, 5725,
    5733, 5752, 5771, 5790, 5809, 5828, 5847, 5866,
    5705, 5685, 5665, 5645, 5885, 5905, 5925, 5945,
    5740, 5760, 5780, 5800, 5820, 5840, 5860, 5880,
    5658, 5695, 5732, 5769, 5806, 5843, 5880, 5917,
    5362, 5399, 5436, 5473, 5510, 5547, 5584, 5621,
};

inline uint16_t freqMhz(uint8_t idx) { return idx < kChannelCount ? kFreqMhz[idx] : 0; }

inline bool supported(uint8_t idx) {
    return idx < kChannelCount && kFreqMhz[idx] >= kTuneMinMhz && kFreqMhz[idx] <= kTuneMaxMhz;
}

inline void channelName(uint8_t idx, char out[3]) {
    out[0] = kBandLetters[(idx / kPerBand) % kBandCount];
    out[1] = (char)('1' + idx % kPerBand);
    out[2] = '\0';
}

struct Center {
    uint8_t wifiChannel;
    uint16_t mhz;
};

constexpr Center kCenters[] = {
    {132, 5660}, {136, 5680}, {140, 5700}, {144, 5720}, {149, 5745}, {153, 5765},
    {157, 5785}, {161, 5805}, {165, 5825}, {169, 5845}, {173, 5865}, {177, 5885},
};
constexpr uint8_t kCenterCount = sizeof(kCenters) / sizeof(kCenters[0]);

inline uint16_t gapMhz(uint16_t a, uint16_t b) { return a > b ? a - b : b - a; }

inline uint8_t nearestCenter(uint16_t mhz) {
    uint8_t best = 0;
    for (uint8_t i = 1; i < kCenterCount; i++)
        if (gapMhz(mhz, kCenters[i].mhz) < gapMhz(mhz, kCenters[best].mhz)) best = i;
    return best;
}

inline uint8_t channelsAt(uint8_t center, uint8_t out[kChannelCount]) {
    uint8_t n = 0;
    for (uint8_t i = 0; i < kChannelCount; i++)
        if (supported(i) && nearestCenter(kFreqMhz[i]) == center) out[n++] = i;
    return n;
}

constexpr uint8_t kMinPairPower = 8;
constexpr uint8_t kMinCoherence = 40;
constexpr uint8_t kThreshold = 12;
constexpr uint8_t kFallbackFloor = 8;
constexpr size_t kMinCapture = 64;

struct Measure {
    bool valid;
    bool quiet;
    uint8_t level;
    uint8_t coherence;
};

inline int8_t lowNibble(uint8_t b) { return (int8_t)((int8_t)(b << 4) >> 4); }
inline int8_t highNibble(uint8_t b) { return (int8_t)((int8_t)(b & 0xF0) >> 4); }

inline Measure measureIq(const uint8_t *buf, size_t n) {
    Measure m = {false, true, 0, 0};
    if (n < kMinCapture) return m;
    m.valid = true;
    uint32_t power = 0;
    uint32_t coherent = 0;
    int pi = 0;
    int pq = 0;
    for (size_t k = 0; k < n; k++) {
        if (buf[k] != buf[0]) m.quiet = false;
        const int q = lowNibble(buf[k]);
        const int i = highNibble(buf[k]);
        const int p = i * i + q * q;
        power += (uint32_t)p;
        if (k > 0 && p >= kMinPairPower) {
            const int dot = i * pi + q * pq;
            const int cross = q * pi - i * pq;
            if (dot > 0 && (cross < 0 ? -cross : cross) <= dot) coherent++;
        }
        pi = i;
        pq = q;
    }
    if (m.quiet) return m;
    const uint32_t level = (power * 2u) / (uint32_t)n;
    m.level = (uint8_t)(level > kMaxLevel ? kMaxLevel : level);
    m.coherence = (uint8_t)((coherent * 100u) / (uint32_t)(n - 1));
    return m;
}

inline uint8_t smooth(uint8_t previous, uint8_t sample) {
    if (previous == kNoLevel) return sample;
    return (uint8_t)((previous * 3u + sample + 2u) / 4u);
}

constexpr uint8_t kMaxLooks = 5;

struct Reading {
    uint8_t level = kNoLevel;
    uint8_t coherence = 0;
    bool loud = false;
    bool fresh = false;

    void add(const Measure &m) {
        fresh = true;
        coherence = level == kNoLevel ? m.coherence : smooth(coherence, m.coherence);
        level = smooth(level, m.level);
        loud = m.level >= kThreshold;
    }
    bool wantsAnotherLook() const { return loud || level >= kThreshold; }
};

inline uint8_t signalPercent(uint8_t level, uint8_t floor) {
    if (level == kNoLevel || level <= floor) return 0;
    return (uint8_t)(level - floor > 100 ? 100 : level - floor);
}

inline uint8_t noiseFloor(const uint8_t levels[kChannelCount]) {
    uint8_t v[kChannelCount];
    uint8_t n = 0;
    for (uint8_t i = 0; i < kChannelCount; i++) {
        if (levels[i] == kNoLevel) continue;
        uint8_t j = n++;
        for (; j > 0 && v[j - 1] > levels[i]; j--) v[j] = v[j - 1];
        v[j] = levels[i];
    }
    return n ? v[n / 4] : kFallbackFloor;
}

inline bool isTransmitter(uint8_t level, uint8_t coherence, uint8_t floor) {
    return level != kNoLevel && (uint16_t)level >= (uint16_t)floor + kThreshold && coherence >= kMinCoherence;
}

constexpr uint16_t kBleedMhz = 19;

inline uint64_t bleedMask(const uint8_t levels[kChannelCount]) {
    uint8_t order[kChannelCount];
    uint8_t n = 0;
    for (uint8_t i = 0; i < kChannelCount; i++) {
        if (!supported(i) || levels[i] == kNoLevel) continue;
        uint8_t j = n++;
        for (; j > 0 && levels[order[j - 1]] < levels[i]; j--) order[j] = order[j - 1];
        order[j] = i;
    }
    uint64_t peaks = 0;
    uint64_t bleed = 0;
    for (uint8_t a = 0; a < n; a++) {
        const uint8_t i = order[a];
        bool near = false;
        for (uint8_t j = 0; j < kChannelCount && !near; j++)
            near = ((peaks >> j) & 1u) && gapMhz(kFreqMhz[j], kFreqMhz[i]) < kBleedMhz;
        (near ? bleed : peaks) |= (uint64_t)1 << i;
    }
    return bleed;
}

constexpr uint8_t kMaxTransmitters = 24;
constexpr uint8_t kConfirmSweeps = 2;
constexpr uint32_t kLostMs = 120000;
constexpr uint32_t kMeshGapMs = 30000;
constexpr uint32_t kRepeatGapMaxMs = 600000;

struct Transmitter {
    uint8_t channel;
    uint8_t level;
    uint8_t signal;
    uint8_t coherence;
    uint8_t peak;
    uint8_t streak;
    bool confirmed;
    bool lost;
    bool told;
    bool returning;
    bool logged;
    uint32_t sweep;
    uint32_t firstMs;
    uint32_t lastMs;
};

class Tracker {
public:
    void beginSweep() { sweep_++; }

    void observe(uint8_t channel, uint8_t level, uint8_t floor, uint8_t coherence, uint32_t now) {
        Transmitter *t = near(channel);
        if (!t) t = add(channel, now);
        if (!t) return;
        const bool again = t->sweep == sweep_ && t->streak > 0;
        if (again && level <= t->level) return;
        t->channel = channel;
        t->level = level;
        t->signal = signalPercent(level, floor);
        t->coherence = coherence;
        if (t->signal > t->peak) t->peak = t->signal;
        t->lastMs = now;
        if (again) return;
        t->streak = t->streak > 0 && t->sweep + 1 == sweep_ ? (uint8_t)(t->streak < 255 ? t->streak + 1 : 255) : 1;
        t->sweep = sweep_;
        if (t->streak >= kConfirmSweeps) {
            if (t->lost) t->logged = false;
            t->confirmed = true;
            t->lost = false;
        }
    }

    void endSweep(uint32_t now) {
        uint8_t keep = 0;
        for (uint8_t i = 0; i < count_; i++) {
            Transmitter &t = list_[i];
            if (!t.confirmed && t.sweep != sweep_) continue;
            if (t.confirmed && now - t.lastMs >= kLostMs) t.lost = true;
            if (keep != i) list_[keep] = t;
            keep++;
        }
        count_ = keep;
    }

    bool nextFound(char *out, size_t cap, uint32_t now) { return line(out, cap, now, false); }
    bool nextLost(char *out, size_t cap, uint32_t now) { return line(out, cap, now, true); }

    const Transmitter *nextNew() {
        for (uint8_t i = 0; i < count_; i++) {
            Transmitter &t = list_[i];
            if (!t.confirmed || t.lost || t.logged) continue;
            t.logged = true;
            return &t;
        }
        return nullptr;
    }

    void summary(char *out, size_t cap) const {
        const uint8_t total = confirmedCount();
        size_t used = (size_t)snprintf(out, cap, "Found=%u analog", (unsigned)total);
        uint8_t shown = 0;
        for (uint8_t i = 0; i < count_; i++) {
            if (!list_[i].confirmed) continue;
            char name[3];
            channelName(list_[i].channel, name);
            char item[24];
            const int n = snprintf(item, sizeof(item), "%s %s %uMHz", shown ? "," : ":", name, (unsigned)freqMhz(list_[i].channel));
            const size_t room = shown + 1 < total ? kMoreRoom : 1;
            if (n <= 0 || used + (size_t)n + room > cap) break;
            memcpy(out + used, item, (size_t)n + 1);
            used += (size_t)n;
            shown++;
        }
        if (shown < total) snprintf(out + used, cap - used, " +%u more", (unsigned)(total - shown));
    }

    uint8_t count() const { return count_; }
    const Transmitter &at(uint8_t i) const { return list_[i]; }

    uint8_t confirmedCount() const {
        uint8_t n = 0;
        for (uint8_t i = 0; i < count_; i++) n += list_[i].confirmed ? 1 : 0;
        return n;
    }

    uint8_t activeCount() const {
        uint8_t n = 0;
        for (uint8_t i = 0; i < count_; i++) n += list_[i].confirmed && !list_[i].lost ? 1 : 0;
        return n;
    }

private:
    static constexpr size_t kMoreRoom = 10;
    Transmitter list_[kMaxTransmitters] = {};
    uint8_t count_ = 0;
    uint32_t sweep_ = 0;
    uint32_t foundMs_ = 0;
    uint32_t repeatMs_ = 0;
    uint32_t repeatGapMs_ = kMeshGapMs;

    Transmitter *near(uint8_t channel) {
        Transmitter *best = nullptr;
        for (uint8_t i = 0; i < count_; i++) {
            const uint16_t gap = gapMhz(freqMhz(list_[i].channel), freqMhz(channel));
            if (gap < kBleedMhz && (!best || gap < gapMhz(freqMhz(best->channel), freqMhz(channel)))) best = &list_[i];
        }
        return best;
    }

    Transmitter *add(uint8_t channel, uint32_t now) {
        if (count_ >= kMaxTransmitters) return nullptr;
        Transmitter &t = list_[count_++];
        t = {};
        t.channel = channel;
        t.firstMs = now;
        return &t;
    }

    static bool waited(uint32_t since, uint32_t gap, uint32_t now) { return since == 0 || now - since >= gap; }

    bool line(char *out, size_t cap, uint32_t now, bool lost) {
        out[0] = '\0';
        const bool freshOk = waited(foundMs_, kMeshGapMs, now);
        const bool repeatOk = waited(repeatMs_, repeatGapMs_, now);
        const uint32_t stamp = now ? now : 1;
        bool repeated = false;
        size_t used = 0;
        for (uint8_t i = 0; i < count_; i++) {
            Transmitter &t = list_[i];
            const bool repeat = lost || t.returning;
            if (!t.confirmed || t.lost != lost || t.told != lost || !(repeat ? repeatOk : freshOk)) continue;
            char name[3];
            channelName(t.channel, name);
            char item[32];
            int n = snprintf(item, sizeof(item), "%s%s %uMHz", used ? ", " : lost ? "" : "analog ", name, (unsigned)freqMhz(t.channel));
            if (!lost) n += snprintf(item + n, sizeof(item) - (size_t)n, " %u%%", (unsigned)t.signal);
            if (used + (size_t)n >= cap) break;
            memcpy(out + used, item, (size_t)n + 1);
            used += (size_t)n;
            t.told = !lost;
            if (lost) t.returning = true;
            if (repeat) repeated = true;
            else foundMs_ = stamp;
        }
        if (repeated) {
            repeatMs_ = stamp;
            repeatGapMs_ = repeatGapMs_ * 2 > kRepeatGapMaxMs ? kRepeatGapMaxMs : repeatGapMs_ * 2;
        }
        return used > 0;
    }
};

struct Spectrum {
    Reading readings[kChannelCount];
    uint64_t bleed = 0;
    uint8_t floor = kFallbackFloor;

    void beginSweep() {
        for (Reading &r : readings) r.fresh = false;
    }

    void endSweep(Tracker &tracker, uint32_t now) {
        uint8_t levels[kChannelCount];
        for (uint8_t i = 0; i < kChannelCount; i++) levels[i] = readings[i].level;
        floor = noiseFloor(levels);
        bleed = bleedMask(levels);
        tracker.beginSweep();
        for (uint8_t i = 0; i < kChannelCount; i++) {
            const Reading &r = readings[i];
            if (!supported(i) || !r.fresh || isBleed(i)) continue;
            if (isTransmitter(r.level, r.coherence, floor)) tracker.observe(i, r.level, floor, r.coherence, now);
        }
        tracker.endSweep(now);
    }

    bool isBleed(uint8_t i) const { return (bleed >> i) & 1u; }
    uint8_t percent(uint8_t i) const { return isBleed(i) ? 0 : signalPercent(readings[i].level, floor); }
};

}  // namespace fpv
