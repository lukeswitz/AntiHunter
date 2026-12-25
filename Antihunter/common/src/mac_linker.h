// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// Joins the changing addresses of one device. It knows no maker: company and service numbers are only compared with each
// other. The weights were learned from labelled recordings of real devices.
//  1. Same code (Becker, Li, Starobinski, PoPETs 2019): the new address starts with 5 or more bytes in a row that the old one
//     ended with. Bytes that two addresses send at once, or with one that never changed, belong to the model, and so do
//     the services an address lists. This is proof, until two addresses are heard to send the code at once.
//  2. Handover (Akiyama, Taniguchi, IEICE ComEx 2024): the new address starts at most 20 s after the old one stops, with the
//     same kind of message. All changes near each other are matched at once at the highest total odds. A regression on the
//     gap, how often each was heard, their strength and their equal bytes gives the odds, and no match is a choice too
//     (Espresso, below). An address that is heard again did not change, so its handover is undone, and so is one that
//     a code contradicts.
//  3. Beside: a phone sends from two or more addresses at once. A logistic regression on their strength in 10 s windows,
//     the time both were heard, common starts and stops, message kind, company and the number of other addresses
//     about as close gives the odds of one device.
//  4. Wi-Fi (Espresso: Tan, Chan, INFOCOM 2021): each address goes to the device it fits best in radio settings, frame
//     counter, strength and time, or starts a new one when that is likelier. How weak a frame
//     sent on another channel reads depends on the receiver, so strengths are only compared with others heard the same
//     number of channels off.
// Hiding a device behind another is worse than showing one twice, so a join needs more than even odds (Sadinle, JASA 2017).
#pragma once
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <algorithm>
#include <functional>

namespace maclink {

enum How : uint8_t { NONE = 0, CODE, HANDOVER, BESIDE, SEARCH, HOWS };

struct Obs {
    uint32_t id = 0;
    uint32_t ms = 0;
    bool ble = false;
    const uint8_t *data = nullptr;
    size_t len = 0;
    int8_t rssi = 0;
    // The address is one the device keeps, so it is never followed to another.
    bool keeps = false;
    // The Wi-Fi channel that was listened to, 0 when unknown.
    uint8_t ch = 0;
};

// The group `was` now belongs to the device `root`. With NONE, the group `root` left the device `was`, which it had been
// joined to by mistake.
struct Result {
    bool changed = false;
    How how = NONE;
    uint32_t root = 0;
    uint32_t was = 0;
};

static inline uint32_t fnv(const uint8_t *p, size_t n, uint32_t h = 2166136261u) {
    for (size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 16777619u; }
    return h;
}

class Linker {
public:
    void reset() {
        n_ = phones_ = chains_ = 0;
        row_ = -1;
        again_ = 0;
        turn_ = 0;
        began_ = false;
        sideMs_ = 0;
    }

    uint32_t rootOf(uint32_t id) const {
        const int i = find(id);
        return i < 0 ? 0 : recs_[i].root;
    }

    How howOf(uint32_t id) const {
        const int i = find(id);
        if (i < 0) return NONE;
        const Rec &r = recs_[i];
        return r.root != r.chain ? r.ble ? BESIDE : SEARCH : r.guess ? HANDOVER : r.known ? CODE : NONE;
    }

    // False while a new address can still turn out to be a device that was already heard.
    bool decided(uint32_t id) const {
        const int i = find(id);
        return i >= 0 && (recs_[i].placed || recs_[i].keeps);
    }

    Result observe(const Obs &o) {
        if (!began_) sideMs_ = o.ms;
        if (!began_ || (int32_t)(o.ms - beganMs_) < 0) beganMs_ = o.ms;
        began_ = true;
        int i = find(o.id);
        if (i < 0) i = add(o);
        Rec &r = recs_[i];
        r.lastMs = o.ms;
        if (r.frames < 255) ++r.frames;
        r.again |= r.led;
        r.keeps = o.keeps;
        if (o.ble) hearBle(r, o);
        else hearWifi(r, o);
        return Result{};
    }

    // Makes one link. Call until nothing changed.
    Result resolve(uint32_t now) {
        Result res = searched(now);
        if (!res.changed) res = undone();
        if (!res.changed) res = changedAddress(now);
        if (!res.changed) res = provenLate();
        if (!res.changed) res = sideBySide(now);
        return res;
    }

    // The side by side check of a big crowd takes many steps. While it runs, call step() between two calls of resolve().
    bool busy() const { return row_ >= 0; }
    Result step(uint32_t now) { return sideBySide(now); }

private:
    static constexpr int kRecsMax = 256, kFields = 4, kValue = 27, kRun = 5, kEnds = 8, kWindows = 90, kKinds = 12;
    static constexpr int kPhones = 96, kSets = 8, kStrengths = 15, kEdges = 32, kOffs = 14, kParts = 20, kHeard = 5;
    static constexpr int kChains = 128, kMask = (kWindows + 31) / 32, kPairsAtOnce = 400, kLooks = 16;
    static constexpr uint32_t kReachMs = 20000, kSettledMs = 11000, kEarlyMs = 13500, kFadeMs = 30000, kWindowMs = 10000;
    static constexpr uint32_t kCodeMs = 7u * 86400000u, kNearMs = 2000, kSceneMs = 5000, kStoppedMs = 20000, kAtOnceMs = 1500;
    // This decides while the scan runs, so a join waits for a minute together, and a stop is 20 s of silence.
    static constexpr int kFramesNeeded = 3, kTogetherWindows = 6;
    static constexpr float kNever = 1e6f, kNoWord = 1e9f, kCapDb = 6.0f, kEdgeOdds = 1.9525f, kKinOdds = 8.5070f, kRivalDb = 1.5f;
    static constexpr uint32_t kBackMs = 600000, kSearchOverMs = 1000, kSearchLongMs = 5000, kSearchLapMs = 100;
    static constexpr int kCarry = 64, kNow = 64, kFalseDb = 20;
    static constexpr uint32_t kListed = 0x02;
    static constexpr float kSearchOdds = 1.0f, kBesideOdds = 0.0f;

    struct Value {
        uint32_t who;
        uint8_t len;
        uint8_t came[kValue], left[kValue];
    };

    struct Rec {
        // from: the address it changed from. A guess is a change that no code proves. field, at: the code that does. apart: the group whose strengths
        // parted from its own, at partedMs. loose: joined to a group that was put together by mistake.
        // linked, joined: the turn it was taken for the next address, and the turn its group was joined to another.
        uint32_t id, root, same, chain, from, apart, partedMs, linked, joined, firstMs, lastMs;
        uint8_t frames, values, kinds, nStart, nEnd, atEnd, field, at;
        bool ble, keeps, led, again, guess, coded, known, loose, placed;
        Value value[kFields];
        uint32_t kind[kKinds];
        bool company[kKinds];
        uint32_t heard, early, earlyMs, endMs[kEnds];
        int8_t startDb[kEnds], endDb[kEnds];
        uint32_t window;
        int16_t level[kWindows];
        uint32_t levelAt[kWindows];
        int8_t now[kNow];
        uint16_t count;
        uint16_t seqIn, seqOut;
        uint32_t layout, tmpl;
        uint8_t parts, strengths;
        uint16_t part[kParts];
        int8_t strength[kStrengths];
        uint8_t off[kStrengths];
        int16_t phone;
    };

    // One address that searched for networks. Strengths are the middle one of each number of channels off, in half dB.
    struct Search {
        uint32_t firstMs, lastMs, layout, tmpl;
        uint16_t seqIn, seqOut;
        uint8_t parts, heard;
        uint16_t part[kParts];
        uint8_t off[kHeard], frames[kHeard];
        int16_t level[kHeard];
    };

    struct Phone {
        uint32_t root, lastMs;
        uint16_t seq, changes, carried;
        uint32_t layout[kSets], tmpl[kSets];
        uint8_t layouts, tmpls, parts[kSets];
        uint16_t part[kSets][kParts];
        float level[kOffs], spread[kOffs];
        uint32_t levelMs[kOffs];
        bool heard[kOffs];
    };

    Rec recs_[kRecsMax]{};
    Phone phone_[kPhones]{};
    int n_ = 0, phones_ = 0;
    uint32_t beganMs_ = 0, sideMs_ = 0;
    bool began_ = false, compared_ = false;
    int old_[kEdges]{}, new_[kEdges]{};
    float cost_[kEdges][2 * kEdges]{};
    int first_[kChains]{}, next_[kRecsMax]{}, chains_ = 0, row_ = -1, again_ = 0;
    uint32_t turn_ = 0;
    uint32_t on_[kChains][kMask]{}, passMs_ = 0;
    int16_t db_[kChains][kWindows]{};
    uint8_t near_[kChains]{};
    float odds_[kChains][kChains]{};

    int find(uint32_t id) const {
        for (int i = 0; i < n_; ++i) if (recs_[i].id == id) return i;
        return -1;
    }

    // When it is full, a Wi-Fi address whose search is over goes first: what counts of it is kept with its phone.
    int add(const Obs &o) {
        int i = n_;
        if (n_ < kRecsMax) {
            ++n_;
        } else {
            i = 0;
            for (int k = 1; k < n_; ++k) {
                const bool done = recs_[k].placed && !recs_[k].ble, was = recs_[i].placed && !recs_[i].ble;
                if (done != was ? done : (int32_t)(recs_[k].lastMs - recs_[i].lastMs) < 0) i = k;
            }
            forget(i);
        }
        memset(static_cast<void *>(&recs_[i]), 0, sizeof(Rec));
        Rec &r = recs_[i];
        r.id = r.root = r.same = r.chain = o.id;
        r.firstMs = o.ms;
        r.ble = o.ble;
        r.phone = -1;
        return i;
    }

    // Takes an address out of the pass that is under way. A chain left without addresses, or put together by mistake, says
    // nothing more in it.
    void forget(int gone, bool mistake = false) {
        if (row_ < 0) return;
        for (int c = 0; c < chains_; ++c) {
            int *at = &first_[c];
            while (*at >= 0 && *at != gone) at = &next_[*at];
            if (*at < 0) continue;
            *at = next_[gone];
            if (first_[c] >= 0 && !mistake) return;
            memset(on_[c], 0, sizeof(on_[c]));
            for (int b = 0; b < chains_; ++b) odds_[b][c] = odds_[c][b] = kNoWord;
            return;
        }
    }

    static void keepKind(Rec &r, uint32_t kind, bool company) {
        for (int i = 0; i < r.kinds; ++i) if (r.kind[i] == kind) return;
        if (r.kinds == kKinds) return;
        r.kind[r.kinds] = kind;
        r.company[r.kinds++] = company;
    }

    static void keepValue(Rec &r, uint32_t who, const uint8_t *d, size_t len) {
        if (!len) return;
        const uint8_t full = (uint8_t)(len > 255 ? 255 : len);
        const size_t n = len < (size_t)kValue ? len : (size_t)kValue;
        for (int i = 0; i < r.values; ++i) {
            if (r.value[i].who != who || r.value[i].len != full) continue;
            memcpy(r.value[i].left, d, n);
            return;
        }
        if (r.values == kFields) return;
        Value &v = r.value[r.values++];
        v.who = who;
        v.len = full;
        memcpy(v.came, d, n);
        memcpy(v.left, d, n);
    }

    static int held(const Value &v) { return v.len < kValue ? v.len : kValue; }

    // A kind is the company or service number with the first byte of its data, a listed service, or the name.
    static void keepFields(Rec &r, const uint8_t *data, size_t len) {
        uint8_t uuids[kValue] = {0};
        size_t many = 0;
        for (size_t at = 0; at + 2 <= len && data[at]; at += 1u + data[at]) {
            const uint8_t type = data[at + 1];
            const uint8_t *d = data + at + 2;
            const size_t room = len - at - 2, told = data[at] - 1u;
            const bool whole = told <= room;
            const size_t n = whole ? told : room;
            const size_t id = type == 0xFF || type == 0x16 ? 2 : type == 0x20 ? 4 : type == 0x21 ? 16 : 0;
            if (id && n >= id) {
                const uint32_t who = fnv(d, id, type);
                keepKind(r, n > id ? fnv(d + id, 1, who) : who, false);
                if (type == 0xFF) keepKind(r, who ^ 0x5A5A5A5Au, true);
                if (whole) keepValue(r, who, d + id, n - id);
            } else if (type >= 0x02 && type <= 0x07) {
                const size_t each = type <= 0x03 ? 2 : type <= 0x05 ? 4 : 16;
                for (size_t i = 0; i + each <= n; i += each) {
                    keepKind(r, fnv(d + i, each, kListed), false);
                    if (!whole) continue;
                    for (size_t b = each == 2 ? 2 : 0; b < 4; ++b) if (many + b < sizeof(uuids)) uuids[many + b] = d[i + (each == 2 ? 3 : each - 1) - b];
                    many += 4;
                }
            } else if ((type == 0x08 || type == 0x09) && n) {
                keepKind(r, fnv(d, n, 0x09), false);
            }
        }
        keepValue(r, kListed, uuids, many);
    }

    void hearBle(Rec &r, const Obs &o) {
        if (o.data) keepFields(r, o.data, o.len);
        ++r.heard;
        if (o.ms - r.firstMs <= kEarlyMs) {
            ++r.early;
            r.earlyMs = o.ms;
        }
        if (r.nStart < kEnds) r.startDb[r.nStart++] = o.rssi;
        r.endMs[r.atEnd] = o.ms;
        r.endDb[r.atEnd] = o.rssi;
        r.atEnd = (uint8_t)((r.atEnd + 1) % kEnds);
        if (r.nEnd < kEnds) ++r.nEnd;
        const uint32_t w = (o.ms - beganMs_) / kWindowMs + 1;
        if (w != r.window) {
            r.window = w;
            r.count = 0;
        }
        r.now[r.count % kNow] = o.rssi;
        ++r.count;
        r.level[w % kWindows] = (int16_t)(16.0f * loudness(r.now, std::min<int>(r.count, kNow)));
        r.levelAt[w % kWindows] = w;
    }

    static bool shareKind(const Rec &a, const Rec &b) {
        for (int i = 0; i < a.kinds; ++i) for (int j = 0; j < b.kinds; ++j) if (!a.company[i] && a.kind[i] == b.kind[j]) return true;
        return false;
    }

    static bool companyClash(const Rec &a, const Rec &b) {
        bool one = false, two = false;
        for (int i = 0; i < a.kinds; ++i) one |= a.company[i];
        for (int j = 0; j < b.kinds; ++j) two |= b.company[j];
        if (!one || !two) return false;
        for (int i = 0; i < a.kinds; ++i) for (int j = 0; j < b.kinds; ++j) if (a.company[i] && b.company[j] && a.kind[i] == b.kind[j]) return false;
        return true;
    }

    static bool shareCompany(const Rec &a, const Rec &b) {
        for (int i = 0; i < a.kinds; ++i) for (int j = 0; j < b.kinds; ++j) if (a.company[i] && b.company[j] && a.kind[i] == b.kind[j]) return true;
        return false;
    }

    static bool usable(const Rec &r) { return r.frames >= kFramesNeeded; }

    static int32_t overlap(const Rec &a, const Rec &b) {
        const uint32_t from = (int32_t)(a.firstMs - b.firstMs) > 0 ? a.firstMs : b.firstMs;
        const uint32_t to = (int32_t)(a.lastMs - b.lastMs) < 0 ? a.lastMs : b.lastMs;
        return (int32_t)(to - from);
    }

    static bool has(const Rec &r, const Value &v, int at, const uint8_t *run) {
        for (int i = 0; i < r.values; ++i) {
            const Value &x = r.value[i];
            if (x.who == v.who && x.len == v.len && (!memcmp(x.came + at, run, kRun) || !memcmp(x.left + at, run, kRun))) return true;
        }
        return false;
    }

    // Every byte of a code must have been seen to change, or it could be mostly bytes of the model.
    bool changes(const Value &v, int at, const uint8_t *run) const {
        bool varies[kRun] = {false};
        for (int i = 0; i < n_; ++i) {
            const Rec &r = recs_[i];
            if (!r.ble || !usable(r)) continue;
            for (int k = 0; k < r.values; ++k) {
                const Value &x = r.value[k];
                if (x.who != v.who || x.len != v.len) continue;
                for (int b = 0; b < kRun; ++b) varies[b] |= x.came[at + b] != run[b] || x.left[at + b] != run[b];
            }
        }
        for (const bool b : varies) if (!b) return false;
        return true;
    }

    // Whether two addresses sent these bytes at the same time.
    bool sentAtOnce(const Value &v, int at, const uint8_t *run) const {
        int16_t by[kRecsMax];
        int n = 0;
        for (int i = 0; i < n_; ++i) {
            const Rec &r = recs_[i];
            if (!r.ble || !usable(r) || !has(r, v, at, run)) continue;
            for (int k = 0; k < n; ++k) if (overlap(r, recs_[by[k]]) > 0) return true;
            by[n++] = (int16_t)i;
        }
        return false;
    }

    bool isCode(const Value &v, int at, const uint8_t *run) const { return v.who != kListed && changes(v, at, run) && !sentAtOnce(v, at, run); }

    bool atOnce(const Rec &a, const Rec &b) const { return overlap(a, b) > (int32_t)kAtOnceMs; }

    // One device can send one code from two addresses at once (Martin et al., PoPETs 2019). A run that a third address
    // sends at the same time belongs to the model.
    bool twins(const Rec &r, const Rec &q) const {
        for (int i = 0; i < r.values; ++i) for (int j = 0; j < q.values; ++j) {
            const Value &a = r.value[i], &b = q.value[j];
            if (a.who != b.who || a.len != b.len || a.who == kListed) continue;
            for (int at = 0; at + kRun <= held(a); ++at) {
                for (const uint8_t *run : {a.came + at, a.left + at}) {
                    if (memcmp(run, b.came + at, kRun) && memcmp(run, b.left + at, kRun)) continue;
                    bool third = false;
                    for (int k = 0; k < n_ && !third; ++k) {
                        const Rec &x = recs_[k];
                        third = &x != &r && &x != &q && x.ble && usable(x) && (atOnce(x, r) || atOnce(x, q)) && has(x, a, at, run);
                    }
                    if (!third && changes(a, at, run)) return true;
                }
            }
        }
        return false;
    }

    static bool endedWith(const Rec &q, const Value &v, int at) {
        for (int i = 0; i < q.values; ++i) {
            const Value &x = q.value[i];
            if (x.who == v.who && x.len == v.len && !memcmp(x.left + at, v.came + at, kRun)) return true;
        }
        return false;
    }

    // The last older address that ended with a code this one started with, -1 for none.
    int codeFrom(const Rec &r, int &field, int &place) const {
        int best = -1;
        for (int i = 0; i < r.values; ++i) {
            const Value &v = r.value[i];
            for (int at = 0; at + kRun <= held(v); ++at) {
                int found = best;
                for (int k = 0; k < n_; ++k) {
                    const Rec &q = recs_[k];
                    if (&q == &r || !q.ble || q.keeps || q.coded || q.same == r.same || !usable(q)) continue;
                    if ((int32_t)(r.firstMs - q.lastMs) < 0 || r.firstMs - q.lastMs > kCodeMs) continue;
                    if (found >= 0 && (int32_t)(q.lastMs - recs_[found].lastMs) <= 0) continue;
                    if (endedWith(q, v, at)) found = k;
                }
                if (found == best || !isCode(v, at, v.came + at)) continue;
                best = found;
                field = i;
                place = at;
            }
        }
        return best;
    }

    static float loudness(const int8_t *db, int n) {
        int8_t by[kNow] = {0};
        std::copy(db, db + n, by);
        int8_t *const middle = by + (n - 1) / 2;
        std::nth_element(by, middle, by + n, std::greater<int8_t>());
        const int least = *middle - kFalseDb;
        int sum = 0, count = 0;
        for (int i = 0; i < n; ++i) {
            if (db[i] < least) continue;
            sum += db[i];
            ++count;
        }
        return (float)sum / (float)count;
    }

    // Log odds, against a device not heard before, that the new address is what the old one changed to.
    static float handover(const Rec &old, const Rec &r) {
        const float gap = (float)(r.firstMs - old.lastMs) / 1000.0f;
        const float mine = fmaxf(0.1f, (float)(old.lastMs - old.firstMs) / 1000.0f / (float)(old.heard > 1 ? old.heard - 1 : 1));
        const float its = fmaxf(0.1f, (float)(r.earlyMs - r.firstMs) / 1000.0f / (float)(r.early > 1 ? r.early - 1 : 1));
        float off = 0, same = 0;
        int8_t last[kEnds] = {0};
        int n = 0;
        for (int i = 0; i < old.nEnd; ++i) if (old.lastMs - old.endMs[i] < kFadeMs) last[n++] = old.endDb[i];
        if (n && r.nStart) off = fabsf(loudness(last, n) - loudness(r.startDb, r.nStart));
        bool shared = false;
        for (int i = 0; i < r.values; ++i) for (int j = 0; j < old.values; ++j) {
            const Value &a = old.value[j], &b = r.value[i];
            if (a.who != b.who || a.len != b.len) continue;
            int equal = 0;
            for (int k = 0; k < held(a); ++k) equal += a.left[k] == b.came[k];
            shared = true;
            same = fmaxf(same, (float)equal / (float)held(a));
        }
        return -0.2402f + 0.0449f * gap - 0.4857f * logf(1 + gap) - 0.6536f * gap / (mine + its + 0.5f) - 0.2065f * off
             - 0.1282f * fminf(off, kCapDb) + 0.0424f * fabsf(logf(mine / its))
             + 1.1829f * fminf(5.0f, ((float)kEarlyMs / 1000.0f + gap) / (mine + 0.5f)) + 1.7800f * same - (shared ? 0.0f : 1.0858f);
    }

    Result join(const Rec &old, Rec &r, How how) {
        const uint32_t root = old.root, was = r.root, same = old.same, wasSame = r.same, chain = old.chain, wasChain = r.chain;
        const Rec &split = old.apart ? old : r;
        const uint32_t apart = split.apart, partedMs = split.partedMs, joined = old.joined;
        ++turn_;
        for (int i = 0; i < n_; ++i) {
            Rec &x = recs_[i];
            if (x.root == was && root != was) {
                x.root = root;
                x.joined = turn_;
            }
            if (how == CODE && x.same == wasSame) x.same = same;
            if (how == BESIDE || (x.chain != wasChain && x.chain != chain)) continue;
            x.chain = chain;
            x.apart = apart;
            x.partedMs = partedMs;
            x.joined = joined;
        }
        if (how != BESIDE) r.linked = turn_;
        return Result{true, how, root, was};
    }

    // Links an address to the last older one that sent its code. A guess that says otherwise is taken back, its own now and
    // that of another address in undone().
    Result proven(Rec &r) {
        int field = 0, place = 0;
        const int best = codeFrom(r, field, place);
        if (best < 0) return Result{};
        Rec &q = recs_[best];
        if (r.guess && r.from != q.id) return unlink(r);
        q.led = q.coded = q.again = r.known = true;
        r.from = q.id;
        r.field = (uint8_t)field;
        r.at = (uint8_t)place;
        r.guess = false;
        return join(q, r, CODE);
    }

    // Bytes count as a code once they were seen to change, and no longer once two addresses send them at once. Both can be
    // long after an address was decided. So a few addresses are looked at again each time.
    Result provenLate() {
        for (int looks = 0; n_ && looks < kLooks; ++looks) {
            again_ = (again_ + 1) % n_;
            Rec &r = recs_[again_];
            if (!r.ble || !r.placed) continue;
            if (r.known) {
                const int old = find(r.from);
                const Value &v = r.value[r.field];
                if (old < 0 || !sentAtOnce(v, r.at, v.came + r.at)) continue;
                recs_[old].coded = false;
                return unlink(r);
            }
            const Result res = proven(r);
            if (res.changed) return res;
        }
        return Result{};
    }

    // A new address is decided 11 s after it started, with every other change that competes with it.
    Result changedAddress(uint32_t now) {
        for (;;) {
            int at = -1;
            for (int i = 0; i < n_; ++i) {
                const Rec &r = recs_[i];
                if (!r.ble || r.placed || r.keeps || !usable(r) || now - r.firstMs < kSettledMs) continue;
                if (at < 0 || (int32_t)(r.firstMs - recs_[at].firstMs) < 0) at = i;
            }
            if (at < 0) return Result{};
            Rec &r = recs_[at];
            r.placed = true;
            const Result code = proven(r);
            if (code.changed) return code;
            const int best = handedOver(at);
            if (best < 0) continue;
            recs_[best].led = r.guess = true;
            r.from = recs_[best].id;
            return join(recs_[best], r, HANDOVER);
        }
    }

    // An address that is heard again did not change, so what was taken for its next address is another device. The same
    // goes for a guess once a code shows what the old address changed to.
    Result undone() {
        for (int i = 0; i < n_; ++i) if (recs_[i].loose) return takeOut(recs_[i].chain, recs_[i].root, false);
        for (int i = 0; i < n_; ++i) {
            Rec &q = recs_[i];
            if (!q.again) continue;
            bool any = false;
            for (int j = 0; j < n_; ++j) {
                Rec &r = recs_[j];
                if (r.from != q.id) continue;
                any = true;
                const bool back = atOnce(q, r);
                if (!back && !(r.guess && q.coded)) continue;
                if (r.known) q.coded = false;
                return unlink(r);
            }
            q.again = false;
            if (!any) q.led = q.coded = false;
        }
        return Result{};
    }

    // Takes a chain out of its group.
    Result takeOut(uint32_t chain, uint32_t was, bool forGood) {
        for (int i = 0; i < n_; ++i) {
            Rec &r = recs_[i];
            if (r.chain != chain) continue;
            r.root = chain;
            r.loose = false;
            r.joined = 0;
            if (!forGood) continue;
            r.apart = was;
            r.partedMs = passMs_;
        }
        return Result{true, NONE, chain, was};
    }

    // Takes back that an address changed to this one. It leaves with those it changed to and the signals it brought along.
    // What was decided with the two as one is decided again: what this one changed from, who follows the old address, and
    // the signals that were joined to them since.
    Result unlink(Rec &r) {
        const uint32_t first = r.id, was = r.root, mixed = r.chain, since = r.linked, same = r.known ? r.same : 0;
        const int old = find(r.from);
        if (old >= 0 && !recs_[old].coded) recs_[old].led = false;
        r.from = 0;
        r.guess = r.known = false;
        bool out[kRecsMax] = {false};
        for (bool more = true; more;) {
            more = false;
            for (int i = 0; i < n_; ++i) {
                if (out[i]) continue;
                bool with = recs_[i].id == first;
                for (int k = 0; k < n_ && !with; ++k) with = out[k] && recs_[i].from && recs_[i].from == recs_[k].id;
                out[i] = with;
                more |= with;
            }
        }
        for (int i = 0; i < n_; ++i) {
            Rec &x = recs_[i];
            if (x.apart == was || x.chain == mixed) x.apart = 0;
            if (out[i]) {
                forget(i, true);
                x.root = x.chain = first;
                x.joined = 0;
                if (same && x.same == same) x.same = first;
            } else if (x.root == was && x.chain != was && x.joined == since) {
                x.root = first;
            } else if (x.root == was && x.chain != was && x.joined > since) {
                x.loose = true;
            }
            if (&x == &r || (old >= 0 && x.ble && !x.from && follows(recs_[old], x))) x.placed = false;
        }
        return Result{true, NONE, first, was};
    }

    static bool follows(const Rec &q, const Rec &r) {
        const int32_t gap = (int32_t)(r.firstMs - q.lastMs);
        return gap >= 0 && gap <= (int32_t)kReachMs && q.ble && !q.keeps && !q.led && usable(q) && shareKind(q, r);
    }

    // Gathers every change that competes with this one, solves them together and returns the old address of this one.
    int handedOver(int at) {
        int olds = 0, news = 0;
        new_[news++] = at;
        for (int done = 0, from = 0; done < news || from < olds;) {
            if (done < news) {
                const Rec &r = recs_[new_[done++]];
                for (int i = 0; i < n_ && olds < kEdges; ++i) {
                    if (listed(old_, olds, i) || &recs_[i] == &r || !follows(recs_[i], r)) continue;
                    old_[olds++] = i;
                }
            } else {
                const Rec &q = recs_[old_[from++]];
                for (int i = 0; i < n_ && news < kEdges; ++i) {
                    const Rec &r = recs_[i];
                    if (listed(new_, news, i) || &q == &r || !r.ble || r.placed || r.keeps || !usable(r) || !follows(q, r)) continue;
                    new_[news++] = i;
                }
            }
        }
        if (!olds) return -1;
        for (int i = 0; i < olds; ++i) for (int j = 0; j < news + olds; ++j) {
            cost_[i][j] = j < news ? kNever : 0.0f;
            if (j >= news || old_[i] == new_[j]) continue;
            const Rec &q = recs_[old_[i]], &r = recs_[new_[j]];
            if (!follows(q, r)) continue;
            const float odds = handover(q, r);
            if (odds > 0) cost_[i][j] = -odds;
        }
        const int row = assign(olds, news + olds, 0);
        return row >= 0 && cost_[row][0] < 0 ? old_[row] : -1;
    }

    static bool listed(const int *list, int n, int what) {
        for (int i = 0; i < n; ++i) if (list[i] == what) return true;
        return false;
    }

    // The cheapest way to give every row of cost_ a column of its own. Returns the row that got column `want`.
    int assign(int rows, int cols, int want) const {
        float u[kEdges + 1] = {0}, v[2 * kEdges + 1] = {0}, low[2 * kEdges + 1];
        int owner[2 * kEdges + 1] = {0}, way[2 * kEdges + 1] = {0};
        bool used[2 * kEdges + 1];
        for (int i = 1; i <= rows; ++i) {
            owner[0] = i;
            int at = 0;
            for (int j = 0; j <= cols; ++j) {
                low[j] = INFINITY;
                used[j] = false;
            }
            while (owner[at]) {
                used[at] = true;
                const int row = owner[at];
                float least = INFINITY;
                int to = 0;
                for (int j = 1; j <= cols; ++j) {
                    if (used[j]) continue;
                    const float c = cost_[row - 1][j - 1] - u[row] - v[j];
                    if (c < low[j]) {
                        low[j] = c;
                        way[j] = at;
                    }
                    if (low[j] < least) {
                        least = low[j];
                        to = j;
                    }
                }
                for (int j = 0; j <= cols; ++j) {
                    if (used[j]) {
                        u[owner[j]] += least;
                        v[j] -= least;
                    } else {
                        low[j] -= least;
                    }
                }
                at = to;
            }
            while (at) {
                owner[at] = owner[way[at]];
                at = way[at];
            }
        }
        return owner[want + 1] - 1;
    }

    // One chain is one address and those it changed from or to. Its strength is the mean of theirs in each window. When
    // there are more than fit, the ones heard last count.
    void gatherChains(uint32_t now) {
        chains_ = 0;
        const uint32_t last = (now - beganMs_) / kWindowMs + 1;
        int16_t order[kRecsMax];
        for (int i = 0; i < n_; ++i) {
            order[i] = (int16_t)i;
            next_[i] = -1;
        }
        std::sort(order, order + n_, [&](int16_t a, int16_t b) { return recs_[a].lastMs - beganMs_ > recs_[b].lastMs - beganMs_; });
        for (int at = 0; at < n_; ++at) {
            const int i = order[at];
            const Rec &r = recs_[i];
            if (!r.ble || !usable(r) || last - r.window >= (uint32_t)kWindows) continue;
            int c = 0;
            while (c < chains_ && recs_[first_[c]].chain != r.chain) ++c;
            if (c == chains_) {
                if (chains_ == kChains) continue;
                ++chains_;
                first_[c] = -1;
                memset(on_[c], 0, sizeof(on_[c]));
            }
            next_[i] = first_[c];
            first_[c] = i;
        }
        for (int c = 0; c < chains_; ++c) {
            for (int k = 0; k < kWindows; ++k) {
                int32_t sum = 0;
                int n = 0;
                for (int i = first_[c]; i >= 0; i = next_[i]) {
                    if (!recs_[i].levelAt[k] || last - recs_[i].levelAt[k] >= (uint32_t)kWindows) continue;
                    sum += recs_[i].level[k];
                    ++n;
                }
                if (!n) continue;
                db_[c][k] = (int16_t)(sum / n);
                on_[c][k / 32] |= 1u << (k % 32);
            }
        }
        for (int a = 0; a < chains_; ++a) {
            near_[a] = 0;
            for (int b = 0; b < chains_; ++b) near_[a] = (uint8_t)(near_[a] + (a != b && together(a, b) > 0));
        }
    }

    int together(int a, int b) const {
        int n = 0;
        for (int k = 0; k < kMask; ++k) n += __builtin_popcount(on_[a][k] & on_[b][k]);
        return n;
    }

    // How far apart two chains are in dB, kNoWord when they were never heard in one window. The odds from strength alone go
    // into odds_[a][b] and the distance into odds_[b][a], where a > b.
    void compare(int a, int b) {
        const int both = together(a, b);
        if (!both) {
            odds_[a][b] = odds_[b][a] = kNoWord;
            return;
        }
        const float n = (float)both;
        float x = 0, z = 0, xx = 0, zz = 0, xz = 0;
        for (int k = 0; k < kWindows; ++k) {
            if (!(on_[a][k / 32] & on_[b][k / 32] & (1u << (k % 32)))) continue;
            const float p = (float)db_[a][k] / 16.0f, q = (float)db_[b][k] / 16.0f;
            x += p / n;
            z += q / n;
            xx += p * p / n;
            zz += q * q / n;
            xz += p * q / n;
        }
        const float off = fabsf(x - z), vx = fmaxf(xx - x * x, 0.0f), vz = fmaxf(zz - z * z, 0.0f), cov = xz - x * z;
        const float spread = sqrtf(fmaxf(vx + vz - 2 * cov, 0.0f));
        const float follow = vx > 0.01f && vz > 0.01f ? cov / sqrtf(vx * vz) : 0.0f;
        const int mine = together(a, a), its = together(b, b);
        odds_[b][a] = hypotf(off, spread);
        odds_[a][b] = 0.8396f + 0.1873f * off - 2.1199f * fminf(off, kCapDb) - 0.6044f * spread - 0.0053f * sqrtf(fminf(vx, vz))
                    + 0.0469f * follow * sqrtf(n) - 0.2741f * n / (float)(mine + its - both) - 0.1736f * logf(n)
                    + 5.6862f * n / (float)(mine < its ? mine : its) - logf((float)(near_[a] > near_[b] ? near_[a] : near_[b]));
    }

    int rivals(int a, int b, float close) const {
        int n = 0;
        const uint32_t mine = recs_[first_[a]].root, its = recs_[first_[b]].root;
        for (int c = 0; c < chains_; ++c) {
            if (c == a || c == b || (c > a ? odds_[a][c] : odds_[c][a]) >= close || first_[c] < 0) continue;
            const Rec &r = recs_[first_[c]];
            n += (r.placed || r.keeps) && r.root != mine && r.root != its;
        }
        return n;
    }

    // Log odds that two chains are one device, from the odds of their strength.
    float beside(int a, int b, uint32_t now) const {
        float odds = odds_[a][b];
        if (odds >= kNoWord) return odds;
        if (recs_[first_[a]].keeps && recs_[first_[b]].keeps) return -kNoWord;
        if (odds + 2 * kEdgeOdds + kKinOdds <= 0) return odds;
        int edges = 0;
        bool kin = false, clash = false, strangers = false, twin = false, open = false;
        for (int i = first_[a]; i >= 0; i = next_[i]) {
            const Rec &r = recs_[i];
            bool starts = false, stops = false;
            for (int j = first_[b]; j >= 0; j = next_[j]) {
                const Rec &q = recs_[j];
                starts |= r.firstMs - beganMs_ > kSceneMs && labs((long)(int32_t)(r.firstMs - q.firstMs)) <= (long)kNearMs;
                stops |= (int32_t)(now - r.lastMs) > (int32_t)kStoppedMs && labs((long)(int32_t)(r.lastMs - q.lastMs)) <= (long)kNearMs;
                kin |= shareKind(r, q);
                clash |= companyClash(r, q);
                open |= shareCompany(r, q);
                if (!strangers && atOnce(r, q)) (twins(r, q) ? twin : strangers) = true;
            }
            edges += starts + stops;
        }
        if (kin && (strangers || !twin)) odds += kKinOdds - (strangers ? 14.7151f : 0.0f);
        if (clash && !open) odds -= 8.0433f;
        const float close = odds_[b][a] + kRivalDb;
        const int one = rivals(a, b, close), two = rivals(b, a, close);
        return odds + kEdgeOdds * (float)(edges < 2 ? edges : 2) - 1.7388f * logf(1.0f + (float)(one > two ? one : two));
    }

    // The least of the odds between the chains of two groups. A pair never heard together says nothing.
    float between(uint32_t one, uint32_t two) const {
        float least = kNoWord;
        for (int a = 0; a < chains_; ++a) {
            if (first_[a] < 0) continue;
            const uint32_t root = recs_[first_[a]].root;
            if (root != one && root != two) continue;
            for (int b = 0; b < a; ++b) {
                if (first_[b] < 0) continue;
                const uint32_t other = recs_[first_[b]].root;
                if (other != root && (other == one || other == two) && odds_[a][b] < least) least = odds_[a][b];
            }
        }
        return least;
    }

    // What looked like one device for a minute can turn out to be two. The younger chain of the least likely pair leaves,
    // but never the one that the group is named after. It only joins this way again once both changed address together.
    Result parted() {
        float worst = 0;
        int out = -1;
        for (int a = 1; a < chains_; ++a) {
            for (int b = 0; b < a; ++b) {
                if (first_[a] < 0 || first_[b] < 0) continue;
                const Rec &x = recs_[first_[a]], &y = recs_[first_[b]];
                if (x.root != y.root || x.chain == y.chain || odds_[a][b] >= worst) continue;
                worst = odds_[a][b];
                out = x.chain == x.root ? b : y.chain == y.root ? a : born(a) > born(b) ? a : b;
            }
        }
        if (out < 0) return Result{};
        return takeOut(recs_[first_[out]].chain, recs_[first_[out]].root, true);
    }

    static bool changedSince(const Rec &r) { return r.from && (!r.apart || (int32_t)(r.firstMs - r.partedMs) > 0); }

    bool changedTogether(int a, int b) const {
        for (int i = first_[a]; i >= 0; i = next_[i]) {
            if (!changedSince(recs_[i])) continue;
            for (int j = first_[b]; j >= 0; j = next_[j]) {
                if (changedSince(recs_[j]) && labs((long)(int32_t)(recs_[i].firstMs - recs_[j].firstMs)) <= (long)kNearMs) return true;
            }
        }
        return false;
    }

    // When the chain was first heard, in ms since the scan began.
    int32_t born(int chain) const {
        int32_t at = INT32_MAX;
        for (int i = first_[chain]; i >= 0; i = next_[i]) {
            const int32_t t = (int32_t)(recs_[i].firstMs - beganMs_);
            if (t < at) at = t;
        }
        return at;
    }

    // Joins the likeliest two groups, and only while no chain of one is likelier than not a stranger to the other. The
    // odds are worked out a few hundred pairs at a time, so that the main loop is never held up.
    Result sideBySide(uint32_t now) {
        if (row_ < 0) {
            if (now - sideMs_ < kWindowMs) return Result{};
            sideMs_ = now;
            passMs_ = now;
            row_ = 1;
            compared_ = false;
            gatherChains(now);
        }
        if (row_ < chains_) {
            for (int pairs = 0; row_ < chains_ && pairs < kPairsAtOnce; pairs += row_, ++row_) {
                for (int b = 0; b < row_; ++b) {
                    if (compared_) odds_[row_][b] = beside(row_, b, passMs_);
                    else compare(row_, b);
                }
            }
            if (row_ == chains_ && !compared_) {
                compared_ = true;
                row_ = 1;
            }
            if (row_ < chains_) return Result{};
        }
        const Result split = parted();
        if (split.changed) return split;
        float best = kBesideOdds;
        int one = -1, two = -1;
        for (int a = 1; a < chains_; ++a) {
            for (int b = 0; b < a; ++b) {
                const float odds = odds_[a][b];
                if (odds <= best || odds >= kNoWord || together(a, b) < kTogetherWindows) continue;
                if ((recs_[first_[a]].apart || recs_[first_[b]].apart) && !changedTogether(a, b)) continue;
                const uint32_t x = recs_[first_[a]].root, y = recs_[first_[b]].root;
                if (x == y || between(x, y) <= kBesideOdds) continue;
                best = odds;
                one = first_[a];
                two = first_[b];
            }
        }
        if (one < 0) {
            row_ = -1;
            return Result{};
        }
        if ((int32_t)(firstOf(recs_[one].root) - firstOf(recs_[two].root)) > 0) {
            const int swap = one;
            one = two;
            two = swap;
        }
        return join(recs_[one], recs_[two], BESIDE);
    }

    uint32_t firstOf(uint32_t root) const {
        uint32_t at = UINT32_MAX;
        for (int i = 0; i < n_; ++i) if (recs_[i].root == root && recs_[i].firstMs - beganMs_ < at) at = recs_[i].firstMs - beganMs_;
        return at;
    }

    void hearWifi(Rec &r, const Obs &o) {
        if (!o.data || o.len < 24) return;
        const uint16_t seq = (uint16_t)((o.data[22] | (o.data[23] << 8)) >> 4);
        if (r.frames == 1) r.seqIn = seq;
        r.seqOut = seq;
        const bool probe = (o.data[0] & 0xFC) == 0x40;
        uint32_t layout = fnv(o.data, 1), tmpl = layout;
        uint16_t part[kParts];
        uint8_t parts = 0;
        int sent = o.ch;
        for (size_t at = 24; probe && at + 2 <= o.len && at + 2 + o.data[at + 1] <= o.len; at += 2u + o.data[at + 1]) {
            const uint8_t *e = o.data + at;
            const bool changing = e[0] == 0 || e[0] == 3;
            layout = fnv(e, 1, layout);
            if (e[0] == 221) layout = fnv(e + 2, e[1] < 4 ? e[1] : 4, layout);
            tmpl = fnv(e, 1, tmpl);
            if (!changing) tmpl = fnv(e + 1, 1u + e[1], tmpl);
            keepPart(part, parts, (uint16_t)fnv(e, changing ? 1 : 2u + e[1]));
            if (e[0] == 3 && e[1] == 1 && o.ch) sent = e[2];
        }
        if (parts > r.parts || !r.layout) {
            r.parts = parts;
            memcpy(r.part, part, parts * sizeof(part[0]));
            r.layout = layout;
            r.tmpl = tmpl;
        }
        const int apart = sent > o.ch ? sent - o.ch : o.ch - sent;
        if (r.strengths < kStrengths) {
            r.off[r.strengths] = (uint8_t)(apart < kOffs ? apart : kOffs - 1);
            r.strength[r.strengths++] = o.rssi;
        }
        if (r.phone < 0) return;
        phone_[r.phone].lastMs = o.ms;
        phone_[r.phone].seq = seq;
    }

    // Sorted, each one once.
    static void keepPart(uint16_t *part, uint8_t &n, uint16_t what) {
        int i = n;
        while (i && part[i - 1] > what) --i;
        if ((i && part[i - 1] == what) || n == kParts) return;
        memmove(part + i + 1, part + i, (size_t)(n - i) * sizeof(part[0]));
        part[i] = what;
        ++n;
    }

    // The share of elements that two signatures have in common.
    static float alike(const uint16_t *a, int na, const uint16_t *b, int nb) {
        int same = 0;
        for (int i = 0, j = 0; i < na && j < nb;) {
            if (a[i] == b[j]) ++same;
            const bool ahead = a[i] <= b[j], behind = b[j] <= a[i];
            i += ahead;
            j += behind;
        }
        return na + nb - same > 0 ? (float)same / (float)(na + nb - same) : 0.0f;
    }

    static Search searchOf(const Rec &r) {
        Search q{};
        q.firstMs = r.firstMs;
        q.lastMs = r.lastMs;
        q.layout = r.layout;
        q.tmpl = r.tmpl;
        q.seqIn = r.seqIn;
        q.seqOut = r.seqOut;
        q.parts = r.parts;
        memcpy(q.part, r.part, sizeof(q.part));
        for (int off = 0; off < kOffs && q.heard < kHeard; ++off) {
            int8_t got[kStrengths];
            int n = 0;
            for (int i = 0; i < r.strengths; ++i) if (r.off[i] == off) got[n++] = r.strength[i];
            if (!n) continue;
            std::sort(got, got + n);
            q.off[q.heard] = (uint8_t)off;
            q.frames[q.heard] = (uint8_t)n;
            q.level[q.heard++] = (int16_t)(got[(n - 1) / 2] + got[n / 2]);
        }
        return q;
    }

    static bool inSet(const uint32_t *set, int n, uint32_t what) {
        for (int i = 0; i < n; ++i) if (set[i] == what) return true;
        return false;
    }

    static float drift(uint32_t from, uint32_t to) {
        const int32_t since = (int32_t)(to - from);
        return since > 0 ? fminf(100.0f, 0.1f * (float)since / 1000.0f) : 0.0f;
    }

    // Takes one more search into what is known about a phone.
    static void learn(Phone &p, const Search &q, bool first) {
        if (!first) {
            const int ahead = (q.seqIn - p.seq) & 0x0FFF;
            ++p.changes;
            p.carried = (uint16_t)(p.carried + (ahead > 0 && ahead <= kCarry));
        }
        if (!inSet(p.layout, p.layouts, q.layout) && p.layouts < kSets) p.layout[p.layouts++] = q.layout;
        if (!inSet(p.tmpl, p.tmpls, q.tmpl) && p.tmpls < kSets) {
            p.parts[p.tmpls] = q.parts;
            memcpy(p.part[p.tmpls], q.part, sizeof(q.part));
            p.tmpl[p.tmpls++] = q.tmpl;
        }
        if (first || (int32_t)(q.lastMs - p.lastMs) > 0) p.lastMs = q.lastMs;
        p.seq = q.seqOut;
        for (int i = 0; i < q.heard; ++i) {
            const int off = q.off[i];
            const float db = (float)q.level[i] / 2.0f, wide = 4.0f / (float)q.frames[i] + 1.0f;
            if (p.heard[off]) {
                const float mine = p.spread[off] + 4.0f + drift(p.levelMs[off], q.firstMs), k = mine / (mine + wide + 4.0f);
                p.level[off] += k * (db - p.level[off]);
                p.spread[off] = (1 - k) * mine;
            } else {
                p.level[off] = db;
                p.spread[off] = wide;
                p.heard[off] = true;
            }
            p.levelMs[off] = q.lastMs;
        }
    }

    static bool canBe(const Phone &p, const Search &q) {
        const int32_t since = (int32_t)(q.firstMs - p.lastMs);
        return since >= -(int32_t)kSearchLapMs && since <= (int32_t)kBackMs;
    }

    // Log odds, against a device not heard before, that this phone is the one that searched.
    static float searches(const Phone &p, const Search &q, float share) {
        const int32_t since = (int32_t)(q.firstMs - p.lastMs);
        const float gap = since > 0 ? (float)since / 1000.0f : 0.0f, waited = logf(gap + 1);
        const int ahead = (q.seqIn - p.seq) & 0x0FFF;
        float odds = -6.0965f - 0.8704f * waited + 0.1398f * waited * waited + (gap < 0.2f ? 2.2615f : 0.0f), like = 1.0f;
        if (inSet(p.tmpl, p.tmpls, q.tmpl)) {
            odds += -2.2979f - 0.6304f * logf(share > 0.02f ? share : 0.02f);
        } else {
            like = 0.0f;
            for (int i = 0; i < p.tmpls; ++i) like = fmaxf(like, alike(p.part[i], p.parts[i], q.part, q.parts));
        }
        odds += 12.3876f * like;
        if (inSet(p.layout, p.layouts, q.layout)) odds += 0.2183f;
        if (ahead > 0 && ahead <= 256) odds += ahead <= 4 ? -1.2352f : ahead <= 16 ? 2.8690f : ahead <= 64 ? -0.3496f : 0.6405f;
        if (ahead > 0 && ahead <= kCarry) odds += 4.6873f * ((float)p.carried + 0.23f) / (float)(p.changes + 1);
        float off = 0, weight = 0;
        for (int i = 0; i < q.heard; ++i) {
            const int at = q.off[i];
            if (!p.heard[at]) continue;
            const float wide = p.spread[at] + 4.0f / (float)q.frames[i] + 5.0f + drift(p.levelMs[at], q.firstMs);
            off += fabsf((float)q.level[i] / 2.0f - p.level[at]) / wide;
            weight += 1.0f / wide;
        }
        if (weight <= 0) return odds - 2.8994f;
        off /= weight;
        return odds - 0.0490f * off - 0.1420f * fminf(off, kCapDb) - 0.3209f * off * sqrtf(weight);
    }

    // Each address is placed once its search is over, or after 5 s, oldest first.
    Result searched(uint32_t now) {
        for (;;) {
            int at = -1;
            for (int i = 0; i < n_; ++i) {
                const Rec &r = recs_[i];
                if (r.ble || r.placed || (now - r.lastMs < kSearchOverMs && now - r.firstMs < kSearchLongMs)) continue;
                if (at < 0 || (int32_t)(r.firstMs - recs_[at].firstMs) < 0) at = i;
            }
            if (at < 0) return Result{};
            Rec &r = recs_[at];
            r.placed = true;
            if (r.keeps) continue;
            const Search q = searchOf(r);
            int with = 0;
            for (int i = 0; i < phones_; ++i) with += inSet(phone_[i].tmpl, phone_[i].tmpls, q.tmpl);
            float best = kSearchOdds;
            int found = -1;
            for (int i = 0; i < phones_; ++i) {
                const Phone &p = phone_[i];
                if (!canBe(p, q)) continue;
                const int others = with - inSet(p.tmpl, p.tmpls, q.tmpl);
                const float odds = searches(p, q, (float)others / (float)(phones_ > 1 ? phones_ - 1 : 1));
                if (odds <= best) continue;
                best = odds;
                found = i;
            }
            const bool first = found < 0;
            if (first) found = freshPhone(r);
            Phone &p = phone_[found];
            learn(p, q, first);
            r.phone = (int16_t)found;
            if (first) continue;
            r.root = p.root;
            return Result{true, SEARCH, p.root, r.id};
        }
    }

    int freshPhone(const Rec &r) {
        int i = phones_;
        if (phones_ < kPhones) {
            ++phones_;
        } else {
            i = 0;
            for (int k = 1; k < phones_; ++k) if ((int32_t)(phone_[k].lastMs - phone_[i].lastMs) < 0) i = k;
            for (int k = 0; k < n_; ++k) if (recs_[k].phone == i) recs_[k].phone = -1;
        }
        phone_[i] = Phone{};
        phone_[i].root = r.root;
        return i;
    }
};

}  // namespace maclink
