// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "cache_heap.h"

// Fixed-size cuckoo filter in the PSRAM cache region: 64-bit key membership in constant memory, 16-bit fingerprints (~0.01% false positive near capacity), no false negatives.
class CuckooFilter {
public:
    static constexpr uint32_t kSlots = 4;
    static constexpr uint32_t kMaxKicks = 500;

    CuckooFilter() = default;
    CuckooFilter(const CuckooFilter &) = delete;
    CuckooFilter &operator=(const CuckooFilter &) = delete;
    ~CuckooFilter() { cacheHeapRelease(table_); }

    bool reserve(uint32_t buckets) {
        if (buckets_) return true;
        uint32_t b = 1;
        while (b < buckets) b <<= 1;
        void *p = cacheHeapAlloc((size_t)b * kSlots * sizeof(uint16_t));
        if (!p) return false;
        table_ = static_cast<uint16_t *>(p);
        memset(table_, 0, (size_t)b * kSlots * sizeof(uint16_t));
        buckets_ = b;
        mask_ = b - 1;
        count_ = 0;
        return true;
    }

    void clear() {
        if (table_) memset(table_, 0, (size_t)buckets_ * kSlots * sizeof(uint16_t));
        count_ = 0;
    }

    size_t count() const { return count_; }
    size_t bytes() const { return (size_t)buckets_ * kSlots * sizeof(uint16_t); }

    bool contains(uint64_t key) const {
        if (!table_) return false;
        const uint16_t fp = fingerprint(key);
        const uint32_t i1 = index1(key);
        const uint32_t i2 = alt(i1, fp);
        return hasFp(i1, fp) || hasFp(i2, fp);
    }

    // Inserts key if absent; true if newly added, false if already present or on a rare table-full failure (counted as present so it is not recounted).
    bool insertIfNew(uint64_t key) {
        if (!table_) return false;
        if (contains(key)) return false;
        uint16_t fp = fingerprint(key);
        uint32_t i = index1(key);
        if (addTo(i, fp) || addTo(alt(i, fp), fp)) { count_++; return true; }
        uint32_t rng = (uint32_t)mix(key) | 1u;
        for (uint32_t n = 0; n < kMaxKicks; n++) {
            const uint32_t slot = rng & (kSlots - 1);
            rng = rng * 1664525u + 1013904223u;
            uint16_t *cell = &table_[(size_t)i * kSlots + slot];
            const uint16_t evicted = *cell;
            *cell = fp;
            fp = evicted;
            i = alt(i, fp);
            if (addTo(i, fp)) { count_++; return true; }
        }
        return false;
    }

private:
    static uint64_t mix(uint64_t k) {
        k ^= k >> 33;
        k *= 0xff51afd7ed558ccdULL;
        k ^= k >> 33;
        k *= 0xc4ceb9fe1a85ec53ULL;
        k ^= k >> 33;
        return k;
    }
    static uint16_t fingerprint(uint64_t key) {
        const uint16_t f = (uint16_t)(mix(key) >> 48);
        return f ? f : 1;
    }
    uint32_t index1(uint64_t key) const { return (uint32_t)(mix(key)) & mask_; }
    uint32_t alt(uint32_t i, uint16_t fp) const { return (i ^ (uint32_t)(mix(fp) & mask_)) & mask_; }
    bool hasFp(uint32_t i, uint16_t fp) const {
        const uint16_t *b = &table_[(size_t)i * kSlots];
        for (uint32_t s = 0; s < kSlots; s++) if (b[s] == fp) return true;
        return false;
    }
    bool addTo(uint32_t i, uint16_t fp) {
        uint16_t *b = &table_[(size_t)i * kSlots];
        for (uint32_t s = 0; s < kSlots; s++) if (b[s] == 0) { b[s] = fp; return true; }
        return false;
    }

    uint16_t *table_ = nullptr;
    uint32_t buckets_ = 0;
    uint32_t mask_ = 0;
    size_t count_ = 0;
};
