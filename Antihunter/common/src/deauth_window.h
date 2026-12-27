// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once

#include <cstddef>
#include <cstdint>

#include "psram_table.h"

template <uint32_t WindowMs>
class DeauthWindow {
    static constexpr uint32_t kStepMs = 500;
    static constexpr uint32_t kSteps = WindowMs / kStepMs + 1;
    static_assert(WindowMs % kStepMs == 0 && kSteps <= UINT16_MAX, "window must be whole steps");

    struct Counts {
        uint32_t headMs;
        uint16_t head;
        uint16_t n[kSteps];
    };

public:
    static constexpr size_t kMaxTargets = 8192;

    uint32_t note(uint64_t target, uint32_t now) {
        if (table_.size() >= kMaxTargets && !table_.find(target)) table_.shed(now);
        bool isNew = false;
        auto *e = table_.upsert(target, now, &isNew);
        if (!e) return 1;
        Counts &c = e->val;
        if (isNew) c.headMs = now;
        const uint32_t steps = (now - c.headMs) / kStepMs;
        for (uint32_t i = 0; i < steps && i < kSteps; i++) {
            c.head = (uint16_t)((c.head + 1) % kSteps);
            c.n[c.head] = 0;
        }
        c.headMs += steps * kStepMs;
        if (c.n[c.head] < UINT16_MAX) c.n[c.head]++;
        uint32_t total = 0;
        for (const uint16_t v : c.n) total += v;
        return total;
    }

    void sweep(uint32_t now) {
        if (now - sweptMs_ <= WindowMs) return;
        sweptMs_ = now;
        table_.eraseOlderThan(now, WindowMs);
    }

    size_t size() const { return table_.size(); }
    uint32_t unstored() const { return table_.allocFailures(); }
    void clear() { table_.clear(); }

private:
    PsramTable<Counts> table_;
    uint32_t sweptMs_ = 0;
};
