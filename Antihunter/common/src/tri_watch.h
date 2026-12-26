// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include <stdint.h>

struct TriWatch {
    static constexpr uint32_t STOPPED_MS = 30000;
    static constexpr uint32_t WAITING_MS = 60000;

    bool idle{};
    uint32_t since{};
    uint32_t run{};

    bool stale(bool active, bool working, bool stopped, uint32_t runStart, uint32_t now) {
        if (!active || working) {
            idle = false;
            return false;
        }
        if (!idle || run != runStart) {
            idle = true;
            since = now;
            run = runStart;
        }
        return now - since >= (stopped ? STOPPED_MS : WAITING_MS);
    }
};
