// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include "FreeRTOS.h"

inline SemaphoreHandle_t xSemaphoreCreateMutex() { return new HostSemaphore{{}, {}, 1, 1}; }
inline SemaphoreHandle_t xSemaphoreCreateBinary() { return new HostSemaphore{{}, {}, 0, 1}; }

inline BaseType_t xSemaphoreTake(SemaphoreHandle_t s, TickType_t ticks) {
    std::unique_lock<std::mutex> lk(s->m);
    if (ticks == portMAX_DELAY) {
        s->cv.wait(lk, [s] { return s->count > 0; });
    } else if (!s->cv.wait_for(lk, std::chrono::milliseconds(ticks), [s] { return s->count > 0; })) {
        return pdFALSE;
    }
    s->count--;
    return pdTRUE;
}

inline BaseType_t xSemaphoreGive(SemaphoreHandle_t s) {
    {
        std::lock_guard<std::mutex> lk(s->m);
        if (s->count >= s->max) return pdFALSE;
        s->count++;
    }
    s->cv.notify_one();
    return pdTRUE;
}
