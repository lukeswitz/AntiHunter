// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include "FreeRTOS.h"

inline BaseType_t xTaskCreatePinnedToCore(TaskFunction_t fn, const char *, uint32_t, void *arg, int, TaskHandle_t *h,
                                          int) {
    std::thread(fn, arg).detach();
    if (h) *h = reinterpret_cast<TaskHandle_t>(1);
    return pdPASS;
}

inline void vTaskDelay(TickType_t ticks) { std::this_thread::sleep_for(std::chrono::milliseconds(ticks)); }
