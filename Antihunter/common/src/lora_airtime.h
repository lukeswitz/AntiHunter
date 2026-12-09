// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include <stdint.h>

inline uint32_t loraAirtimeMs(uint32_t payloadBytes, uint8_t sf, uint32_t bwHz, uint8_t cr, uint16_t preamble) {
    if (sf < 5 || sf > 12 || bwHz == 0 || cr < 5 || cr > 8) return 0;
    const uint32_t tsymUs = (uint32_t)(((uint64_t)1000000u << sf) / bwHz);
    const int de = tsymUs > 16000 ? 1 : 0;
    const int32_t num = 8 * (int32_t)payloadBytes - 4 * sf + 28 + 16;
    const int32_t den = 4 * (sf - 2 * de);
    const int32_t blocks = num > 0 ? (num + den - 1) / den : 0;
    const uint32_t symbols = 8 + (uint32_t)blocks * cr;
    const uint32_t preUs = (uint32_t)(((uint64_t)(preamble * 4 + 17) * tsymUs) / 4);
    return (preUs + symbols * tsymUs + 999) / 1000;
}

constexpr uint8_t kLongFastSf = 11;
constexpr uint32_t kLongFastBwHz = 250000;
constexpr uint8_t kLongFastCr = 5;
constexpr uint16_t kLongFastPreamble = 16;
constexpr uint32_t kMeshtasticOverhead = 21;
