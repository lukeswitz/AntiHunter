// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once

#include <cstddef>
#include <cstdint>

// Reads a MAC from the first len characters of s: any separators, exactly 12 hex digits.
inline bool parseMacHex(const char *s, size_t len, uint8_t out[6])
{
    uint8_t nib[12];
    size_t n = 0;
    for (size_t i = 0; i < len; ++i) {
        const char c = s[i];
        int v;
        if (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
        else continue;
        if (n == 12) return false;
        nib[n++] = (uint8_t)v;
    }
    if (n != 12) return false;
    for (int i = 0; i < 6; i++) out[i] = (uint8_t)((nib[i * 2] << 4) | nib[i * 2 + 1]);
    return true;
}
