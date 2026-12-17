// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>

class String : public std::string {
public:
    String() = default;
    String(const char *s) : std::string(s) {}
    String(const std::string &s) : std::string(s) {}
};

#define SERIAL_8N1 0x800001c
