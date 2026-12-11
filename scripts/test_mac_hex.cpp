// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "mac_hex.h"

static int failures = 0;
#define CHECK(c) do { if (!(c)) { std::printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); failures++; } } while (0)

static bool parseOld(const std::string &in, uint8_t out[6])
{
    std::string t;
    for (char c : in)
        if (isxdigit((int)c)) t += (char)toupper(c);
    if (t.size() != 12) return false;
    for (int i = 0; i < 6; i++) out[i] = (uint8_t)strtoul(t.substr(i * 2, 2).c_str(), nullptr, 16);
    return true;
}

static void same(const std::string &s)
{
    uint8_t a[6] = {0}, b[6] = {0};
    const bool ra = parseOld(s, a), rb = parseMacHex(s.c_str(), s.size(), b);
    CHECK(ra == rb);
    if (ra && rb) CHECK(memcmp(a, b, 6) == 0);
}

int main()
{
    uint8_t m[6];
    CHECK(parseMacHex("AA:bb:0C:d1:E2:3f", 17, m));
    CHECK(m[0] == 0xAA && m[1] == 0xBB && m[2] == 0x0C && m[3] == 0xD1 && m[4] == 0xE2 && m[5] == 0x3F);
    CHECK(!parseMacHex("AA:BB:CC:DD:EE", 14, m));
    CHECK(!parseMacHex("AA:BB:CC:DD:EE:FF:00", 20, m));
    CHECK(!parseMacHex("", 0, m));
    const char rec[18] = {'0', '1', ':', '2', '3', ':', '4', '5', ':', '6', '7', ':', '8', '9', ':', 'a', 'b', '\0'};
    CHECK(parseMacHex(rec, strnlen(rec, 18), m) && m[5] == 0xAB);

    const char *cases[] = {"AA:BB:CC:DD:EE:FF", "aabbccddeeff", "AA-BB-CC-DD-EE-FF", "zzAA:BB:CC:DD:EE:FFzz",
                           "AA:BB:CC:DD:EE:F", "AA:BB:CC:DD:EE:FF0", "g0:11:22:33:44:55", ""};
    for (const char *c : cases) same(c);
    srand(7);
    const char alphabet[] = "0123456789abcdefABCDEFxyz:- ";
    for (int i = 0; i < 20000; i++) {
        std::string s;
        const int len = rand() % 24;
        for (int j = 0; j < len; j++) s += alphabet[rand() % (sizeof(alphabet) - 1)];
        same(s);
    }
    if (failures) {
        std::printf("mac_hex: %d failure(s)\n", failures);
        return 1;
    }
    std::printf("mac_hex: all tests passed\n");
    return 0;
}
