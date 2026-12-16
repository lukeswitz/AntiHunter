// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#include "shared_text.h"

#include <atomic>
#include <cstdio>
#include <string>
#include <thread>

#ifdef OLD_PLAIN_TEXT
static std::string g_text = "AH01";
static std::string readText() { return g_text; }
static void writeText(const std::string &s) { g_text = s; }
#else
static SharedTextT<std::string> g_text("AH01");
static std::string readText() { return g_text.get(); }
static void writeText(const std::string &s) { g_text = s; }
#endif

int main() {
    const std::string a = "AH01";
    const std::string b = "NODE-WITH-A-LONGER-NAME-THAT-FORCES-A-HEAP-BUFFER";
    std::atomic<bool> stop{false};
    std::atomic<long> reads{0}, bad{0};
    std::thread reader([&] {
        while (!stop.load()) {
            const std::string s = readText() + ": STATUS";
            if (s != a + ": STATUS" && s != b + ": STATUS") bad++;
            reads++;
        }
    });
    std::thread writer([&] {
        for (int i = 0; i < 20000 || reads.load() < 20000; i++) writeText(i & 1 ? b : a);
        stop.store(true);
    });
    writer.join();
    reader.join();
    std::printf("shared text: %ld reads during 20000 writes, %ld torn\n", reads.load(), bad.load());
    return bad.load() == 0 && reads.load() > 0 ? 0 : 1;
}
