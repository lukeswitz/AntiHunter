// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
// The address linker on made-up devices. Every scene runs under several company numbers, because no rule may depend on them.
// Sources:
// all changes near each other are matched at once | https://doi.org/10.23919/comex.2023XBL0157
// a device at -82 dBm stopped 5 s before one at -48 dBm started | data: S3 recording of 2026-12-24
// 5 or more bytes kept through a change identify a device | https://petsymposium.org/popets/2019/popets-2019-0036.php
// one phone sends from two addresses at once | https://petsymposium.org/popets/2019/popets-2019-0057.php
// phones restart the frame counter with a new address | https://petsymposium.org/popets/2021/popets-2021-0042.php
// the scan looks for links every 5 s, and goes on with a check every 250 ms | Antihunter/common/src/randomization.cpp, linkPending and LINK_STEP_MS
// one phone uses several signatures, and a second phone of its model the same ones | https://arxiv.org/abs/2412.10548
// how weak a frame sent on another channel reads differs between receivers | https://github.com/riccardo-rusca/ProbeRequestSniffing
// a far device goes quiet as another of its model starts, and is then heard again | data: S3 recording of 2026-12-24
#include <assert.h>
#include <stdio.h>
#include <memory>
#include <random>
#include <vector>
#include "mac_linker.h"

using namespace maclink;
using Bytes = std::vector<uint8_t>;

static std::unique_ptr<Linker> L = std::make_unique<Linker>();
static uint32_t looked = 0;
static int taken = 0;

static void look(uint32_t ms) {
    for (; looked <= ms; looked += 250) {
        if (looked % 5000) {
            const Result r = L->busy() ? L->step(looked) : Result{};
            taken += r.changed && r.how == NONE;
            continue;
        }
        int links = 0;
        for (Result r; (r = L->resolve(looked)).changed; ++links) {
            taken += r.how == NONE;
            assert(links < 1000);
        }
    }
}

static void fresh() {
    L->reset();
    looked = 0;
    taken = 0;
}

static Bytes message(uint16_t company, uint8_t kind, const Bytes &body) {
    Bytes v = {(uint8_t)(body.size() + 5), 0xFF, (uint8_t)company, (uint8_t)(company >> 8), kind, (uint8_t)body.size()};
    v.insert(v.end(), body.begin(), body.end());
    return v;
}

static void hear(uint32_t cid, uint32_t ms, const Bytes &adv, int rssi, bool keeps = false) {
    look(ms);
    Obs o;
    o.id = cid;
    o.ms = ms;
    o.ble = true;
    o.data = adv.data();
    o.len = adv.size();
    o.rssi = (int8_t)rssi;
    o.keeps = keeps;
    L->observe(o);
}

static void probe(uint32_t cid, uint32_t ms, uint16_t seq, uint8_t model, int rssi, uint8_t sent = 6) {
    look(ms);
    Bytes f(24, 0);
    f[0] = 0x40;
    f[22] = (uint8_t)(seq << 4);
    f[23] = (uint8_t)(seq >> 4);
    for (uint8_t b : {(uint8_t)0, (uint8_t)0, (uint8_t)1, (uint8_t)2, (uint8_t)2, (uint8_t)4, (uint8_t)3, (uint8_t)1, sent, (uint8_t)45, (uint8_t)2, model, (uint8_t)0x11}) f.push_back(b);
    Obs o;
    o.id = cid;
    o.ms = ms;
    o.data = f.data();
    o.len = f.size();
    o.rssi = (int8_t)rssi;
    o.ch = 6;
    L->observe(o);
}

int main() {
    for (const uint16_t company : {0x004C, 0x0006, 0x0075, 0x1234}) {
        fresh();
        for (uint32_t t = 0; t < 600000; t += 1000) {
            for (uint32_t phone = 0; phone < 2; ++phone) {
                const int rssi = phone ? -80 : -50;
                const uint8_t late = (uint8_t)(t / 200000), n = (uint8_t)(7 * phone + late);
                hear(0x100 * (phone + 1) + late, t + 100 * phone, message(company, 0x10, {n, 1, 1}), rssi);
                hear(0x100 * (phone + 1) + 0x10, t + 100 * phone + 50, message(company, 0x16, {n, 2, 2}), rssi - 1);
            }
        }
        look(640000);
        for (uint32_t phone = 0x100; phone <= 0x200; phone += 0x100) {
            for (uint32_t cid : {0u, 1u, 2u, 0x10u}) assert(L->rootOf(phone + cid) == phone);
        }
        printf("company %04x: two phones with two signals each are two devices ok\n", company);

        fresh();
        for (uint32_t t = 0; t < 60000; t += 1000) {
            hear(0xA1, t, message(company, 9, {1, 2, 3, 4, 5, 6}), -50);
            hear(0xA3, t, message(company, 9, {9, 8, 7, 6, 1, 4}), -90);
            hear(0xA2, 3600000 + t, message(company, 9, {1, 2, 3, 4, 5, 6}), -85);
        }
        look(3700000);
        assert(L->rootOf(0xA2) == 0xA1 && L->howOf(0xA2) == CODE && L->rootOf(0xA3) == 0xA3);
        printf("company %04x: a code kept for an hour is proof ok\n", company);
    }

    fresh();
    for (uint32_t t = 0; t < 60000; t += 1000) hear(0xB1, t, message(0x1234, 9, {1, 2, 3, 4, 5, 6}), -50);
    for (uint32_t t = 100000; t < 160000; t += 1000) hear(0xB2, t, message(0x1234, 9, {1, 2, 3, 4, 5, 6}), -50);
    look(200000);
    assert(L->rootOf(0xB2) == 0xB2);
    printf("bytes that were never seen to change are no proof ok\n");

    fresh();
    for (uint32_t n = 0; n < 3; ++n) {
        const Bytes adv = message(0x1234, 9, {1, 2, (uint8_t)(n < 2 ? 7 : 8), (uint8_t)(11 * n + 20), (uint8_t)(5 * n)});
        for (uint32_t t = 0; t < 60000; t += 1000) hear(0xB4 + n, 100000 * n + t, adv, -60);
    }
    look(400000);
    assert(L->howOf(0xB5) != CODE);
    printf("four bytes of the model and one that changes are no proof ok\n");

    fresh();
    for (uint32_t t = 0; t < 300000; t += 1000) {
        for (uint32_t n = 0; n < 3; ++n) hear(0xC0 + n + (t >= 150000 ? 0x10 : 0), t + 50 * n, message(0x1234, 1, {(uint8_t)n}), -45 - 17 * (int)n);
    }
    look(340000);
    for (uint32_t n = 0; n < 3; ++n) assert(L->rootOf(0xD0 + n) == 0xC0 + n);
    printf("three phones that change at one moment each keep their own ok\n");

    fresh();
    for (uint32_t t = 0; t < 300000; t += 1000) {
        hear(0xE1, t, message(0x1234, 1, {1}), -60, true);
        hear(0xE2, t + 50, message(0x1234, 2, {2}), -60, true);
        hear(0xE3, t + 90, message(0x0006, 3, {3}), -60);
    }
    look(340000);
    for (uint32_t cid : {0xE1u, 0xE2u, 0xE3u}) assert(L->rootOf(cid) == cid);
    printf("two public addresses, or two companies, stay apart ok\n");

    fresh();
    for (uint32_t t = 0; t < 600000; t += 1000) {
        hear(0xF1, t, message(0x1234, 1, {1}), -60);
        hear(0xF2, t + 50, message(0x1234, 2, {2}), t < 120000 ? -60 : -80);
        if (t == 119000) assert(L->rootOf(0xF2) == 0xF1);
    }
    look(640000);
    assert(L->rootOf(0xF2) == 0xF2 && taken == 1);
    printf("a join is taken back once the strengths part ok\n");

    for (uint32_t t = 700000; t < 2300000; t += 1000) {
        hear(0xF1, t, message(0x1234, 1, {1}), -60);
        hear(t < 1000000 ? 0xF2 : 0xF3, t + 50, message(0x1234, 2, {2}), t < 990000 ? -80 : -60);
    }
    look(2340000);
    assert(L->rootOf(0xF1) == 0xF1 && L->rootOf(0xF3) == 0xF2 && L->rootOf(0xF2) == 0xF2 && taken == 1);
    printf("a join that was taken back stays so when the address changes ok\n");

    for (const uint32_t later : {0u, 10000u}) {
        fresh();
        for (uint32_t t = 0; t < 2000000; t += 1000) {
            hear(t < 1500000 ? 0xF1 : 0xF3, t, message(0x1234, 1, {1}), -60);
            hear(t < 1500000 + later ? 0xF2 : 0xF4, t + 50, message(0x1234, 2, {2}), t < 120000 || t >= 300000 ? -60 : -80);
            if (t == 1499000) assert(L->rootOf(0xF2) == 0xF2 && taken == 1);
        }
        look(2040000);
        assert(L->rootOf(0xF3) == 0xF1 && L->rootOf(0xF4) == (later ? 0xF2 : 0xF1) && taken == 1);
    }
    printf("two that were split join again once both change address at one moment ok\n");

    fresh();
    for (uint32_t t = 0; t < 900000; t += 1000) {
        if (t >= 400000) {
            hear(0xF1, t, message(0x1234, 1, {1}), -40);
            hear(0xF2, t + 50, message(0x1234, 2, {2}), -40);
        }
        for (uint32_t n = 0; n < 3; ++n) hear(0x1000 + t / 1000, t + 100 + 200 * n, message(0x1234, (uint8_t)(3 + t / 1000 % 250), {3}), -70 - (int)(t / 1000 * 7 % 25));
    }
    look(900000);
    assert(L->rootOf(0xF2) == 0xF1);
    printf("two signals of one phone join while 900 strangers pass by ok\n");

    for (const uint32_t gap : {5000u, 25000u}) {
        fresh();
        for (uint32_t t = 0; t < 100000; t += 1000) {
            hear(0xF1, t, message(0x1234, 1, {1}), -60);
        }
        for (uint32_t t = 99000 + gap; t < 200000; t += 1000) hear(0xF2, t, message(0x1234, 1, {2}), -60);
        look(240000);
        assert((L->rootOf(0xF2) == 0xF1) == (gap == 5000));
    }
    printf("a change after 25 s of silence is not followed ok\n");

    fresh();
    for (uint32_t t = 0; t < 60000; t += 4000) hear(0xF1, t, message(0x1234, 1, {1}), -82);
    for (uint32_t t = 61000; t < 100000; t += 2000) hear(0xF2, t, message(0x1234, 1, {2}), -48);
    look(100000);
    assert(L->rootOf(0xF2) == 0xF2);
    printf("a far device that stops is not the near one that starts ok\n");

    fresh();
    for (uint32_t t = 0; t < 40000; t += 1000) {
        for (uint32_t n = 0; n < 30; ++n) hear(0x500 + n, t + 10 * n, message(0x1234, (uint8_t)(10 + n), {(uint8_t)n}), -50 - (int)n);
        hear(t < 21000 ? 0xF1 : 0xF2, t + 500, message(0x1234, 1, {1}), -60);
    }
    assert(L->rootOf(0xF2) == 0xF1);
    printf("a change is followed within 20 s with 30 others around ok\n");

    for (const uint32_t senders : {2u, 3u}) {
        fresh();
        for (uint32_t t = 0; t < 200000; t += 1000) {
            for (uint32_t n = 0; n < senders; ++n) hear(0x710 + n, t + 20 * n, message(0x1234, 1, {7, 9, 11, 13, 15}), -50);
            hear(0x7F0, t + 500, message(0x1234, 1, {1, 2, 3, 4, 5}), -85);
        }
        look(200000);
        for (uint32_t n = 1; n < senders; ++n) assert((L->rootOf(0x710 + n) == 0x710) == (senders == 2));
        assert(L->rootOf(0x7F0) == 0x7F0);
    }
    printf("two addresses that send one code at once are one device, three are three of a model ok\n");

    fresh();
    for (uint32_t t = 0; t < 30000; t += 1000) hear(0xF1, t, message(0x1234, 1, {1}), -90);
    for (uint32_t t = 33000; t < 60000; t += 1000) hear(0xF2, t, message(0x1234, 1, {2}), -92);
    for (uint32_t t = 60000; t < 80000; t += 1000) hear(0xF3, t, message(0x1234, 1, {3}), -92);
    look(80000);
    assert(L->rootOf(0xF2) == 0xF1 && L->rootOf(0xF3) == 0xF1 && !taken);
    hear(0xF1, 81000, message(0x1234, 1, {1}), -90);
    look(86000);
    assert(L->rootOf(0xF1) == 0xF1 && L->rootOf(0xF2) == 0xF2 && L->rootOf(0xF3) == 0xF2 && taken == 1);
    printf("a far device that is heard again gets its own entry back ok\n");

    fresh();
    std::mt19937 dice(3);
    for (uint32_t n = 0; n < 12; ++n) {
        for (uint32_t phone = 0; phone < 2; ++phone) {
            const uint16_t seq = (uint16_t)(dice() % 4000);
            for (uint32_t k = 0; k < 3; ++k) probe(0x100 * (phone + 1) + n, 60000 * n + 7000 * phone + 20 * k, (uint16_t)(seq + k), (uint8_t)phone, phone ? -80 : -45);
        }
    }
    look(760000);
    for (uint32_t n = 0; n < 12; ++n) assert(L->rootOf(0x100 + n) == 0x100 && L->rootOf(0x200 + n) == 0x200);
    printf("two phones with a new Wi-Fi address and counter each search are two devices ok\n");

    fresh();
    for (uint32_t n = 0; n < 30; ++n) {
        const uint16_t seq = (uint16_t)(dice() % 4000);
        if (n == 0 || n % 2) probe(0x300 + n, 9000 * n, seq, 1, -35);
        if (n == 0 || n % 2 == 0) probe(0x300 + n, 9000 * n + 20, (uint16_t)(seq + 1), 1, -90, 5);
    }
    look(300000);
    for (uint32_t n = 0; n < 30; ++n) assert(L->rootOf(0x300 + n) == 0x300);
    printf("a frame heard from another channel is only compared with others like it ok\n");

    for (const int apart : {0, 25}) {
        fresh();
        for (uint32_t n = 0; n < 40; ++n) {
            const bool two = n & 1;
            for (uint32_t k = 0; k < 3; ++k) probe(0x100 + n, 15000 * n + 20 * k, (uint16_t)(dice() % 4000), 5, two ? -45 - apart : -45);
        }
        look(700000);
        bool one = true;
        for (uint32_t n = 0; n < 40; ++n) one &= L->rootOf(0x100 + n) == (apart ? 0x100 + (n & 1) : 0x100);
        assert(one);
    }
    printf("two phones of one model at two strengths are two, at one strength one ok\n");

    fresh();
    for (uint32_t n = 0; n < 60; ++n) {
        const int rssi = n < 20 ? -40 : n < 40 ? -75 : (n & 1) ? -40 : -75;
        for (uint32_t k = 0; k < 3; ++k) probe(0x200 + n, 9000 * n + 20 * k, (uint16_t)(dice() % 4000), 6, rssi);
    }
    look(600000);
    for (uint32_t n = 0; n < 60; ++n) assert(L->rootOf(0x200 + n) == ((n < 20 || (n >= 40 && (n & 1))) ? 0x200u : 0x214u));
    printf("a phone that was away for minutes gets its own searches back ok\n");

    fresh();
    for (uint32_t i = 0; i < 200000; ++i) {
        Bytes junk(dice() % 65);
        for (uint8_t &b : junk) b = (uint8_t)dice();
        look(i * 20);
        Obs o;
        o.id = 1 + dice() % 700;
        o.ms = i * 20;
        o.ble = dice() % 3 != 0;
        o.data = junk.empty() ? nullptr : junk.data();
        o.len = junk.size();
        o.rssi = (int8_t)(-30 - (int)(dice() % 65));
        o.ch = (uint8_t)(dice() % 14);
        L->observe(o);
    }
    printf("torn frames from 700 addresses, more than fit, do no harm ok\n");
    printf("ALL PASS\n");
}
