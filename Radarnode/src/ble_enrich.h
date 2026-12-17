// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include <Arduino.h>
#include <NimBLEDevice.h>
#include <stdint.h>

namespace ble_enrich {

struct Hit {
    int                  company   = -1;
    uint16_t             appearance = 0;
    bool                 haveAppearance = false;
    String               localName;
    std::vector<uint8_t> manufData;
    uint16_t             svcUUID16  = 0;
    bool                 haveSvcUUID16 = false;
    std::vector<uint8_t> svcData;
    uint16_t             svcDataUUID16 = 0;
    bool                 haveSvcData = false;
};

void capture(const NimBLEAdvertisedDevice *dev, Hit &h);

String label(const Hit &h);

} // namespace ble_enrich
