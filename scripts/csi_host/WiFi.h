// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include "esp_wifi.h"
struct HostWiFi { int stations = 0; void mode(int) {} int softAPgetStationNum() { return stations; } };
extern HostWiFi WiFi;
