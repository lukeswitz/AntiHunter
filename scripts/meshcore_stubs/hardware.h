// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include <Arduino.h>

uint32_t getEventTimestamp();
extern unsigned long lastSaveTime;
void saveConfiguration();
