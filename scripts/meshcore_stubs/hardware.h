// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: AGPL-3.0-only
#pragma once
#include <Arduino.h>

uint32_t getEventTimestamp();
extern unsigned long lastSaveTime;
void saveConfiguration();
