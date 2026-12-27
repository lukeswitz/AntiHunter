// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once

#ifdef ARDUINO_XIAO_ESP32C5
#define AH_FPV 1
#else
#define AH_FPV 0
#endif

#if AH_FPV
void fpvScanTask(void *pv);
bool radioStartFpv();
void radioStopFpv();
#endif
