// SPDX-FileCopyrightText: 2026 Luke Switzer
// SPDX-License-Identifier: PolyForm-Shield-1.0.0
#pragma once
#include <Arduino.h>

extern bool g_meshcoreTransport;

void meshcoreLoadPref();
void meshcoreSetTransport(bool on);
void meshcoreWriteText(const String &msg);
bool meshcoreWriteLine(const String &msg, size_t room);
void meshcoreFeedByte(uint8_t c);
void meshcoreSniffByte(uint8_t c);
bool meshcoreNextText(String &outText);
uint16_t meshcoreTextCap();
uint32_t meshcoreAirtimeMs(uint16_t textLen);
void meshcorePoll();
void meshcoreBridge(const uint8_t *pre, size_t n0);
void meshcoreAutoTick();
