#pragma once
#include <Arduino.h>

void initializeBaseline();
bool isKnownBaseline(const String &mac);
void updateBaseline(const String &mac, int rssi);
